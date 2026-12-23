package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

// fakeJournal is a stand-in for journalctl. It prints the entries it is
// given, notes how it was called, and refuses the cursor "bad".
type fakeJournal struct{ dir string }

func newFakeJournal(t *testing.T) fakeJournal {
	t.Helper()
	j := fakeJournal{t.TempDir()}
	script := "#!/bin/sh\necho \"$*\" >> " + j.dir + "/calls\n" +
		"case \"$*\" in *after-cursor=bad*) echo 'Failed to seek to cursor: Invalid argument' >&2; exit 1;; esac\n" +
		"cat " + j.dir + "/entries\nexec sleep 30\n"
	if err := os.WriteFile(j.bin(), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return j
}

func (j fakeJournal) bin() string { return filepath.Join(j.dir, "journalctl") }

// set decides what the next call prints. msg is a string, or a list of
// bytes as journalctl prints text that isn't valid UTF-8.
func (j fakeJournal) set(t *testing.T, at time.Time, program string, msgs ...any) {
	t.Helper()
	var b strings.Builder
	for i, m := range msgs {
		line, err := json.Marshal(map[string]any{"__CURSOR": fmt.Sprintf("c%d-%d", at.Unix(), i),
			"__REALTIME_TIMESTAMP": fmt.Sprint(at.Add(time.Duration(i) * time.Second).UnixMicro()),
			"SYSLOG_IDENTIFIER":    program, "MESSAGE": m, "_PID": "812"})
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(line, '\n'))
	}
	if err := os.WriteFile(filepath.Join(j.dir, "entries"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (j fakeJournal) calls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(j.dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// runSource runs one source until stop is called.
func runSource(t *testing.T, run func(context.Context) error) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = run(ctx); close(done) }()
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// All three sources that can read the journal, each with an entry from an
// hour ago: the event has that time.
func TestJournalSources(t *testing.T) {
	src := config.Default().Sources
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	invalid := []int{}
	for _, c := range []byte("Invalid user caf\xe9 from 45.135.232.10 port 4002") {
		invalid = append(invalid, int(c))
	}
	for _, tc := range []struct {
		name, program, match string
		msgs                 []any
		want                 string
	}{
		{"ssh", "sshd", "SYSLOG_IDENTIFIER=sshd", []any{
			"Failed password for root from 45.135.232.10 port 4001 ssh2",
			nil, // too long for journalctl
			invalid,
			"Failed password for invalid user caf\\351 from 45.135.232.10 port 4002 ssh2",
		}, "auth_fail 0s, invalid_user 3s"},
		{"mail", "postfix/submission/smtpd", "--unit=postfix*", []any{
			"warning: unknown[45.135.232.10]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
			"connect from unknown[45.135.232.10]",
		}, "auth_fail 0s"},
		{"mail", "opendkim", "--unit=postfix*", []any{ // not the mail server's own message
			"warning: unknown[45.135.232.10]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
		}, ""},
		{"ufw", "kernel", "_TRANSPORT=kernel", []any{
			ufwSYN, strings.Replace(ufwSYN, "DPT=24521", "DPT=445", 1),
		}, "blocked 0s, blocked 1s"},
	} {
		t.Run(tc.program, func(t *testing.T) {
			t.Parallel()
			j := newFakeJournal(t)
			j.set(t, at, tc.program, tc.msgs...)
			out, h := make(chan event.Event, 16), event.NewHealth()
			var run func(context.Context) error
			switch tc.name {
			case "ssh":
				cfg := src.SSH
				cfg.Mode, cfg.Journalctl = "journald", j.bin()
				run = (&SSH{Cfg: &cfg, Out: out, Health: h, Logger: quiet(), Now: time.Now}).Run
			case "mail":
				cfg := src.Mail
				cfg.Mode, cfg.Journalctl = "journald", j.bin()
				run = (&Mail{Cfg: &cfg, Out: out, Health: h, Logger: quiet(), Now: time.Now}).Run
			case "ufw":
				cfg := src.UFW
				cfg.Mode, cfg.Journalctl = "journald", j.bin()
				run = (&UFW{Cfg: &cfg, Out: out, Health: h, Logger: quiet(), Now: time.Now}).Run
			}
			stop := runSource(t, run)
			var got []string
			for _, ev := range collect(out, 9, 1200*time.Millisecond) {
				got = append(got, fmt.Sprintf("%s %s", ev.Kind, ev.Time.Sub(at)))
			}
			if s := strings.Join(got, ", "); s != tc.want {
				t.Errorf("%s from %s: got %q, want %q", tc.name, tc.program, s, tc.want)
			}
			if st := h.Snapshot(); len(st) != 1 || !st[0].OK {
				t.Errorf("%s: health = %+v", tc.name, st)
			}
			stop()
			if c := j.calls(t); len(c) != 1 || !strings.Contains(c[0], tc.match) || !strings.Contains(c[0], "--lines=0") {
				t.Errorf("%s: calls = %q", tc.name, c)
			}
		})
	}
}

// After a restart, reading goes on after the last entry.
func TestJournalPosition(t *testing.T) {
	j := newFakeJournal(t)
	kv := &memOffsets{}
	cfg := config.Default().Sources.SSH
	cfg.Mode, cfg.Journalctl = "journald", j.bin()
	run := func(n int) {
		t.Helper()
		out := make(chan event.Event, 16)
		stop := runSource(t, (&SSH{Cfg: &cfg, Out: out, Health: event.NewHealth(), Offsets: kv, Logger: quiet(), Now: time.Now}).Run)
		if got := collect(out, n, 4*time.Second); len(got) != n {
			t.Fatalf("got %d events, want %d", len(got), n)
		}
		stop()
	}
	fail := "Failed password for root from 45.135.232.10 port 4001 ssh2"
	j.set(t, time.Unix(1000, 0), "sshd", fail, fail)
	run(2)
	j.set(t, time.Unix(2000, 0), "sshd", fail)
	run(1)
	c := j.calls(t)
	if len(c) != 2 || strings.Contains(c[0], "cursor") || !strings.Contains(c[1], "--after-cursor=c1000-1 ") {
		t.Fatalf("calls = %q", c)
	}
	// A position that journalctl rejects is dropped: only new entries then.
	_ = kv.SetKV(context.Background(), "journal:ssh", "bad")
	run(1)
	if c = j.calls(t); len(c) != 4 || !strings.Contains(c[2], "=bad") || !strings.Contains(c[3], "--lines=0") {
		t.Fatalf("calls = %q", c)
	}
}

func TestReadLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("one\n"+strings.Repeat("x", 100)+"\ntwo\nthree"), 16)
	for _, want := range []string{"one\n", "too long", "two\n", "three EOF"} {
		b, err := readLine(r, 50)
		got := string(b)
		if errors.Is(err, errLineTooLong) {
			got = "too long"
		} else if err != nil {
			got += " " + err.Error()
		}
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestLogTimes(t *testing.T) {
	local := time.Local
	time.Local = time.FixedZone("CET", 3600)
	defer func() { time.Local = local }()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		read func(string, time.Time) (time.Time, bool)
		line string
		want string // UTC, "" = none
	}{
		{syslogTime, "2026-12-31T23:59:58.123456+01:00 web1 sshd[7]: Failed", "2026-12-31 22:59:58"},
		{syslogTime, "2026-12-31T23:59:58Z web1 sshd[7]: Failed", "2026-12-31 23:59:58"},
		{syslogTime, "Dec 31 23:59:58 web1 sshd[7]: Failed", "2026-12-31 22:59:58"},
		{syslogTime, "Jan  2 08:00:00 web1 sshd[7]: Failed", "2027-01-02 07:00:00"},
		{syslogTime, "Nov  5 08:00:00 web1 sshd[7]: Failed", "2026-11-05 07:00:00"},
		{syslogTime, "Failed password", ""},
		{syslogTime, "", ""},
		{fail2banTime, "2026-12-31 23:59:58,123 fail2ban.actions        [812]: NOTICE  [sshd] Ban 45.135.232.10", "2026-12-31 22:59:58"},
		{fail2banTime, "Traceback (most recent call last):", ""},
		{accessTime, `45.135.232.10 - - [31/Dec/2026:23:59:58 -0500] "GET / HTTP/1.1" 200 1 "-" "x"`, "2027-01-01 04:59:58"},
		{accessTime, `45.135.232.10 - [01/Jan/2020:00:00:00 +0000] [31/Dec/2026:23:59:58 +0000] "GET / HTTP/1.1" 200 1`, ""},
		{accessTime, "nothing", ""},
	} {
		got, ok := tc.read(tc.line, now)
		if s := got.UTC().Format(time.DateTime); ok != (tc.want != "") || ok && s != tc.want {
			t.Errorf("%q: %s %v, want %q", tc.line, s, ok, tc.want)
		}
	}
}
