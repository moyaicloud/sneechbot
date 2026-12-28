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

// fakeJournal is a stand-in for journalctl. It has old entries, and new ones
// that come while it is followed. It notes how it was called, and refuses the
// cursor "bad".
type fakeJournal struct{ dir string }

func newFakeJournal(t *testing.T) fakeJournal {
	t.Helper()
	j := fakeJournal{t.TempDir()}
	script := "#!/bin/sh\ncd " + j.dir + "\necho \"$*\" >> calls\ncase \"$*\" in\n" +
		"*--lines=1*) tail -n 1 old;;\n" +
		"*after-cursor=bad*) echo 'Failed to seek to cursor: Invalid argument' >&2; exit 1;;\n" +
		"*--follow*) cat new; exec sleep 30;;\n*) grep sshd old;;\nesac\n"
	if err := os.WriteFile(j.bin(), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	j.set(t, "old", "boot1", time.Unix(500, 0), "systemd", "Started.")
	return j
}

func (j fakeJournal) bin() string { return filepath.Join(j.dir, "journalctl") }

// set fills the list "old" or "new". A message is a string, or a list of
// bytes as journalctl prints text that isn't valid UTF-8.
func (j fakeJournal) set(t *testing.T, list, boot string, at time.Time, program string, msgs ...any) {
	t.Helper()
	_ = os.Remove(filepath.Join(j.dir, list))
	j.add(t, list, boot, at, program, msgs...)
}

func (j fakeJournal) add(t *testing.T, list, boot string, at time.Time, program string, msgs ...any) {
	t.Helper()
	var b strings.Builder
	for i, m := range msgs {
		line, err := json.Marshal(map[string]any{"__CURSOR": fmt.Sprintf("i=%d-%d;b=%s;", at.Unix(), i, boot),
			"__REALTIME_TIMESTAMP": fmt.Sprint(at.Add(time.Duration(i) * time.Second).UnixMicro()),
			"_BOOT_ID":             boot, "SYSLOG_IDENTIFIER": program, "MESSAGE": m, "_PID": "812"})
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(line, '\n'))
	}
	f, err := os.OpenFile(filepath.Join(j.dir, list), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(b.String()); err != nil {
		t.Fatal(err)
	}
}

// calls returns how journalctl was called since the last time.
func (j fakeJournal) calls(t *testing.T) []string {
	t.Helper()
	file := filepath.Join(j.dir, "calls")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(file, 0); err != nil {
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
			j.set(t, "new", "boot1", at, tc.program, tc.msgs...)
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
			if c := j.calls(t); len(c) != 2 || strings.Contains(c[0], tc.match) || !strings.Contains(c[1], tc.match) {
				t.Errorf("%s: calls = %q", tc.name, c)
			}
		})
	}
}

// After a restart, reading goes on after the last entry, even if that is from
// before a reboot. --follow always gets the boot and an entry of that boot.
func TestJournalPosition(t *testing.T) {
	j := newFakeJournal(t)
	kv := &memOffsets{}
	cfg := config.Default().Sources.SSH
	cfg.Mode, cfg.Journalctl = "journald", j.bin()
	fail := "Failed password for root from 45.135.232.10 port 4001 ssh2"
	run := func(name string, events int, want ...string) {
		t.Helper()
		out := make(chan event.Event, 16)
		stop := runSource(t, (&SSH{Cfg: &cfg, Out: out, Health: event.NewHealth(), Offsets: kv, Logger: quiet(), Now: time.Now}).Run)
		if got := collect(out, events, 4*time.Second); len(got) != events {
			t.Errorf("%s: got %d events, want %d", name, len(got), events)
		}
		stop()
		calls := j.calls(t)
		for i, c := range calls {
			c = strings.TrimPrefix(c, "--no-pager --output=json ")
			calls[i], _, _ = strings.Cut(c, " SYSLOG_IDENTIFIER=sshd ")
		}
		if got, want := strings.Join(calls, "\n"), strings.Join(want, "\n"); got != want {
			t.Errorf("%s: called with\n%s\nwant\n%s", name, got, want)
		}
	}
	j.set(t, "new", "boot1", time.Unix(1000, 0), "sshd", fail, fail)
	run("first start", 2,
		"--lines=1",
		"--follow --no-tail --boot=boot1 --cursor=i=500-0;b=boot1;")

	j.set(t, "old", "boot1", time.Unix(2000, 0), "sshd", fail)
	j.set(t, "new", "boot1", time.Unix(3000, 0), "sshd", fail)
	run("restart", 2,
		"--lines=1",
		"--after-cursor=i=1000-1;b=boot1;",
		"--follow --no-tail --boot=boot1 --after-cursor=i=2000-0;b=boot1;")

	j.set(t, "old", "boot1", time.Unix(3500, 0), "sshd", fail)
	j.add(t, "old", "boot2", time.Unix(4000, 0), "systemd", "Started.")
	j.set(t, "new", "boot2", time.Unix(5000, 0), "sshd", fail)
	run("reboot", 2,
		"--lines=1",
		"--after-cursor=i=3000-0;b=boot1;",
		"--follow --no-tail --boot=boot2 --cursor=i=4000-0;b=boot2;")

	// A position that journalctl rejects is dropped: only new entries then.
	_ = kv.SetKV(context.Background(), "journal:ssh", "bad")
	run("rejected position", 1,
		"--lines=1",
		"--after-cursor=bad",
		"--lines=1",
		"--follow --no-tail --boot=boot2 --cursor=i=4000-0;b=boot2;")
}

// Without the rights to read the journal, journalctl prints nothing or fails.
func TestJournalNotReadable(t *testing.T) {
	j := newFakeJournal(t)
	j.set(t, "old", "boot1", time.Unix(500, 0), "systemd")
	h := event.NewHealth()
	cfg := config.Default().Sources.SSH
	cfg.Mode, cfg.Journalctl = "journald", j.bin()
	stop := runSource(t, (&SSH{Cfg: &cfg, Out: make(chan event.Event, 1), Health: h, Logger: quiet(), Now: time.Now}).Run)
	time.Sleep(300 * time.Millisecond)
	if st := h.Snapshot(); len(st) != 1 || st[0].OK || !strings.Contains(st[0].Message, "nothing in the journal that sneechbot may read") {
		t.Errorf("health = %+v", st)
	}
	stop()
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
		// Usernames that look like a time.
		{accessTime, `45.135.232.10 - [01/Jan/2020:00:00:00 +0000] [31/Dec/2026:23:59:58 +0000] "GET / HTTP/1.1" 200 1`, "2026-12-31 23:59:58"},
		{accessTime, `45.135.232.10 - x] [01/Jan/2020:00:00:00 +0000] \"GET [31/Dec/2026:23:59:58 +0000] "GET / HTTP/1.1" 200 1`, "2026-12-31 23:59:58"},
		{accessTime, `45.135.232.10 - 0 [ [31/Dec/2026:23:59:58 +0000] "GET /[01/Jan/2020:00:00:00 +0000] HTTP/1.1" 200 1`, "2026-12-31 23:59:58"},
		{accessTime, "nothing", ""},
	} {
		got, ok := tc.read(tc.line, now)
		if s := got.UTC().Format(time.DateTime); ok != (tc.want != "") || ok && s != tc.want {
			t.Errorf("%q: %s %v, want %q", tc.line, s, ok, tc.want)
		}
	}
}
