package sources

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

const ufwSYN = "[UFW BLOCK] IN=enp0s4 OUT= MAC=9e:dc:87:e0:50:7a:12:47:d1:9f:da:34:08:00 SRC=198.51.100.8 DST=203.0.113.5 " +
	"LEN=52 TOS=0x00 PREC=0x00 TTL=53 ID=58065 PROTO=TCP SPT=41368 DPT=24521 WINDOW=65535 RES=0x00 SYN URGP=0"

func TestParseUFWLine(t *testing.T) {
	cfg := config.Default().Sources.UFW
	cfg.IgnorePorts = []int{8443}
	for _, tc := range []struct {
		name string
		line string
		ok   bool
		port int
	}{
		{"dmesg", "[14688.194877] " + ufwSYN, true, 24521},
		{"ufw.log, classic syslog", "Dec  3 19:08:59 web1 kernel: [14688.194877] " + ufwSYN, true, 24521},
		{"ufw.log, RFC 3339", "2026-12-03T19:08:59.123456+00:00 web1 kernel: " + ufwSYN, true, 24521},
		{"journald -o cat", ufwSYN, true, 24521},
		{"IPv6", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=2001:db8::7 DST=2001:db8::1 LEN=80 TC=0 HOPLIMIT=54 FLOWLBL=0 PROTO=TCP SPT=5555 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0", true, 3389},
		{"UDP probe", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.9 DST=203.0.113.5 LEN=40 TTL=50 PROTO=UDP SPT=51234 DPT=161 LEN=20", true, 161},
		{"late TCP ACK", strings.Replace(ufwSYN, "SYN URGP", "ACK URGP", 1), false, 0},
		{"SYN-ACK", strings.Replace(ufwSYN, "SYN URGP", "ACK SYN URGP", 1), false, 0},
		{"RST", strings.Replace(ufwSYN, "SYN URGP", "RST URGP", 1), false, 0},
		{"FIN", strings.Replace(ufwSYN, "SYN URGP", "ACK FIN URGP", 1), false, 0},
		{"DNS reply", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.53 DST=203.0.113.5 LEN=90 PROTO=UDP SPT=53 DPT=40000 LEN=70", false, 0},
		{"STUN reply", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.53 DST=203.0.113.5 LEN=90 PROTO=UDP SPT=3478 DPT=40000 LEN=70", false, 0},
		{"forwarded", strings.Replace(ufwSYN, "OUT= ", "OUT=docker0 ", 1), false, 0},
		{"outbound", strings.Replace(ufwSYN, "IN=enp0s4 OUT= ", "IN= OUT=enp0s4 ", 1), false, 0},
		{"broadcast", "[UFW BLOCK] IN=eth0 OUT= MAC=ff SRC=10.0.0.4 DST=255.255.255.255 LEN=328 PROTO=UDP SPT=68 DPT=67 LEN=308", false, 0},
		{"multicast", "[UFW BLOCK] IN=eth0 OUT= MAC=01 SRC=10.0.0.4 DST=224.0.0.251 LEN=73 PROTO=UDP SPT=5353 DPT=5353 LEN=53", false, 0},
		{"ICMP", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.8 DST=203.0.113.5 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1", false, 0},
		{"ignored port", strings.Replace(ufwSYN, "DPT=24521", "DPT=8443", 1), false, 0},
		{"allowed packet", strings.Replace(ufwSYN, "[UFW BLOCK]", "[UFW ALLOW]", 1), false, 0},
		{"rate-limited service", strings.Replace(ufwSYN, "[UFW BLOCK]", "[UFW LIMIT BLOCK]", 1), false, 0},
		{"not UFW", "Dec  3 19:08:59 web1 kernel: eth0: link up", false, 0},
	} {
		ev, ok := ParseUFWLine(tc.line, &cfg)
		if ok != tc.ok || (ok && ev.Port != tc.port) {
			t.Errorf("%s: ok=%v port=%d, want ok=%v port=%d", tc.name, ok, ev.Port, tc.ok, tc.port)
			continue
		}
		// No rule and no categories: recorded, never reported.
		if ok && (ev.Source != event.SourceUFW || ev.Kind != event.KindBlocked || ev.Rule != "" || len(ev.Categories) != 0) {
			t.Errorf("%s: event = %+v", tc.name, ev)
		}
	}

	cfg.IncludeUDP = false
	if _, ok := ParseUFWLine("[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.9 DST=203.0.113.5 PROTO=UDP SPT=51234 DPT=161", &cfg); ok {
		t.Error("UDP counted with include_udp off")
	}
	if ev, _ := ParseUFWLine(ufwSYN, &cfg); ev.IP.String() != "198.51.100.8" || ev.Detail != "TCP" {
		t.Errorf("event = %+v", ev)
	}
}

func runUFW(t *testing.T, cfg config.UFW, clock func() time.Time) (chan event.Event, *event.Health, func()) {
	t.Helper()
	out := make(chan event.Event, 64)
	h := event.NewHealth()
	u := &UFW{Cfg: &cfg, Out: out, Health: h, Offsets: &memOffsets{}, Now: clock,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = u.Run(ctx); close(done) }()
	return out, h, func() { cancel(); <-done }
}

func collect(out chan event.Event, n int, d time.Duration) []event.Event {
	var got []event.Event
	deadline := time.After(d)
	for len(got) < n {
		select {
		case ev := <-out:
			got = append(got, ev)
		case <-deadline:
			return got
		}
	}
	return got
}

func TestUFWFileModeAndRetransmits(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "ufw.log")
	lines := []string{
		"Dec  3 19:08:59 web1 kernel: [1.0] " + ufwSYN,
		"Dec  3 19:09:00 web1 kernel: [2.0] " + ufwSYN, // SYN retransmit: same attempt
		"Dec  3 19:09:01 web1 kernel: [3.0] " + strings.Replace(ufwSYN, "DPT=24521", "DPT=3389", 1),
		"Dec  3 19:09:02 web1 kernel: [4.0] " + strings.Replace(ufwSYN, "SYN URGP", "ACK URGP", 1),
	}
	if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Sources.UFW
	cfg.Path, cfg.FromStart = log, true
	out, h, stop := runUFW(t, cfg, time.Now)
	defer stop()
	got := collect(out, 3, 3*time.Second)
	if len(got) != 2 || got[0].Port != 24521 || got[1].Port != 3389 {
		t.Fatalf("events = %+v", got)
	}
	if st := h.Snapshot(); len(st) == 0 || !st[0].OK {
		t.Fatalf("health = %+v", st)
	}
}

func TestUFWJournaldMode(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "journalctl")
	script := "#!/bin/sh\n" +
		"case \"$*\" in *--dmesg*) ;; *) echo 'missing --dmesg' >&2; exit 2;; esac\n" +
		"echo '" + ufwSYN + "'\n" +
		"echo '" + strings.Replace(ufwSYN, "DPT=24521", "DPT=445", 1) + "'\n" +
		"sleep 5\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Sources.UFW
	cfg.Mode, cfg.Journalctl = "journald", fake
	out, _, stop := runUFW(t, cfg, time.Now)
	defer stop()
	got := collect(out, 2, 3*time.Second)
	if len(got) != 2 || got[1].Port != 445 {
		t.Fatalf("events = %+v", got)
	}
}

func TestUFWRetransmitWindow(t *testing.T) {
	now := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	u := &UFW{recent: map[ufwKey]time.Time{}}
	cfg := config.Default().Sources.UFW
	ev, ok := ParseUFWLine(ufwSYN, &cfg)
	if !ok {
		t.Fatal("fixture not parsed")
	}
	ev.Time = now
	if u.retransmit(ev) {
		t.Fatal("first attempt treated as a retransmit")
	}
	ev.Time = now.Add(30 * time.Second)
	if !u.retransmit(ev) {
		t.Fatal("repeat within a minute counted again")
	}
	ev.Time = now.Add(2 * time.Minute)
	if u.retransmit(ev) {
		t.Fatal("a new attempt minutes later was dropped")
	}
}

// memOffsets is an in-memory tail.OffsetStore, safe for several followers.
type memOffsets struct {
	mu sync.Mutex
	m  map[string]string
}

func (o *memOffsets) GetKV(_ context.Context, key string) (string, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.m[key]
	return v, ok, nil
}

func (o *memOffsets) SetKV(_ context.Context, key, value string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]string{}
	}
	o.m[key] = value
	return nil
}

// Plain iptables or nftables: the same kernel fields after your own prefix.
func TestParseCustomLogPrefix(t *testing.T) {
	nft := "Dec  3 21:40:02 web1 kernel: [9.1] FW-DROP: IN=eth0 OUT= MAC=aa SRC=198.51.100.8 DST=203.0.113.5 LEN=60 " +
		"TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO=TCP SPT=40000 DPT=3389 WINDOW=64240 RES=0x00 SYN URGP=0"
	cfg := config.Default().Sources.UFW
	if _, ok := ParseUFWLine(nft, &cfg); ok {
		t.Fatal("a non-UFW prefix was parsed without being configured")
	}
	cfg.LogPrefixes = append(cfg.LogPrefixes, "FW-DROP:")
	if ev, ok := ParseUFWLine(nft, &cfg); !ok || ev.Port != 3389 {
		t.Fatalf("custom prefix: ok=%v event=%+v", ok, ev)
	}
	if ev, ok := ParseUFWLine(ufwSYN, &cfg); !ok || ev.Port != 24521 {
		t.Fatal("the UFW prefix stopped working next to a custom one")
	}
}

// A block on a honeypot port means the firewall hides the honeypot.
func TestUFWFlagsBlockedDecoyPort(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "ufw.log")
	line := strings.Replace(ufwSYN, "DPT=24521", "DPT=2222", 1)
	if err := os.WriteFile(log, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Sources.UFW
	cfg.Path, cfg.FromStart = log, true
	out := make(chan event.Event, 4)
	h := event.NewHealth()
	h.Set(PortHealthName(2222), true, "listening on :2222")
	u := &UFW{Cfg: &cfg, Out: out, Health: h, Offsets: &memOffsets{}, Now: time.Now,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DecoyPorts: map[int]bool{2222: true}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = u.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	if got := collect(out, 1, 3*time.Second); len(got) != 1 {
		t.Fatal("block on the decoy port was not counted")
	}
	for _, st := range h.Snapshot() {
		if st.Name == PortHealthName(2222) {
			if st.OK || !strings.Contains(st.Message, "sudo ufw allow 2222/tcp") {
				t.Fatalf("decoy port health = %+v", st)
			}
			return
		}
	}
	t.Fatal("decoy port missing from health")
}
