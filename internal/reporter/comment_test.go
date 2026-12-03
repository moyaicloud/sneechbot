package reporter

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/moyaicloud/abusedbip-bot/internal/store"
)

var base = time.Date(2026, 12, 3, 14, 2, 11, 0, time.UTC)

func row(src, kind string, sec int, mod func(*store.EventRow)) store.EventRow {
	r := store.EventRow{Source: src, Kind: kind, Time: base.Add(time.Duration(sec) * time.Second)}
	if mod != nil {
		mod(&r)
	}
	return r
}

func TestBuildCommentCombined(t *testing.T) {
	evs := []store.EventRow{
		row("ssh", "invalid_user", 0, func(r *store.EventRow) { r.Username = "admin" }),
		row("ssh", "invalid_user", 10, func(r *store.EventRow) { r.Username = "ubuntu" }),
		row("ssh", "auth_fail", 20, nil), // valid account: no username stored
		row("ssh", "invalid_user", 252, func(r *store.EventRow) { r.Username = "admin" }),
		row("honeypot", "connect", 30, func(r *store.EventRow) { r.Port = 2323; r.Detail = `root\r\nxc3511\r\n` }),
		row("fail2ban", "ban", 260, func(r *store.EventRow) { r.Detail = "sshd" }),
	}
	got := BuildComment(evs, CommentOptions{
		Suffix:    "Automated report by abusebot.",
		PortLabel: func(p int) string { return "2323/telnet" },
	})
	for _, want := range []string{
		"SSH brute-force: 4 failed login attempts between 2026-12-03 14:02:11 and 14:06:23 UTC",
		"non-existent usernames tried: admin, ubuntu.",
		`Honeypot: unsolicited 1 connection to unused port 2323/telnet at 2026-12-03 14:02:41 UTC; sent on 2323/telnet: "root\r\nxc3511\r\n".`,
		"Banned by fail2ban (jail: sshd).",
		"Automated report by abusebot.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("comment missing %q:\n%s", want, got)
		}
	}
}

func TestBuildCommentLoginAttemptFirst(t *testing.T) {
	labels := map[int]string{2222: "2222/ssh", 2323: "2323/telnet", 5555: "5555/adb"}
	evs := []store.EventRow{
		row("honeypot", "probe", 0, func(r *store.EventRow) { r.Port = 2222; r.Detail = `SSH-2.0-Go\r\n` }),
		row("honeypot", "probe", 5, func(r *store.EventRow) { r.Port = 5555; r.Detail = `CNXN\x00` }),
		row("honeypot", "probe", 9, func(r *store.EventRow) { r.Port = 2323; r.Detail = `\xff\xfd\x01` }),
		row("honeypot", "login_attempt", 12, func(r *store.EventRow) { r.Port = 2323; r.Detail = `root\r\nxc3511\r\n` }),
	}
	got := BuildComment(evs, CommentOptions{PortLabel: func(p int) string { return labels[p] }})
	want := `Honeypot: unsolicited 4 connections to unused port 2222/ssh, 2323/telnet (x2), 5555/adb ` +
		`between 2026-12-03 14:02:11 and 14:02:23 UTC; login attempt on 2323/telnet: "root\r\nxc3511\r\n"; ` +
		`sent on 2222/ssh: "SSH-2.0-Go\r\n".`
	if got != want {
		t.Fatalf("comment:\n got %s\nwant %s", got, want)
	}
}

func TestBuildCommentRedactsAndLimits(t *testing.T) {
	var evs []store.EventRow
	for i := 0; i < 200; i++ {
		u := "user" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + "-MyHost.Example.com"
		evs = append(evs, row("ssh", "invalid_user", i, func(r *store.EventRow) { r.Username = u }))
	}
	evs = append(evs, row("honeypot", "connect", 1, func(r *store.EventRow) {
		r.Port = 23
		r.Detail = strings.Repeat("é", 300) // multi-byte, to test rune-safe truncation
	}))
	got := BuildComment(evs, CommentOptions{Redact: []string{"myhost.example.com"}, MaxLen: 300})
	if strings.Contains(strings.ToLower(got), "myhost") {
		t.Fatalf("hostname not redacted: %s", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Fatalf("expected redaction: %s", got)
	}
	if len(got) > 300 || !utf8.ValidString(got) {
		t.Fatalf("len=%d valid=%v", len(got), utf8.ValidString(got))
	}
	full := BuildComment(evs, CommentOptions{Redact: []string{"myhost.example.com"}})
	if !strings.Contains(full, "(+") || len(full) > 1024 || strings.Contains(strings.ToLower(full), "myhost") {
		t.Fatalf("default length: missing overflow note or over 1024 bytes (%d): %s", len(full), full)
	}
}

func TestBuildCommentScansOnly(t *testing.T) {
	evs := []store.EventRow{
		row("ssh", "scan", 0, func(r *store.EventRow) { r.Detail = "no SSH identification string" }),
		row("ssh", "scan", 0, func(r *store.EventRow) { r.Detail = "no SSH identification string" }),
	}
	got := BuildComment(evs, CommentOptions{})
	want := "SSH scanning: 2 connections without a valid handshake (no SSH identification string) at 2026-12-03 14:02:11 UTC."
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestTruncateRuneSafe(t *testing.T) {
	s := strings.Repeat("ü", 20) // 40 bytes
	got := truncate(s, 11)
	if !utf8.ValidString(got) || len(got) > 11 {
		t.Fatalf("%q (%d bytes)", got, len(got))
	}
}
