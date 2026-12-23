package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
)

// A database created before migration 2 upgrades in place and keeps its data.
func TestMigrateFromVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, migrations[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO reports(ip, status, categories, sources, first_seen, last_seen, due_at, created_at)
		VALUES('45.135.232.10', 'pending', '18,22', 'ssh', 1, 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reps, err := s.ReportsForIP(ctx, "45.135.232.10")
	if err != nil || len(reps) != 1 || reps[0].SendNow {
		t.Fatalf("reports after migration = %+v, %v", reps, err)
	}
	if err := s.AllowlistUpsert(ctx, AllowEntry{IP: "198.51.100.7", Reason: AllowManual, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
}

// Version 2 queued reports for connections the firewall blocked. After the
// upgrade those are cancelled, and mixed reports lose the firewall's part.
func TestMigrateDropsFirewallFromQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(migrations[0])
	exec(migrations[1])
	exec(`PRAGMA user_version = 2`)
	rows := []struct{ ip, status, cats, srcs, wantStatus, wantCats, wantSrcs string }{
		{"45.135.232.1", "pending", "14", "ufw", "cancelled", "14", "ufw"},
		{"45.135.232.2", "pending", "14,18,22", "ssh,ufw", "pending", "18,22", "ssh"},
		{"45.135.232.3", "pending", "14,18,22", "ufw,honeypot,ssh", "pending", "14,18,22", "honeypot,ssh"},
		{"45.135.232.4", "pending", "14", "fail2ban,ufw", "pending", "14", "fail2ban"},
		{"45.135.232.5", "pending", "18,22", "ssh", "pending", "18,22", "ssh"},
		{"45.135.232.6", "sent", "14", "ufw", "sent", "14", "ufw"},
	}
	for _, r := range rows {
		exec(`INSERT INTO reports(ip, status, categories, sources, first_seen, last_seen, due_at, created_at)
			VALUES(?, ?, ?, ?, 1, 1, 1, 1)`, r.ip, r.status, r.cats, r.srcs)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, r := range rows {
		reps, err := s.ReportsForIP(ctx, r.ip)
		if err != nil || len(reps) != 1 {
			t.Fatalf("%s: %v %v", r.ip, reps, err)
		}
		got := reps[0]
		if got.Status != r.wantStatus || abuseipdb.JoinCategories(got.Categories) != r.wantCats ||
			strings.Join(got.Sources, ",") != r.wantSrcs {
			t.Errorf("%s: %s %v %v, want %s %s %s", r.ip, got.Status, got.Categories, got.Sources,
				r.wantStatus, r.wantCats, r.wantSrcs)
		}
	}
}

// Version 2 trusted every address that logged in, even one that had just
// guessed the password. The upgrade looks at them again.
func TestMigrateRechecksTrustedLogins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(migrations[0])
	exec(migrations[1])
	exec(`PRAGMA user_version = 2`)
	login := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	entry := func(ip, reason string) {
		exec(`INSERT INTO allowlist(ip, reason, created_at, updated_at, expires_at) VALUES(?, ?, ?, ?, ?)`,
			ip, reason, unix(login), unix(login.Add(time.Hour)), unix(login.Add(30*24*time.Hour)))
	}
	fails := func(ip string, n int, detail string) {
		for i := 1; i <= n; i++ {
			exec(`INSERT INTO events(ts, ip, source, kind, detail) VALUES(?, ?, 'ssh', 'auth_fail', ?)`,
				unix(login.Add(-time.Duration(i)*time.Minute)), ip, detail)
		}
	}
	entry("45.135.232.1", "login:ssh") // a guessed password
	fails("45.135.232.1", 34, "failed login")
	entry("45.135.232.2", "login:ssh") // the owner, after 3 typos
	fails("45.135.232.2", 3, "failed login")
	entry("45.135.232.3", "login:mail") // reported the day before it logged in
	exec(`INSERT INTO reports(ip, status, categories, sources, first_seen, last_seen, due_at, created_at, sent_at)
		VALUES('45.135.232.3', 'sent', '18', 'mail', 1, 1, 1, 1, ?)`, unix(login.Add(-24*time.Hour)))
	entry("45.135.232.4", "manual") // ignored by the owner: stays
	fails("45.135.232.4", 50, "failed login")
	entry("45.135.232.5", "login:ssh") // a backup job with a broken key
	fails("45.135.232.5", 50, "authentication abandoned")
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	bs, err := s.OpenBreakIns(ctx, 10)
	if err != nil || len(bs) != 2 {
		t.Fatalf("break-ins = %+v, %v", bs, err)
	}
	got := map[string]BreakIn{bs[0].IP: bs[0], bs[1].IP: bs[1]}
	if b := got["45.135.232.1"]; b.Source != "ssh" || b.Reason != "after 34 failed logins within 24 hours" ||
		!b.FirstAt.Equal(login) || !b.LastAt.Equal(login.Add(time.Hour)) || b.Logins != 1 {
		t.Errorf("guessed password: %+v", b)
	}
	if b := got["45.135.232.3"]; b.Source != "mail" || b.Reason != "from an address that had just been reported" {
		t.Errorf("reported address: %+v", b)
	}
	left, _ := s.AllowlistList(ctx, login, "", 10)
	if len(left) != 3 {
		t.Errorf("allowlist after the upgrade = %+v", left)
	}
}

func TestAllowlistRules(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	ip := "198.51.100.7"
	login := func(at time.Time) {
		t.Helper()
		if err := s.AllowlistUpsert(ctx, AllowEntry{IP: ip, Reason: "login:ssh", UpdatedAt: at, ExpiresAt: at.Add(30 * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	login(now)
	e, _ := s.AllowlistGet(ctx, ip, now)
	if e == nil || e.Reason != "login:ssh" || !e.ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("after login: %+v", e)
	}
	// A later login extends it.
	login(now.Add(24 * time.Hour))
	if e, _ = s.AllowlistGet(ctx, ip, now); !e.ExpiresAt.Equal(now.Add(31 * 24 * time.Hour)) {
		t.Fatalf("not extended: %+v", e)
	}
	// It lapses after the expiry.
	if e, _ = s.AllowlistGet(ctx, ip, now.Add(32*24*time.Hour)); e != nil {
		t.Fatalf("still active after expiry: %+v", e)
	}
	// A manual ignore makes it permanent, and a later login doesn't undo that.
	_ = s.AllowlistUpsert(ctx, AllowEntry{IP: ip, Reason: AllowManual, Note: "my office", UpdatedAt: now})
	login(now.Add(48 * time.Hour))
	e, _ = s.AllowlistGet(ctx, ip, now.Add(400*24*time.Hour))
	if e == nil || !e.Manual() || !e.ExpiresAt.IsZero() || e.Note != "my office" {
		t.Fatalf("manual entry changed by a login: %+v", e)
	}
	list, _ := s.AllowlistList(ctx, now, "login:", 10)
	if len(list) != 0 {
		t.Fatalf("manual entry listed as a login: %+v", list)
	}
	if err := s.AllowlistRemove(ctx, ip); err != nil {
		t.Fatal(err)
	}
	if e, _ = s.AllowlistGet(ctx, ip, now); e != nil {
		t.Fatal("removed entry still active")
	}
}

func TestCancelAndSendNow(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	_, _ = s.UpsertPending(ctx, "45.135.232.10", []int{18}, "ssh", now, now.Add(6*time.Hour))
	reps, _ := s.ReportsForIP(ctx, "45.135.232.10")
	ip, err := s.SendNow(ctx, reps[0].ID, now)
	if err != nil || ip != "45.135.232.10" {
		t.Fatalf("send now: %q %v", ip, err)
	}
	due, _ := s.DuePending(ctx, now, 10)
	if len(due) != 1 || !due[0].SendNow {
		t.Fatalf("not due now with send_now: %+v", due)
	}
	ok, err := s.CancelPending(ctx, "45.135.232.10", "address logged in successfully", now)
	if err != nil || !ok {
		t.Fatalf("cancel: %v %v", ok, err)
	}
	reps, _ = s.ReportsForIP(ctx, "45.135.232.10")
	if reps[0].Status != StatusCancelled || reps[0].Error != "address logged in successfully" {
		t.Fatalf("after cancel: %+v", reps[0])
	}
	if ip, _ := s.CancelReport(ctx, reps[0].ID, "x", now); ip != "" {
		t.Fatal("cancelled a report that was not pending")
	}
	if ip, _ := s.SendNow(ctx, reps[0].ID, now); ip != "" {
		t.Fatal("send-now on a cancelled report")
	}
}
