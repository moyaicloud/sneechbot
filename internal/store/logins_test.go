package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

func TestLogins(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	record := func(ip string, password bool, at time.Time) {
		t.Helper()
		if err := s.RecordLogin(ctx, ip, "ssh", password, at); err != nil {
			t.Fatal(err)
		}
	}
	list := func(after int64, since time.Time) (out string) {
		t.Helper()
		ls, err := s.NewLogins(ctx, after, since)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range ls {
			out += fmt.Sprint(l.IP, " password=", l.Password, " break-in=", l.BreakIn, "; ")
		}
		return out
	}
	record("198.51.100.1", true, now)
	record("198.51.100.2", false, now.Add(time.Hour))
	record("198.51.100.1", false, now.Add(2*time.Hour)) // known already
	if _, err := s.AddBreakIn(ctx, "198.51.100.3", "ssh", "after 34 failed logins within 24 hours", now); err != nil {
		t.Fatal(err)
	}
	record("198.51.100.3", true, now.Add(3*time.Hour))

	if got := list(0, now); got != "198.51.100.1 password=true break-in=false; 198.51.100.2 password=false break-in=false; 198.51.100.3 password=true break-in=true; " {
		t.Errorf("all: %s", got)
	}
	if got := list(2, now); got != "198.51.100.3 password=true break-in=true; " {
		t.Errorf("after the second: %s", got)
	}
	if got := list(0, now.Add(time.Minute)); got != "198.51.100.2 password=false break-in=false; 198.51.100.3 password=true break-in=true; " {
		t.Errorf("since a minute later: %s", got)
	}
	if err := s.PruneLogins(ctx, now.Add(90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	record("198.51.100.2", true, now.Add(4*time.Hour)) // forgotten, so it is new again
	if got := list(0, now.Add(4*time.Hour)); got != "198.51.100.2 password=true break-in=false; " {
		t.Errorf("after forgetting: %s", got)
	}
}

// After the upgrade, addresses that logged in before are not new.
func TestMigrateKnownLogins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append([]string{}, migrations[:5]...), `PRAGMA user_version = 5`,
		`INSERT INTO allowlist(ip, reason, created_at, updated_at) VALUES('198.51.100.1', 'login:ssh', 100, 200),
			('198.51.100.2', 'login:mail', 100, 200), ('198.51.100.3', 'manual', 100, 200)`,
		`INSERT INTO break_ins(ip, source, reason, first_at, last_at, answer) VALUES('198.51.100.1', 'ssh', 'x', 100, 100, 'me'),
			('198.51.100.4', 'ssh', 'x', 100, 100, 'not_me'), ('198.51.100.4', 'ssh', 'x', 300, 300, '')`) {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ls, err := s.NewLogins(t.Context(), 0, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, l := range ls {
		got += fmt.Sprint(l.IP, " ", l.Source, " ", l.FirstAt.Unix(), "; ")
	}
	if got != "198.51.100.1 ssh 100; 198.51.100.2 mail 100; 198.51.100.4 ssh 100; " {
		t.Errorf("logins after the upgrade: %s", got)
	}
}

func TestSummary(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	old, recent := now.Add(-30*time.Hour), now.Add(-time.Hour)
	for i, e := range []struct {
		src string
		at  time.Time
	}{{"ssh", old}, {"ssh", recent}, {"ssh", recent}, {"web", recent}} {
		if err := s.InsertEvent(ctx, event.Event{Time: e.at, Source: e.src, Kind: event.KindAuthFail,
			IP: netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i/2))}); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range []Finish{
		{Status: StatusSent, SentAt: old}, {Status: StatusSent, SentAt: recent}, {Status: StatusDryRun, SentAt: recent},
		{Status: StatusFailed}, {Status: StatusExpired}, {Status: StatusCancelled}, {},
	} {
		// Every report was created 2 days ago, and was due an hour ago.
		if _, err := s.QueueReport(ctx, fmt.Sprintf("203.0.113.%d", i), []int{18}, "ssh", old, old, now.Add(-48*time.Hour), recent); err != nil {
			t.Fatal(err)
		}
		due, err := s.DuePending(ctx, now, 1)
		if err != nil || len(due) != 1 {
			t.Fatal(due, err)
		}
		if f.Status != "" {
			if err := s.FinishReport(ctx, due[0].ID, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	d, err := s.Summary(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", *d); got != "{Sent:1 DryRun:1 Failed:2 Pending:1 Events:map[ssh:2 web:1] IPs:2}" {
		t.Errorf("summary = %s", got)
	}
	o, err := s.Overview(ctx, now)
	if err != nil || o.Failed24h != 2 {
		t.Errorf("overview: %d failed, want 2 (%v)", o.Failed24h, err)
	}
}
