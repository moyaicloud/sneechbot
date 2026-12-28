package store

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

var now = time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "sub", "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A full disk is a passing problem, a mistake in a query is not.
func TestUnavailable(t *testing.T) {
	s := open(t)
	s.db.SetMaxOpenConns(1) // the limit below is per connection
	ctx := t.Context()
	insert := func() error {
		return s.InsertEvents(ctx, slices.Repeat([]event.Event{{Time: now, IP: netip.MustParseAddr("198.51.100.1"),
			Source: "ssh", Kind: event.KindAuthFail, Detail: strings.Repeat("x", 200)}}, 100))
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA max_page_count = 1`); err != nil { // raised to the current size
		t.Fatal(err)
	}
	var err error
	for range 10 {
		if err = insert(); err != nil {
			break
		}
	}
	if !Unavailable(err) {
		t.Errorf("a full database: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA max_page_count = 100000`); err != nil {
		t.Fatal(err)
	}
	if err := insert(); err != nil {
		t.Errorf("with space again: %v", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO events(nonsense) VALUES(1)`)
	if err == nil || Unavailable(err) || Unavailable(nil) || Unavailable(context.Canceled) {
		t.Errorf("a mistake in a query: %v", err)
	}
}

func TestReopenKeepsSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetKV(context.Background(), "a", "1"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, ok, err := s.GetKV(context.Background(), "a")
	if err != nil || !ok || v != "1" {
		t.Fatalf("kv lost: %q %v %v", v, ok, err)
	}
}

func TestPendingMergeAndFinish(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	created, err := s.UpsertPending(ctx, "45.135.232.10", []int{22, 18}, "ssh", now, now.Add(2*time.Minute))
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	created, err = s.UpsertPending(ctx, "45.135.232.10", []int{14}, "honeypot", now.Add(time.Minute), now.Add(3*time.Minute))
	if err != nil || created {
		t.Fatalf("merge: %v %v", created, err)
	}
	due, _ := s.DuePending(ctx, now.Add(time.Minute), 10)
	if len(due) != 0 {
		t.Fatal("due too early")
	}
	due, _ = s.DuePending(ctx, now.Add(2*time.Minute), 10)
	if len(due) != 1 {
		t.Fatalf("due = %d", len(due))
	}
	r := due[0]
	if len(r.Categories) != 3 || r.Categories[0] != 14 || len(r.Sources) != 2 {
		t.Fatalf("merged = %+v", r)
	}
	score := 77
	if err := s.FinishReport(ctx, r.ID, Finish{Status: StatusSent, Comment: "c", Score: &score, EventCount: 3, SentAt: now.Add(2 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	last, _ := s.LastReported(ctx, "45.135.232.10")
	if !last.Equal(now.Add(2 * time.Minute)) {
		t.Fatalf("last reported = %v", last)
	}
	// A new pending row is allowed once the old one is finished.
	if created, _ := s.UpsertPending(ctx, "45.135.232.10", []int{18}, "ssh", now.Add(time.Hour), now.Add(time.Hour)); !created {
		t.Fatal("could not queue again")
	}
}

func TestDashboardQueries(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	ips := []string{"45.135.232.10", "45.135.232.11", "2a01:4f8::1"}
	for i, ip := range ips {
		for j := 0; j <= i; j++ {
			_ = s.InsertEvent(ctx, event.Event{Time: now.Add(-time.Duration(j) * time.Hour), IP: netip.MustParseAddr(ip),
				Source: "ssh", Kind: event.KindInvalidUser, Username: "admin"})
		}
		_ = s.InsertEvent(ctx, event.Event{Time: now, IP: netip.MustParseAddr(ip), Source: "honeypot", Kind: event.KindConnect, Port: 2323})
		_, _ = s.UpsertPending(ctx, ip, []int{18, 22}, "ssh", now, now)
	}
	due, _ := s.DuePending(ctx, now, 10)
	for i, r := range due {
		st := StatusSent
		if i == 2 {
			st = StatusFailed
		}
		sent := now.Add(-time.Duration(i) * 24 * time.Hour)
		_ = s.FinishReport(ctx, r.ID, Finish{Status: st, SentAt: sent})
	}
	_ = s.SaveIPInfo(ctx, IPInfo{IP: "45.135.232.10", Score: 100, CountryCode: "NL", ISP: "Hosting A", UsageType: "Data Center/Web Hosting/Transit", CheckedAt: now})
	_ = s.SaveIPInfo(ctx, IPInfo{IP: "45.135.232.11", Score: 50, CountryCode: "NL", ISP: "Hosting B", CheckedAt: now})

	o, err := s.Overview(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if o.ReportsToday != 1 || o.ReportsTotal != 2 || o.UniqueIPs != 2 || o.Failed24h != 1 || o.Events24h != 9 || o.AvgScore30d != 75 {
		t.Fatalf("overview = %+v", o)
	}
	daily, _ := s.DailyReports(ctx, now, 30)
	if len(daily) != 30 || daily[29].Count != 1 || daily[28].Count != 1 {
		t.Fatalf("daily tail = %+v", daily[27:])
	}
	hourly, _ := s.HourlyEvents(ctx, now, 24)
	if hourly[23].BySource["honeypot"] != 3 || hourly[23].BySource["ssh"] != 3 || hourly[22].Total != 2 {
		t.Fatalf("hourly = %+v %+v", hourly[22], hourly[23])
	}
	top, _ := s.TopInfo(ctx, "country_code", now.Add(-30*24*time.Hour), 5)
	if len(top) != 1 || top[0].Name != "NL" || top[0].Count != 2 {
		t.Fatalf("top countries = %+v", top)
	}
	if bad, _ := s.TopInfo(ctx, "ip; DROP TABLE reports", now, 5); bad != nil {
		t.Fatal("column allow-list bypassed")
	}
	users, _ := s.TopUsernames(ctx, now.Add(-24*time.Hour), 5)
	if len(users) != 1 || users[0].Count != 6 {
		t.Fatalf("usernames = %+v", users)
	}
	ports, _ := s.TopHoneypotPorts(ctx, now.Add(-time.Hour), 5)
	if len(ports) != 1 || ports[0].Name != "2323" {
		t.Fatalf("ports = %+v", ports)
	}

	rows, total, err := s.ListIPs(ctx, IPFilter{Country: "nl", MinScore: 60})
	if err != nil || total != 1 || rows[0].IP != "45.135.232.10" || rows[0].Events != 2 {
		t.Fatalf("list = %+v total=%d err=%v", rows, total, err)
	}
	rows, total, _ = s.ListIPs(ctx, IPFilter{Query: "2a01", Category: 22, Source: "ssh"})
	if total != 1 || rows[0].LastStatus != StatusFailed {
		t.Fatalf("list v6 = %+v", rows)
	}
	if _, total, _ := s.ListIPs(ctx, IPFilter{Query: "%"}); total != 0 {
		t.Fatal("LIKE wildcard not escaped")
	}
	recent, _ := s.RecentReports(ctx, 10)
	if len(recent) != 3 || recent[0].Score == nil {
		t.Fatalf("recent = %+v", recent)
	}

	ev, rep, err := s.Prune(ctx, now.Add(-30*time.Minute), now.Add(time.Hour))
	if err != nil || ev != 3 || rep != 3 {
		t.Fatalf("prune ev=%d rep=%d err=%v", ev, rep, err)
	}
}

func TestEventsBySourceAndUnreported(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	add := func(ip, source string, ago time.Duration, port int) {
		t.Helper()
		if err := s.InsertEvent(ctx, event.Event{Time: now.Add(-ago), IP: netip.MustParseAddr(ip),
			Source: source, Kind: event.KindConnect, Port: port}); err != nil {
			t.Fatal(err)
		}
	}
	add("45.135.232.10", "honeypot", 30*time.Hour, 2222) // outside 24h
	add("45.135.232.10", "honeypot", 2*time.Hour, 2323)
	add("45.135.232.11", "honeypot", time.Hour, 5555)
	add("45.135.232.12", "ssh", time.Hour, 0)
	add("45.135.232.13", "honeypot", time.Minute, 2222)

	evs, err := s.EventsBySource(ctx, "honeypot", now.Add(-24*time.Hour), 100)
	if err != nil || len(evs) != 3 || evs[0].IP != "45.135.232.10" || evs[0].Port != 2323 || evs[2].IP != "45.135.232.13" {
		t.Fatalf("events = %+v err=%v", evs, err)
	}
	// With a limit, the newest events are kept, still oldest first.
	if evs, _ := s.EventsBySource(ctx, "honeypot", now.Add(-48*time.Hour), 2); len(evs) != 2 || evs[0].Port != 5555 || evs[1].Port != 2222 {
		t.Fatalf("limited events = %+v", evs)
	}

	// .10 is queued, .11 was reported, .12's report failed, .13 was never reported.
	_, _ = s.UpsertPending(ctx, "45.135.232.10", []int{14}, "honeypot", now, now.Add(time.Hour))
	for ip, st := range map[string]string{"45.135.232.11": StatusSent, "45.135.232.12": StatusFailed} {
		_, _ = s.UpsertPending(ctx, ip, []int{14}, "honeypot", now, now)
		due, _ := s.DuePending(ctx, now, 10)
		for _, r := range due {
			if r.IP == ip {
				_ = s.FinishReport(ctx, r.ID, Finish{Status: st, SentAt: now})
			}
		}
	}
	o, err := s.Overview(ctx, now)
	if err != nil || o.IPsSeen24h != 4 || o.UnreportedIPs24h != 2 {
		t.Fatalf("seen=%d unreported=%d err=%v", o.IPsSeen24h, o.UnreportedIPs24h, err)
	}
}

// Blocked packets are not activity a report waits for: a spoofed or endless
// scan must not hold it back.
func TestLastEventTimeIgnoresFirewall(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("45.135.232.10")
	if last, err := s.LastEventTime(ctx, ip.String()); err != nil || !last.IsZero() {
		t.Fatalf("no events: %v %v", last, err)
	}
	for _, ev := range []event.Event{
		{Time: now.Add(-3 * time.Hour), IP: ip, Source: event.SourceSSH, Kind: event.KindAuthFail},
		{Time: now.Add(-2 * time.Hour), IP: ip, Source: event.SourceHoneypot, Kind: event.KindConnect, Port: 2222},
		{Time: now, IP: ip, Source: event.SourceUFW, Kind: event.KindBlocked, Port: 445, Detail: "TCP"},
	} {
		if err := s.InsertEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if last, err := s.LastEventTime(ctx, ip.String()); err != nil || !last.Equal(now.Add(-2*time.Hour)) {
		t.Fatalf("last activity = %v (%v), want the honeypot hit", last, err)
	}
}

func TestPruneSourceEvents(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for _, src := range []string{"ufw", "ssh"} {
		_ = s.InsertEvent(ctx, event.Event{Time: now.Add(-20 * 24 * time.Hour), IP: netip.MustParseAddr("45.135.232.10"), Source: src, Kind: "x"})
		_ = s.InsertEvent(ctx, event.Event{Time: now, IP: netip.MustParseAddr("45.135.232.10"), Source: src, Kind: "x"})
	}
	n, err := s.PruneSourceEvents(ctx, "ufw", now.Add(-14*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, err %v", n, err)
	}
	if evs, _ := s.EventsBySource(ctx, "ssh", now.Add(-30*24*time.Hour), 10); len(evs) != 2 {
		t.Fatalf("other sources pruned: %d left", len(evs))
	}
}

// With a million events the overview took over a second, because every top
// list read all of them.
func TestTopListsUseTheirIndex(t *testing.T) {
	s := open(t)
	for index, q := range map[string]struct {
		query string
		args  []any
	}{
		"events_username": {topUsernames, []any{unix(now), 8}},
		"events_port":     {topPorts, []any{"ufw", unix(now), 8}},
		"events_jail":     {topJails, []any{unix(now), 8}},
		"events_probe":    {webProbes, []any{unix(now), 8}},
	} {
		var id, parent, unused int
		var plan string
		err := s.db.QueryRowContext(t.Context(), "EXPLAIN QUERY PLAN "+q.query, q.args...).Scan(&id, &parent, &unused, &plan)
		if err != nil || !strings.Contains(plan, "INDEX "+index+" ") {
			t.Errorf("%s isn't used: %q, %v", index, plan, err)
		}
	}
}

// In the container only the database's own folder is writable, so SQLite's
// temporary files have to go there. Any folder name must work.
func TestTemporaryFilesNextToDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "it's a folder")
	s, err := Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var got string
	if err := s.db.QueryRowContext(t.Context(), `PRAGMA temp_store_directory`).Scan(&got); err != nil || got != dir {
		t.Errorf("temporary files go to %q (%v), want %q", got, err, dir)
	}
}
