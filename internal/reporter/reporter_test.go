package reporter

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/store"
)

type fakeAPI struct {
	mu      sync.Mutex
	calls   int // Report calls, successful or not
	reports []string
	times   []time.Time
	err     error
	broken  string // an address for which every report fails
	checks  int

	checkErr error
}

func (f *fakeAPI) Report(_ context.Context, ip string, cats []int, comment string, ts time.Time) (*abuseipdb.ReportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if ip == f.broken {
		return nil, &abuseipdb.APIError{Status: 500, Detail: "internal error"}
	}
	f.times = append(f.times, ts)
	f.reports = append(f.reports, ip+" "+abuseipdb.JoinCategories(cats)+" "+comment)
	return &abuseipdb.ReportResult{IPAddress: ip, AbuseConfidenceScore: 42}, nil
}

func (f *fakeAPI) Check(_ context.Context, ip string, _ int) (*abuseipdb.CheckResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	if f.checkErr != nil {
		return nil, f.checkErr
	}
	return &abuseipdb.CheckResult{IPAddress: ip, AbuseConfidenceScore: 99, CountryCode: "NL", ISP: "Example Hosting"}, nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func setup(t *testing.T, dry bool) (*Reporter, *store.Store, *fakeAPI, *clock) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Default().AbuseIPDB
	cfg.DryRun = dry
	cfg.APIKey = "k"
	// Short waits keep these tests about sending; TestWaitsForQuiet covers
	// the defaults.
	cfg.QuietPeriod = config.Duration(2 * time.Minute)
	clk := &clock{t: time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)}
	api := &fakeAPI{}
	r := &Reporter{Store: st, API: api, Cfg: &cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clk.now}
	r.Init()
	return r, st, api, clk
}

const attacker = "45.135.232.10"

func trigger(t *testing.T, r *Reporter, st *store.Store, clk *clock, src string, cats ...int) {
	t.Helper()
	triggerIP(t, r, st, clk, attacker, src, cats...)
}

func triggerIP(t *testing.T, r *Reporter, st *store.Store, clk *clock, addr, src string, cats ...int) {
	t.Helper()
	ctx := context.Background()
	ip := netip.MustParseAddr(addr)
	if err := st.InsertEvent(ctx, event.Event{Time: clk.now(), IP: ip, Source: src, Kind: event.KindInvalidUser, Username: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Trigger(ctx, &detect.Trigger{IP: ip, Source: src, Categories: cats, Time: clk.now()}); err != nil {
		t.Fatal(err)
	}
}

func TestSettleMergeSendAndCooldown(t *testing.T) {
	r, st, api, clk := setup(t, false)
	ctx := context.Background()
	trigger(t, r, st, clk, "ssh", 18, 22)
	clk.add(30 * time.Second)
	trigger(t, r, st, clk, "honeypot", 14)

	// Not due before the settle delay.
	if err := r.ProcessDue(ctx); err != nil || len(api.reports) != 0 {
		t.Fatalf("sent too early: %v %v", err, api.reports)
	}
	clk.add(2 * time.Minute)
	if err := r.ProcessDue(ctx); err != nil {
		t.Fatal(err)
	}
	if len(api.reports) != 1 {
		t.Fatalf("reports = %v", api.reports)
	}
	if want := attacker + " 14,18,22 "; api.reports[0][:len(want)] != want {
		t.Fatalf("report = %q", api.reports[0])
	}
	reps, _ := st.ReportsForIP(ctx, attacker)
	if reps[0].Status != store.StatusSent || reps[0].APIScore == nil || *reps[0].APIScore != 42 ||
		len(reps[0].Sources) != 2 || reps[0].EventCount != 2 {
		t.Fatalf("stored report = %+v", reps[0])
	}

	// Inside the cooldown a new trigger does nothing.
	clk.add(time.Hour)
	trigger(t, r, st, clk, "ssh", 18, 22)
	o, _ := st.Overview(ctx, clk.now())
	if o.Pending != 0 {
		t.Fatalf("queued during cooldown: %+v", o)
	}

	// Enrichment fills ip_info.
	if err := r.EnrichOnce(ctx); err != nil {
		t.Fatal(err)
	}
	info, _ := st.GetIPInfo(ctx, attacker)
	if info == nil || info.Score != 99 || info.CountryCode != "NL" {
		t.Fatalf("info = %+v", info)
	}
	if err := r.EnrichOnce(ctx); err != nil || api.checks != 1 {
		t.Fatalf("re-checked a fresh IP: checks=%d err=%v", api.checks, err)
	}
}

func TestDryRun(t *testing.T) {
	r, st, api, clk := setup(t, true)
	trigger(t, r, st, clk, "ssh", 18, 22)
	clk.add(3 * time.Minute)
	if err := r.ProcessDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.reports) != 0 {
		t.Fatal("dry run sent a report")
	}
	reps, _ := st.ReportsForIP(context.Background(), attacker)
	if reps[0].Status != store.StatusDryRun || reps[0].Comment == "" {
		t.Fatalf("dry-run row = %+v", reps[0])
	}
}

func TestDuplicateIsSkipped(t *testing.T) {
	r, st, api, clk := setup(t, false)
	api.err = &abuseipdb.APIError{Status: http.StatusTooManyRequests, Detail: "You can only report the same IP address (`x`) once in 15 minutes."}
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(context.Background())
	reps, _ := st.ReportsForIP(context.Background(), attacker)
	if reps[0].Status != store.StatusSkipped {
		t.Fatalf("status = %s", reps[0].Status)
	}
}

func TestDailyLimitPauses(t *testing.T) {
	r, st, api, clk := setup(t, false)
	reset := clk.now().Add(5 * time.Hour)
	api.err = &abuseipdb.APIError{Status: http.StatusTooManyRequests, Detail: "Daily rate limit of 1000 requests exceeded", ResetAt: reset}
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(context.Background())
	s := r.Status()
	if !s.PausedUntil.Equal(reset) {
		t.Fatalf("paused until %v, want %v", s.PausedUntil, reset)
	}
	reps, _ := st.ReportsForIP(context.Background(), attacker)
	if reps[0].Status != store.StatusPending || !reps[0].DueAt.Equal(reset) {
		t.Fatalf("row = %+v", reps[0])
	}
	// After the reset it goes out.
	api.err = nil
	clk.t = reset.Add(time.Second)
	_ = r.ProcessDue(context.Background())
	if len(api.reports) != 1 {
		t.Fatal("not sent after the limit reset")
	}
}

// process works like Run for the given time.
func process(t *testing.T, r *Reporter, clk *clock, d time.Duration) {
	t.Helper()
	for end := clk.now().Add(d); clk.now().Before(end); clk.add(5 * time.Second) {
		if err := r.ProcessDue(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// AbuseIPDB is down for 20 hours: the tries get rarer, nothing is given up,
// and everything goes out afterwards.
func TestOutage(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	for _, ip := range []string{attacker, "45.135.232.11", "45.135.232.12"} {
		triggerIP(t, r, st, clk, ip, "ssh", 18)
	}
	clk.add(6*time.Hour + time.Minute)
	down := clk.now()
	api.err = errors.New("dial tcp: lookup api.abuseipdb.com: no such host")
	process(t, r, clk, 20*time.Hour)
	// After 30s, 1m, 2m, 4m, 8m, 16m and 32m, once an hour.
	if api.calls != 26 {
		t.Errorf("%d tries in 20 hours, want 26", api.calls)
	}
	s := r.Status()
	if !s.UnreachableSince.Equal(down) || !strings.Contains(s.PauseReason, "can't be reached") {
		t.Errorf("status = %+v", s)
	}
	api.err = nil
	process(t, r, clk, time.Hour)
	if len(api.reports) != 3 {
		t.Fatalf("sent %d of 3 reports after the outage", len(api.reports))
	}
	if s := r.Status(); !s.UnreachableSince.IsZero() || !s.PausedUntil.IsZero() {
		t.Errorf("status after the outage = %+v", s)
	}
}

// With a full disk, a report could go out but not be marked as sent. It must
// not go out over and over again.
func TestFullDiskSendsNothing(t *testing.T) {
	r, _, api, clk := setup(t, false)
	path := filepath.Join(t.TempDir(), "full.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r.Store = st
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ddl := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	ddl(`CREATE TRIGGER full BEFORE UPDATE ON reports BEGIN SELECT RAISE(FAIL, 'disk full'); END`)
	for range 10 {
		if err := r.ProcessDue(t.Context()); err == nil {
			t.Fatal("no error from a database that can't be written")
		}
		clk.add(5 * time.Second)
	}
	if api.calls != 0 {
		t.Errorf("sent %d times while the disk was full", api.calls)
	}
	ddl(`DROP TRIGGER full`)
	process(t, r, clk, time.Minute)
	if api.calls != 1 || len(api.reports) != 1 {
		t.Errorf("sent %d times once there was space again, want 1", api.calls)
	}

	// The disk is full just when the answer arrives: at most once more, and
	// not before AbuseIPDB takes another report.
	clk.add(25 * time.Hour)
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	ddl(`CREATE TRIGGER full BEFORE UPDATE OF status ON reports BEGIN SELECT RAISE(FAIL, 'disk full'); END`)
	for range 60 {
		_ = r.ProcessDue(t.Context())
		clk.add(5 * time.Second)
	}
	if api.calls != 2 {
		t.Errorf("sent %d times within 5 minutes, want once", api.calls-1)
	}

	// Lookups must not use up the day's quota either.
	ddl(`CREATE TRIGGER full2 BEFORE INSERT ON ip_info BEGIN SELECT RAISE(FAIL, 'disk full'); END`)
	api.checks = 0
	for range 60 {
		_ = r.EnrichOnce(t.Context())
		clk.add(15 * time.Second)
	}
	if api.checks != 1 {
		t.Errorf("%d lookups in 15 minutes, want 1", api.checks)
	}
}

// One report that AbuseIPDB always answers with an error holds up nobody,
// and expires in the end.
func TestOneFailingReport(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	api.broken = attacker
	triggerIP(t, r, st, clk, attacker, "ssh", 18)
	clk.add(time.Second)
	triggerIP(t, r, st, clk, "45.135.232.11", "ssh", 18)
	clk.add(6*time.Hour + time.Second)
	process(t, r, clk, time.Minute)
	if len(api.reports) != 1 {
		t.Fatalf("the other report was not sent within a minute: %v", api.reports)
	}
	process(t, r, clk, 43*time.Hour)
	if api.calls > 60 {
		t.Errorf("%d tries", api.calls)
	}
	reps, _ := st.ReportsForIP(context.Background(), attacker)
	if reps[0].Status != store.StatusExpired || !strings.Contains(reps[0].Error, "HTTP 500") {
		t.Fatalf("report = %+v", reps[0])
	}
}

// Activity from an old log is over long ago, but its report waits a moment:
// the rest of the log is still being read.
func TestOldActivity(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	now := clk.now()
	clk.t = now.Add(-10 * time.Hour)
	ip := netip.MustParseAddr(attacker)
	ev := event.Event{Time: clk.now(), IP: ip, Source: "ssh", Kind: event.KindAuthFail}
	if err := st.InsertEvent(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	trig := &detect.Trigger{IP: ip, Source: "ssh", Categories: []int{18}, Time: clk.now()}
	clk.t = now
	if err := r.Trigger(context.Background(), trig); err != nil {
		t.Fatal(err)
	}
	process(t, r, clk, 50*time.Second)
	if len(api.reports) != 0 {
		t.Fatal("sent at once")
	}
	process(t, r, clk, 20*time.Second)
	if len(api.reports) != 1 || !api.times[0].Equal(now.Add(-10*time.Hour)) {
		t.Fatalf("reports = %v at %v", api.reports, api.times)
	}
}

// Lookups wait during an outage too.
func TestLookupsDuringOutage(t *testing.T) {
	r, st, api, clk := setup(t, true)
	ctx := context.Background()
	for i := range 10 {
		triggerIP(t, r, st, clk, fmt.Sprintf("45.135.232.%d", 20+i), "ssh", 18)
	}
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(ctx)
	api.checkErr = errors.New("connection refused")
	for end := clk.now().Add(3 * time.Hour); clk.now().Before(end); clk.add(15 * time.Second) {
		if err := r.EnrichOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if api.checks > 10 {
		t.Errorf("%d lookups in 3 hours without an answer", api.checks)
	}
	api.checkErr = nil
	api.checks = 0
	clk.add(time.Hour)
	for range 3 {
		if err := r.EnrichOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if api.checks != 10 {
		t.Errorf("%d of 10 addresses looked up after the outage", api.checks)
	}
}

// The alerts need to know whether AbuseIPDB answers and takes the key, and
// also when nobody knows.
func TestHowAbuseIPDBAnswers(t *testing.T) {
	badKey := &abuseipdb.APIError{Status: http.StatusUnauthorized, Detail: "bad key"}
	offline := errors.New("no route to host")
	for _, dry := range []bool{false, true} { // dry run sends no reports, but looks addresses up
		t.Run(fmt.Sprint("dry run ", dry), func(t *testing.T) {
			r, st, api, clk := setup(t, dry)
			n := 0
			step := func(wait time.Duration, err error, want string) {
				t.Helper()
				clk.add(wait)
				n++
				api.err, api.checkErr = err, err
				triggerIP(t, r, st, clk, fmt.Sprintf("45.135.232.%d", n), "ssh", 18)
				clk.add(3 * time.Minute)
				_ = r.ProcessDue(context.Background())
				_ = r.EnrichOnce(context.Background())
				s, got := r.Status(), ""
				for name, at := range map[string]time.Time{"answered": s.AnsweredAt, "rejected": s.KeyRejectedSince, "unreachable": s.UnreachableSince} {
					if !at.IsZero() {
						got += name + " "
					}
				}
				words := strings.Fields(got)
				slices.Sort(words)
				if got = strings.Join(words, " "); got != want {
					t.Errorf("step %d: %q, want %q", n, got, want)
				}
			}
			if s := r.Status(); !s.AnsweredAt.IsZero() || !s.KeyRejectedSince.IsZero() || !s.UnreachableSince.IsZero() {
				t.Errorf("after the start: %+v", s)
			}
			step(0, nil, "answered")
			step(0, badKey, "answered rejected")
			since := r.Status().KeyRejectedSince
			step(time.Hour, badKey, "answered rejected")
			if s := r.Status(); !s.KeyRejectedSince.Equal(since) {
				t.Errorf("rejected since %v, want %v", s.KeyRejectedSince, since)
			}
			step(time.Hour, offline, "rejected unreachable")
			if s := r.Status(); s.UnreachableWhy != "no route to host" {
				t.Errorf("why = %q", s.UnreachableWhy)
			}
			step(time.Hour, nil, "answered")
			step(time.Hour, offline, "unreachable")
			clk.add(80 * time.Minute) // no try for a while: nobody knows
			if s := r.Status(); !s.AnsweredAt.IsZero() || !s.UnreachableSince.IsZero() {
				t.Errorf("long after the last try: %+v", s)
			}
		})
	}
}

// An older version queued reports for blocked connections alone. They have
// no evidence AbuseIPDB accepts, so they are cancelled, never sent.
func TestReportWithoutEvidenceIsCancelled(t *testing.T) {
	r, st, api, clk := setup(t, false)
	ctx := context.Background()
	ip := netip.MustParseAddr(attacker)
	for i := 0; i < 12; i++ {
		_ = st.InsertEvent(ctx, event.Event{Time: clk.now(), IP: ip, Source: event.SourceUFW, Kind: event.KindBlocked,
			Port: 1000 + i, Detail: "TCP"})
	}
	if _, err := st.UpsertPending(ctx, attacker, []int{14}, event.SourceUFW, clk.now(), clk.now()); err != nil {
		t.Fatal(err)
	}
	clk.add(3 * time.Minute)
	if err := r.ProcessDue(ctx); err != nil {
		t.Fatal(err)
	}
	reps, _ := st.ReportsForIP(ctx, attacker)
	if api.calls != 0 || len(reps) != 1 || reps[0].Status != store.StatusCancelled || reps[0].Error == "" {
		t.Fatalf("calls = %d, report = %+v", api.calls, reps)
	}
	// It was never reported, so a real attack is reported as usual.
	if last, _ := st.LastReported(ctx, attacker); !last.IsZero() {
		t.Fatalf("counted as reported at %s", last)
	}
}

func TestBudget(t *testing.T) {
	r, st, api, clk := setup(t, false)
	r.Cfg.MaxReportsPerDay = 1
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(context.Background())

	ctx := context.Background()
	ip2 := netip.MustParseAddr("45.135.232.11")
	_ = st.InsertEvent(ctx, event.Event{Time: clk.now(), IP: ip2, Source: "ssh", Kind: event.KindScan})
	_ = r.Trigger(ctx, &detect.Trigger{IP: ip2, Source: "ssh", Categories: []int{14}, Time: clk.now()})
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(ctx)
	if len(api.reports) != 1 || r.Status().PauseReason == "" {
		t.Fatalf("budget not enforced: %v %+v", api.reports, r.Status())
	}
}

// attack stores one failed login from the attacker at the clock's time.
func attack(t *testing.T, st *store.Store, clk *clock) {
	t.Helper()
	if err := st.InsertEvent(context.Background(), event.Event{Time: clk.now(), IP: netip.MustParseAddr(attacker),
		Source: "ssh", Kind: event.KindAuthFail}); err != nil {
		t.Fatal(err)
	}
}

func withDefaultWaits(r *Reporter) {
	d := config.Default().AbuseIPDB
	r.Cfg.QuietPeriod, r.Cfg.MaxWait, r.Cfg.PendingMaxAge = d.QuietPeriod, d.MaxWait, d.PendingMaxAge
}

func TestWaitsForQuiet(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	ctx := context.Background()
	start := clk.now()
	trigger(t, r, st, clk, "ssh", 18, 22)
	// Still attacking every 10 minutes for 3 hours: nothing is sent.
	for i := 0; i < 18; i++ {
		clk.add(10 * time.Minute)
		attack(t, st, clk)
		if err := r.ProcessDue(ctx); err != nil || len(api.reports) != 0 {
			t.Fatalf("sent while the address was active (%s in): %v %v", clk.now().Sub(start), err, api.reports)
		}
	}
	lastAttack := clk.now()
	// Just under 6 hours of quiet is not enough.
	clk.add(6*time.Hour - time.Minute)
	_ = r.ProcessDue(ctx)
	if len(api.reports) != 0 {
		t.Fatal("sent before 6 hours of quiet")
	}
	// The dashboard's estimate agrees.
	reps, _ := st.ReportsForIP(ctx, attacker)
	if got := r.SendTime(reps[0], lastAttack); !got.Equal(lastAttack.Add(6 * time.Hour)) {
		t.Fatalf("SendTime = %v, want %v", got, lastAttack.Add(6*time.Hour))
	}
	clk.add(2 * time.Minute)
	if err := r.ProcessDue(ctx); err != nil || len(api.reports) != 1 {
		t.Fatalf("not sent after 6 hours of quiet: %v %v", err, api.reports)
	}
	if !api.times[0].Equal(start) {
		t.Errorf("timestamp = %v, want the start of the activity %v", api.times[0], start)
	}
	reps, _ = st.ReportsForIP(ctx, attacker)
	if reps[0].EventCount != 19 || !reps[0].FirstSeen.Equal(start) || !reps[0].LastSeen.Equal(lastAttack) {
		t.Fatalf("report = %+v", reps[0])
	}
	if !strings.Contains(reps[0].Comment, "Activity 2026-12-03 14:00 to 17:00 UTC (3h 0m): 19 events, active in 4 of 4 hours") ||
		!strings.Contains(reps[0].Comment, "19 failed logins over 3h 0m") {
		t.Fatalf("comment = %s", reps[0].Comment)
	}
}

func TestMaxWaitForNonStopAttacker(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	ctx := context.Background()
	start := clk.now()
	trigger(t, r, st, clk, "ssh", 18, 22)
	for clk.now().Sub(start) < 30*time.Hour && len(api.reports) == 0 {
		clk.add(10 * time.Minute)
		attack(t, st, clk)
		if err := r.ProcessDue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(api.reports) != 1 {
		t.Fatal("a non-stop attacker was never reported")
	}
	if took := clk.now().Sub(start); took != 24*time.Hour {
		t.Fatalf("reported after %s, want 24h", took)
	}
	reps, _ := st.ReportsForIP(ctx, attacker)
	if reps[0].EventCount != 145 || !strings.Contains(reps[0].Comment, "(24h 0m): 145 events, active in 25 of 25 hours") {
		t.Fatalf("report = %+v", reps[0])
	}
}

func TestExpiresAfterMaxWaitPlusPendingAge(t *testing.T) {
	r, st, api, clk := setup(t, false)
	withDefaultWaits(r)
	api.err = &abuseipdb.APIError{Status: http.StatusUnauthorized, Detail: "bad key"}
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(2 * time.Hour)
	_ = r.ProcessDue(context.Background()) // rejected key: paused, stays pending
	clk.add(45 * time.Hour)                // created 47h ago: still within 24h + 24h
	r.pausedUntil = time.Time{}
	_ = r.ProcessDue(context.Background())
	if reps, _ := st.ReportsForIP(context.Background(), attacker); reps[0].Status != store.StatusPending {
		t.Fatalf("expired too early: %+v", reps[0])
	}
	clk.add(2 * time.Hour)
	r.pausedUntil = time.Time{}
	_ = r.ProcessDue(context.Background())
	if reps, _ := st.ReportsForIP(context.Background(), attacker); reps[0].Status != store.StatusExpired {
		t.Fatalf("status = %s, want expired", reps[0].Status)
	}
}

// When AbuseIPDB's own count (from the last response's headers) says the
// account has no reports left, nothing is sent, not even a request, until
// the reset; the report waits in the queue. This holds across a restart,
// because the count is stored.
func TestNoReportWhenAccountLimitReached(t *testing.T) {
	r, st, api, clk := setup(t, false)
	ctx := context.Background()
	reset := clk.now().Add(10 * time.Hour)
	if err := st.SaveQuota(ctx, abuseipdb.EndpointReport,
		abuseipdb.Quota{Limit: 3000, Remaining: 0, ResetAt: reset}, clk.now()); err != nil {
		t.Fatal(err)
	}
	trigger(t, r, st, clk, "ssh", 18, 22)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(ctx)
	if api.calls != 0 {
		t.Fatalf("made %d report requests with no quota left", api.calls)
	}
	if s := r.Status(); !s.PausedUntil.Equal(reset) || s.PauseReason == "" {
		t.Fatalf("status = %+v, want paused until %v", s, reset)
	}

	// A restart forgets the in-memory pause, but the stored count still stops it.
	r2 := &Reporter{Store: st, API: api, Cfg: r.Cfg, Logger: r.Logger, Now: clk.now}
	r2.Init()
	clk.add(time.Hour)
	_ = r2.ProcessDue(ctx)
	if api.calls != 0 {
		t.Fatal("reported after a restart with no quota left")
	}
	if reps, _ := st.ReportsForIP(ctx, attacker); reps[0].Status != store.StatusPending {
		t.Fatalf("queued report was dropped: %+v", reps[0])
	}

	// After AbuseIPDB's reset the stored count is stale, and the report goes out.
	clk.t = reset.Add(time.Second)
	_ = r2.ProcessDue(ctx)
	if len(api.reports) != 1 {
		t.Fatalf("not sent after the reset: calls=%d", api.calls)
	}
}

// Some quota left: reports go out normally.
func TestReportsWhileAccountQuotaRemains(t *testing.T) {
	r, st, api, clk := setup(t, false)
	ctx := context.Background()
	_ = st.SaveQuota(ctx, abuseipdb.EndpointReport,
		abuseipdb.Quota{Limit: 3000, Remaining: 1, ResetAt: clk.now().Add(time.Hour)}, clk.now())
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(ctx)
	if len(api.reports) != 1 {
		t.Fatalf("reports = %v", api.reports)
	}
}

// Lookups respect AbuseIPDB's own count too, and never use more than is left.
func TestNoLookupsWhenAccountLimitReached(t *testing.T) {
	r, st, api, clk := setup(t, true) // dry run: reports are recorded, then looked up
	ctx := context.Background()
	trigger(t, r, st, clk, "ssh", 18)
	clk.add(3 * time.Minute)
	_ = r.ProcessDue(ctx)
	reset := clk.now().Add(5 * time.Hour)
	_ = st.SaveQuota(ctx, abuseipdb.EndpointCheck, abuseipdb.Quota{Limit: 1000, Remaining: 0, ResetAt: reset}, clk.now())
	if err := r.EnrichOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if api.checks != 0 || !r.Status().ChecksPausedTill.Equal(reset) {
		t.Fatalf("checks=%d status=%+v", api.checks, r.Status())
	}
	clk.t = reset.Add(time.Minute)
	if err := r.EnrichOnce(ctx); err != nil || api.checks != 1 {
		t.Fatalf("no lookup after the reset: checks=%d err=%v", api.checks, err)
	}
}
