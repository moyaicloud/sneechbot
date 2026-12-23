package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/notify"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
)

func init() { time.Local = time.UTC } // messages contain local times

// alertTest runs the alerts with a simulated clock.
type alertTest struct {
	*alerts
	t   *testing.T
	clk time.Time
	rep reporter.Status
	got []string // "14:05 title | text | link"
}

func newAlertTest(t *testing.T, set func(*config.Notify)) *alertTest {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	x := &alertTest{t: t, clk: time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)}
	cfg := config.Default().Notify
	if set != nil {
		set(&cfg)
	}
	x.rep.AnsweredAt = x.clk
	x.start(&cfg, st)
	return x
}

// start is what happens when sneechbot starts, also for the second time.
func (x *alertTest) start(cfg *config.Notify, st *store.Store) {
	x.alerts = &alerts{cfg: cfg, store: st, health: event.NewHealth(), started: x.clk,
		abuse: func() reporter.Status { return x.rep }, now: func() time.Time { return x.clk },
		redact: reporter.NewRedactor([]string{"203.0.113.5", "my-host"}),
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		send: func(_ context.Context, m notify.Message) {
			line := x.clk.Format("15:04:05 ") + m.Title + " | " + strings.ReplaceAll(m.Text, "\n", " / ")
			if m.Link != "" {
				line += " | " + m.Link
			}
			x.got = append(x.got, line)
		}}
}

func (x *alertTest) restart() { x.start(x.cfg, x.store) }

// wait lets time pass, and checks which messages were sent. A long wait
// checks less often after a while, to be quick.
func (x *alertTest) wait(d time.Duration, want ...string) {
	x.t.Helper()
	x.got = nil
	step := time.Duration(0)
	for passed := time.Duration(0); passed < d; passed += step {
		if err := x.check(x.t.Context()); err != nil {
			x.t.Error(err)
		}
		switch {
		case passed < 10*time.Minute:
			step = alertEvery
		case passed < time.Hour:
			step = time.Minute
		default:
			step = 10 * time.Minute
		}
		step = min(step, d-passed)
		x.clk = x.clk.Add(step)
	}
	if got := strings.Join(x.got, "\n"); got != strings.Join(want, "\n") {
		x.t.Errorf("got:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func (x *alertTest) breakIn(ip, source, why string) {
	x.t.Helper()
	if _, err := x.store.AddBreakIn(x.t.Context(), ip, source, why, x.clk); err != nil {
		x.t.Fatal(err)
	}
	x.login(ip, source, true)
}

func (x *alertTest) login(ip, source string, password bool) {
	x.t.Helper()
	if err := x.store.RecordLogin(x.t.Context(), ip, source, password, x.clk); err != nil {
		x.t.Fatal(err)
	}
}

const answer = " / Was that you? Answer on the dashboard. If it wasn't, the dashboard says what to do now."

func TestBreakInAlert(t *testing.T) {
	x := newAlertTest(t, func(c *config.Notify) {
		c.ServerName, c.DashboardURL, c.NewLogin = "web1", "https://bot.example.com", true
	})
	x.breakIn("45.135.232.1", "ssh", "after 34 failed logins within 24 hours")
	x.wait(time.Hour, "14:00:00 Possible break-in (web1) | 45.135.232.1 logged in over SSH at 14:00, after 34 failed logins within 24 hours."+
		answer+" | https://bot.example.com/ip/45.135.232.1#break-in")

	x.breakIn("45.135.232.1", "ssh", "from an address with an earlier possible break-in") // the same warning
	x.wait(time.Hour)

	// Several within a minute share the second message.
	x.breakIn("45.135.232.2", "ssh", "after 12 failed logins within 24 hours")
	x.wait(20*time.Second, "16:00:00 Possible break-in (web1) | 45.135.232.2 logged in over SSH at 16:00, after 12 failed logins within 24 hours."+
		answer+" | https://bot.example.com/ip/45.135.232.2#break-in")
	x.breakIn("45.135.232.3", "ssh", "after 13 failed logins within 24 hours")
	x.breakIn("45.135.232.4", "mail", "after 14 failed logins within 24 hours")
	x.wait(time.Hour, "16:01:00 Possible break-ins from 2 addresses (web1) | 45.135.232.4 logged in to your mail server at 16:00, after 14 failed logins within 24 hours."+
		" / 45.135.232.3 logged in over SSH at 16:00, after 13 failed logins within 24 hours."+answer+" | https://bot.example.com/")

	x.restart()
	x.wait(time.Hour) // nothing twice
}

func TestBreakInAlertOff(t *testing.T) {
	x := newAlertTest(t, func(c *config.Notify) { c.BreakIn = false })
	x.breakIn("45.135.232.1", "ssh", "after 34 failed logins within 24 hours")
	x.wait(time.Hour)
	x.cfg.BreakIn = true
	x.restart()
	x.wait(time.Hour) // the owner did not want to hear about that one
	x.breakIn("45.135.232.2", "ssh", "after 34 failed logins within 24 hours")
	x.wait(time.Hour, "16:00:00 Possible break-in | 45.135.232.2 logged in over SSH at 16:00, after 34 failed logins within 24 hours."+answer)
}

func TestNewLoginAlert(t *testing.T) {
	x := newAlertTest(t, nil)
	x.login("198.51.100.1", "ssh", true)
	x.wait(time.Hour) // off by default
	x.cfg.NewLogin = true
	x.wait(time.Hour, "15:00:00 Login from a new address | 198.51.100.1 logged in over SSH with a password at 14:00.")
	x.login("198.51.100.1", "ssh", true)
	x.wait(time.Hour)
	x.login("198.51.100.2", "ssh", false)
	x.wait(20*time.Second, "17:00:00 Login from a new address | 198.51.100.2 logged in over SSH with a key at 17:00.")
	for i := range 12 {
		x.login(fmt.Sprintf("198.51.100.%d", 10+i), "mail", true)
	}
	var lines []string
	for i := range 10 {
		lines = append(lines, fmt.Sprintf("198.51.100.%d logged in to your mail server with a password at 17:00.", 10+i))
	}
	x.wait(time.Hour, "17:10:00 Logins from 12 new addresses | "+strings.Join(lines, " / ")+" / and 2 more")
}

func TestProblemAlerts(t *testing.T) {
	x := newAlertTest(t, nil)
	const denied = "open /var/log/auth.log: permission denied"
	const again = " / You get another message once it works again."
	h := func(name string, ok bool, msg string) { x.health.Set(name, ok, msg) }
	h("ssh", false, starting)
	h("mail", true, "")
	x.wait(10 * time.Minute) // still reading old lines
	h("ssh", false, denied)
	x.wait(4 * time.Minute)
	h("ssh", true, "")
	x.wait(2 * time.Minute) // it was only short
	h("ssh", false, denied)
	h("mail", false, "dial tcp 203.0.113.5:4001: no route to MY-HOST")
	x.wait(30*time.Minute, "14:21:00 Problem: mail log, SSH log | "+
		"mail log, since 14:16: dial tcp [redacted]:4001: no route to [redacted] / SSH log, since 14:16: "+denied+again)

	// A restart repeats nothing, and "starting" does not mean that it works.
	x.restart()
	h("ssh", false, starting)
	h("mail", true, "")
	x.wait(time.Minute)
	h("ssh", false, denied)
	x.wait(9*time.Minute, "14:47:00 Works again: mail log | mail log didn't work from 14:16 to 14:46.")
	h("ssh", true, "")
	x.wait(4*time.Minute, "14:57:00 Works again: SSH log | SSH log didn't work from 14:16 to 14:56.")

	// Now it comes and goes: at most one problem message an hour.
	x.clk = time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	x.got = nil
	var got []string
	for range 12 {
		h("ssh", false, denied)
		for range 7 * 6 {
			_ = x.check(t.Context())
			x.clk = x.clk.Add(alertEvery)
		}
		h("ssh", true, "")
		for range 3 * 6 {
			_ = x.check(t.Context())
			x.clk = x.clk.Add(alertEvery)
		}
	}
	for _, m := range x.got {
		title, _, _ := strings.Cut(m, " | ")
		got = append(got, title)
	}
	if s := strings.Join(got, ", "); s != "15:25:00 Problem: SSH log, 15:28:00 Works again: SSH log, 16:25:00 Problem: SSH log, 16:28:00 Works again: SSH log" {
		t.Errorf("coming and going: %s", s)
	}
}

// A decoy port says that it listens right after the start. Whether the
// firewall lets anyone through shows only with the first connection.
func TestDecoyPortAlert(t *testing.T) {
	x := newAlertTest(t, nil)
	const blocked = "the firewall blocks this port"
	x.health.Set("honeypot", true, "")
	x.health.Set("honeypot:23", false, blocked)
	x.wait(time.Hour, "14:05:00 Problem: decoy port 23 | decoy port 23, since 14:00: "+blocked+" / You get another message once it works again.")
	x.restart()
	x.health.Set("honeypot:23", true, "listening on :23")
	x.wait(time.Hour)
	x.health.Seen("honeypot:23", x.clk, false)
	x.wait(time.Hour, "16:01:00 Works again: decoy port 23 | decoy port 23 didn't work from 14:00 to 16:00.")

	// A port that is no longer in the settings is no problem any more.
	x.health.Set("honeypot:23", false, blocked)
	x.wait(10*time.Minute, "17:05:00 Problem: decoy port 23 | decoy port 23, since 17:00: "+blocked+" / You get another message once it works again.")
	x.restart()
	x.wait(10 * time.Minute)
	if len(x.s.Problems) != 0 {
		t.Errorf("problems = %v", x.s.Problems)
	}
}

func TestAbuseIPDBAlerts(t *testing.T) {
	x := newAlertTest(t, nil)
	x.wait(time.Minute)
	x.rep = reporter.Status{AnsweredAt: x.clk, KeyRejectedSince: x.clk}
	x.wait(time.Hour, "14:01:00 Problem: AbuseIPDB API key | AbuseIPDB API key, since 14:01: AbuseIPDB doesn't accept it, "+
		"so nothing is reported. Put a valid key into sneechbot.env and restart sneechbot. / You get another message once it works again.")
	x.restart()
	x.rep = reporter.Status{} // nobody knows yet
	x.wait(time.Hour)
	x.rep = reporter.Status{AnsweredAt: x.clk}
	x.wait(time.Minute+alertEvery, "16:02:00 Works again: AbuseIPDB API key | AbuseIPDB API key didn't work from 14:01 to 16:01.")

	x.rep = reporter.Status{UnreachableSince: x.clk.Add(-10 * time.Minute), UnreachableWhy: "dial tcp 203.0.113.5:4001->104.26.13.38:443: i/o timeout"}
	x.wait(time.Hour, "16:52:10 Problem: AbuseIPDB | AbuseIPDB, since 15:52: no connection: dial tcp [redacted]:4001->104.26.13.38:443: i/o timeout. "+
		"Reports wait and go out later. / You get another message once it works again.")
	x.rep = reporter.Status{} // the queue is empty, so nobody tries
	x.wait(time.Hour)
	x.rep = reporter.Status{AnsweredAt: x.clk}
	x.wait(2*time.Minute, "18:03:10 Works again: AbuseIPDB | AbuseIPDB didn't work from 15:52 to 18:02.")
}

func TestProblemAlertsOff(t *testing.T) {
	x := newAlertTest(t, func(c *config.Notify) { c.Problems = false })
	x.health.Set("ssh", false, "permission denied")
	x.wait(time.Hour)
	x.cfg.Problems = true
	x.restart()
	x.health.Set("ssh", false, "permission denied")
	x.wait(time.Hour, "15:00:00 Problem: SSH log | SSH log, since 14:00: permission denied / You get another message once it works again.")
	x.cfg.Problems = false
	x.restart()
	x.health.Set("ssh", true, "")
	x.wait(time.Hour)
}

func TestDailySummary(t *testing.T) {
	x := newAlertTest(t, func(c *config.Notify) { c.DashboardURL = "https://bot.example.com" })
	x.wait(17*time.Hour + 59*time.Minute + 50*time.Second) // until 07:59:50
	ctx := t.Context()
	var evs []event.Event
	for i := range 1200 {
		ev := sshFail(netip.AddrFrom4([4]byte{45, 8, 0, byte(i % 40)}), x.clk.Add(-time.Hour), "")
		if i%100 == 0 {
			ev.Source, ev.Kind = event.SourceUFW, event.KindBlocked
		}
		evs = append(evs, ev)
	}
	if err := x.store.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	for i, status := range []string{store.StatusSent, store.StatusSent, store.StatusDryRun, store.StatusFailed, ""} {
		ip := fmt.Sprintf("45.9.0.%d", i)
		if _, err := x.store.QueueReport(ctx, ip, []int{18}, "ssh", x.clk, x.clk, x.clk, x.clk); err != nil {
			t.Fatal(err)
		}
		due, _ := x.store.DuePending(ctx, x.clk, 1)
		if status != "" {
			if err := x.store.FinishReport(ctx, due[0].ID, store.Finish{Status: status, SentAt: x.clk}); err != nil {
				t.Fatal(err)
			}
		}
	}
	x.login("198.51.100.1", "ssh", false)
	x.wait(23*time.Hour, "08:00:00 Daily summary | Everything works. / In the last 24 hours: 2 reports sent, 1 waiting, 1 failed. / "+
		"1,200 events from 40 addresses: SSH 1,188, firewall 12. / Logins from new addresses: 198.51.100.1 (SSH) | https://bot.example.com/")

	// Stopped at the time of the next one: it comes 2 minutes after the start.
	// Then there is nothing for two days.
	x.clk = time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	x.restart()
	x.rep.DryRun = true
	x.breakIn("45.135.232.1", "ssh", "after 34 failed logins within 24 hours")
	x.health.Set("ssh", false, "permission denied")
	x.cfg.BreakIn, x.cfg.Problems = false, false
	x.wait(48*time.Hour,
		"11:02:00 Daily summary | Possible break-in, not answered yet: 45.135.232.1 / In the last 24 hours: 0 reports held back by dry run, 1 waiting. | https://bot.example.com/",
		"08:00:00 Daily summary | Possible break-in, not answered yet: 45.135.232.1 / Not working: SSH log: permission denied / In the last 24 hours: 0 reports held back by dry run, 1 waiting. | https://bot.example.com/",
		"08:00:00 Daily summary | Possible break-in, not answered yet: 45.135.232.1 / Not working: SSH log: permission denied / In the last 24 hours: 0 reports held back by dry run, 1 waiting. | https://bot.example.com/")

	x.cfg.DailySummary = false
	x.wait(48 * time.Hour)
}

// The time is the server's, also on the days when the clocks change.
func TestSummaryTimeZone(t *testing.T) {
	vienna, err := time.LoadLocation("Europe/Vienna")
	if err != nil {
		t.Skip(err)
	}
	old := time.Local
	time.Local = vienna
	defer func() { time.Local = old }()
	for _, c := range []struct{ at, now, want string }{
		{"08:00", "2026-12-23T06:59:59Z", "2026-12-22T07:00:00Z"},
		{"08:00", "2026-12-23T07:00:00Z", "2026-12-23T07:00:00Z"},
		{"08:00", "2026-07-01T06:00:00Z", "2026-07-01T06:00:00Z"},
		{"00:00", "2026-12-23T23:30:00Z", "2026-12-23T23:00:00Z"},
	} {
		now, _ := time.Parse(time.RFC3339, c.now)
		a := &alerts{cfg: &config.Notify{SummaryTime: c.at}}
		if got := a.summaryDue(now).UTC().Format(time.RFC3339); got != c.want {
			t.Errorf("%s at %s: due %s, want %s", c.at, c.now, got, c.want)
		}
	}
	// One summary a day, whatever the clocks do.
	for _, day := range []time.Time{time.Date(2026, 3, 28, 0, 0, 0, 0, vienna), time.Date(2026, 10, 24, 0, 0, 0, 0, vienna)} {
		a := &alerts{cfg: &config.Notify{SummaryTime: "02:30"}}
		n, last := 0, a.summaryDue(day)
		for now := day; now.Before(day.AddDate(0, 0, 3)); now = now.Add(5 * time.Minute) {
			if due := a.summaryDue(now); due.After(last) {
				n, last = n+1, due
			}
		}
		if n != 3 {
			t.Errorf("%s: %d summaries in 3 days", day.Format(time.DateOnly), n)
		}
	}
}

// From the log to the chat, through the whole program.
func TestAlertsEndToEnd(t *testing.T) {
	t.Parallel()
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- string(body)
		_, _ = io.WriteString(w, `{"id":"1"}`)
	}))
	defer srv.Close()
	var lines []string
	now := time.Now().Add(-time.Minute)
	for range 12 {
		lines = append(lines, failLine("45.135.232.9", now))
	}
	lines = append(lines, strings.Replace(failLine("45.135.232.9", now), "Failed", "Accepted", 1))
	cfg := logConfig(t, lines...)
	runUntil(t, cfg, 12) // without alerts: the warning is only on the dashboard

	cfg.Notify.NtfyURL = srv.URL + "/topic"
	a := appWith(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- a.Run(ctx) }()
	select {
	case m := <-got:
		if !strings.Contains(m, `"title":"Possible break-in"`) || !strings.Contains(m, "45.135.232.9 logged in over SSH") ||
			!strings.Contains(m, "after 12 failed logins") || strings.Contains(m, "root") {
			t.Errorf("message = %s", m)
		}
	case <-time.After(10 * time.Second):
		t.Error("no message")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	a.Close()
	runUntil(t, cfg, 1)
	if len(got) > 0 {
		t.Errorf("another message after a restart: %s", <-got)
	}
}
