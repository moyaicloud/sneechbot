package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/store"
)

func sshFail(ip netip.Addr, at time.Time, user string) event.Event {
	ev := event.Event{Time: at, IP: ip, Source: event.SourceSSH, Kind: event.KindAuthFail,
		Rule: event.RuleSSHAuth, Categories: []int{18, 22}, Detail: "failed login"}
	if user != "" {
		ev.Kind, ev.Username, ev.Detail = event.KindInvalidUser, user, "invalid user"
	}
	return ev
}

func sshLogin(ip netip.Addr, at time.Time, password bool) event.Event {
	return event.Event{Time: at, IP: ip, Source: event.SourceSSH, Kind: event.KindLoginOK, ByPassword: password}
}

// failures returns n failed logins, spaced apart so that they stay under the
// rule of 5 in 10 minutes, ending just before end.
func failures(ip netip.Addr, n int, spacing time.Duration, end time.Time) []event.Event {
	var evs []event.Event
	for i := n; i > 0; i-- {
		evs = append(evs, sshFail(ip, end.Add(-time.Duration(i)*spacing), ""))
	}
	return evs
}

func openBreakIns(t *testing.T, a *App) []store.BreakIn {
	t.Helper()
	bs, err := a.Store.OpenBreakIns(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

// An attacker who guesses a password must not be treated as the owner: the
// queued report stays, later failures still count, and a warning opens.
func TestGuessedPasswordIsNotTrusted(t *testing.T) {
	for _, sameBatch := range []bool{false, true} {
		a := newTestApp(t)
		ctx := context.Background()
		now := time.Now().Truncate(time.Second)
		ip := netip.MustParseAddr("45.135.232.70")
		evs := failures(ip, 12, time.Second, now)
		if sameBatch {
			a.HandleBatch(ctx, append(evs, sshLogin(ip, now, true)))
		} else {
			a.HandleBatch(ctx, evs)
			a.HandleBatch(ctx, []event.Event{sshLogin(ip, now, true)})
		}
		if e, _ := a.Store.AllowlistGet(ctx, ip.String(), now); e != nil || a.allow.allowed(ip, now) {
			t.Fatalf("same batch %v: trusted after 12 failures: %+v", sameBatch, e)
		}
		if _, ok := pendingIPs(t, a)[ip.String()]; !ok {
			t.Fatalf("same batch %v: the report was cancelled", sameBatch)
		}
		bs := openBreakIns(t, a)
		if len(bs) != 1 || bs[0].IP != ip.String() || bs[0].Reason != "after 12 failed logins within 24 hours" || bs[0].Logins != 1 {
			t.Fatalf("same batch %v: break-ins = %+v", sameBatch, bs)
		}
		// It keeps being watched, and a second login, even with a key, joins
		// the same warning.
		a.HandleBatch(ctx, []event.Event{sshFail(ip, now.Add(time.Minute), ""), sshLogin(ip, now.Add(2*time.Minute), false)})
		if evs, _ := a.Store.EventsForIP(ctx, ip.String(), now.Add(time.Second), 10); len(evs) != 1 {
			t.Fatalf("same batch %v: later failure not recorded: %+v", sameBatch, evs)
		}
		if bs = openBreakIns(t, a); len(bs) != 1 || bs[0].Logins != 2 || a.allow.allowed(ip, now.Add(3*time.Minute)) {
			t.Fatalf("same batch %v: after a second login: %+v", sameBatch, bs)
		}
	}
}

func TestLoginJudgement(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.71")
	other := netip.MustParseAddr("45.135.232.72")
	names := func(n int) []event.Event {
		var evs []event.Event
		for i := 0; i < n; i++ {
			evs = append(evs, sshFail(ip, now.Add(-time.Duration(n-i)*time.Hour), string(rune('a'+i))))
		}
		return evs
	}
	abandoned := failures(ip, 30, 10*time.Minute, now)
	for i := range abandoned {
		abandoned[i].Detail = event.DetailAbandoned
	}
	reported := func(ago time.Duration) func(*App) {
		return func(a *App) {
			ctx := context.Background()
			if _, err := a.Store.UpsertPending(ctx, ip.String(), []int{18}, "ssh", now.Add(-ago), now.Add(-ago)); err != nil {
				t.Fatal(err)
			}
			due, _ := a.Store.DuePending(ctx, now, 10)
			if err := a.Store.FinishReport(ctx, due[0].ID, store.Finish{Status: store.StatusDryRun, SentAt: now.Add(-ago)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, tc := range map[string]struct {
		prepare  func(*App)
		evs      []event.Event
		password bool
		trusted  bool
	}{
		"no failures":                      {nil, nil, true, true},
		"9 typos":                          {nil, failures(ip, 9, time.Hour, now), true, true},
		"10 failures in a day":             {nil, failures(ip, 10, time.Hour, now), true, false},
		"10 failures, but a key":           {nil, failures(ip, 10, time.Hour, now), false, true},
		"10 failures over two days":        {nil, failures(ip, 10, 5*time.Hour, now), true, true},
		"10 failures by someone else":      {nil, failures(other, 10, time.Hour, now), true, true},
		"4 made-up usernames":              {nil, names(4), true, true},
		"5 made-up usernames":              {nil, names(5), true, false},
		"backup job with a broken key":     {nil, abandoned, true, true},
		"reported last week":               {reported(7 * 24 * time.Hour), nil, true, false},
		"reported last week, but a key":    {reported(7 * 24 * time.Hour), nil, false, true},
		"address reported 40 days earlier": {reported(40 * 24 * time.Hour), nil, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestApp(t)
			ctx := context.Background()
			if tc.prepare != nil {
				tc.prepare(a)
			}
			a.HandleBatch(ctx, tc.evs)
			a.HandleBatch(ctx, []event.Event{sshLogin(ip, now, tc.password)})
			if got := a.allow.allowed(ip, now); got != tc.trusted {
				t.Errorf("trusted = %v, want %v", got, tc.trusted)
			}
			if got := len(openBreakIns(t, a)); (got == 0) != tc.trusted {
				t.Errorf("%d warnings", got)
			}
		})
	}
}

func TestAnswerThatWasMe(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.73")
	a.HandleBatch(ctx, append(failures(ip, 15, time.Second, now), sshLogin(ip, now, true)))
	bs := openBreakIns(t, a)
	if len(bs) != 1 {
		t.Fatalf("break-ins = %+v", bs)
	}
	if ok, err := a.ThatWasMe(ctx, bs[0].ID); err != nil || !ok {
		t.Fatalf("that was me: %v %v", ok, err)
	}
	if len(openBreakIns(t, a)) != 0 || !a.allow.allowed(ip, now) || len(pendingIPs(t, a)) != 0 {
		t.Fatalf("after the answer: warnings %v, trusted %v, queue %v", openBreakIns(t, a), a.allow.allowed(ip, now), pendingIPs(t, a))
	}
	// The next logins raise no new warning.
	a.HandleBatch(ctx, []event.Event{sshLogin(ip, now.Add(time.Hour), true)})
	if len(openBreakIns(t, a)) != 0 {
		t.Fatal("warned again about a confirmed address")
	}
	if ok, err := a.ThatWasMe(ctx, bs[0].ID); err != nil || ok {
		t.Fatalf("answered twice: %v %v", ok, err)
	}
}

func TestAnswerNotMe(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	a.Now = func() time.Time { return now }
	ip := netip.MustParseAddr("45.135.232.74")
	// One try an hour: under every threshold, so nothing is queued yet.
	a.HandleBatch(ctx, failures(ip, 11, time.Hour, now))
	a.HandleBatch(ctx, []event.Event{sshLogin(ip, now, true)})
	bs := openBreakIns(t, a)
	if len(bs) != 1 || len(pendingIPs(t, a)) != 0 {
		t.Fatalf("break-ins %+v, queue %v", bs, pendingIPs(t, a))
	}
	if ok, err := a.NotMe(ctx, bs[0].ID); err != nil || !ok {
		t.Fatalf("not me: %v %v", ok, err)
	}
	if len(openBreakIns(t, a)) != 0 || a.allow.allowed(ip, now) {
		t.Fatal("the warning stayed, or the address is trusted")
	}
	if cats := pendingIPs(t, a)[ip.String()]; len(cats) != 2 || cats[0] != 18 || cats[1] != 22 {
		t.Fatalf("a confirmed attacker was not queued: %v", cats)
	}
	// It never earns trust: a login weeks later, even with a key the attacker
	// left behind, warns again.
	now = now.Add(20 * 24 * time.Hour)
	a.HandleBatch(ctx, []event.Event{sshLogin(ip, now, false)})
	if bs := openBreakIns(t, a); len(bs) != 1 || a.allow.allowed(ip, now) {
		t.Fatalf("later login with a key: %+v", bs)
	}
}

// Without login trust, the warning still works.
func TestBreakInWithTrustTurnedOff(t *testing.T) {
	a := newTestApp(t)
	a.Cfg.Trust.SuccessfulLogins = false
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.75")
	a.HandleBatch(ctx, append(failures(ip, 12, time.Second, now), sshLogin(ip, now, true)))
	if len(openBreakIns(t, a)) != 1 {
		t.Fatal("no warning")
	}
}
