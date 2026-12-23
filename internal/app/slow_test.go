package app

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

// madeUp is a try on an account that does not exist, as the SSH source sends it.
func madeUp(ip netip.Addr, at time.Time, user string) event.Event {
	ev := sshFail(ip, at, user)
	ev.Key = user
	return ev
}

// An attacker who tries once in a while never reaches 5 failures in 10
// minutes, but is caught by the daily rules.
func TestSlowAttackers(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.80")
	names := func(n int, detail string) []event.Event {
		var evs []event.Event
		for i := range n {
			ev := madeUp(ip, now.Add(-time.Duration(n-i)*3*time.Hour), fmt.Sprintf("user%d", i))
			if detail != "" {
				ev.Detail = detail
			}
			evs = append(evs, ev)
		}
		return evs
	}
	abandoned := failures(ip, 40, 30*time.Minute, now)
	mail := failures(ip, 40, 30*time.Minute, now)
	for i := range abandoned {
		abandoned[i].Detail = event.DetailAbandoned
		mail[i].Source, mail[i].Rule, mail[i].Categories = event.SourceMail, event.RuleMail, []int{18}
	}
	oneName := names(4, "")
	for i := range 12 {
		oneName = append(oneName, madeUp(ip, now.Add(-time.Duration(12-i)*15*time.Minute), "user0"))
	}
	for name, tc := range map[string]struct {
		evs   []event.Event
		queue bool
	}{
		"19 failures in a day":                       {failures(ip, 19, time.Hour, now), false},
		"20 failures in a day":                       {failures(ip, 20, time.Hour, now), true},
		"20 failures in 3 days":                      {failures(ip, 20, 4*time.Hour, now), false},
		"4 made-up usernames":                        {names(4, ""), false},
		"4 made-up usernames, 16 tries":              {oneName, false},
		"5 made-up usernames":                        {names(5, ""), true},
		"5 made-up usernames on a key-only server":   {names(5, event.DetailAbandoned), true},
		"your backup job with a broken key, all day": {abandoned, false},
		"40 mail failures in a day":                  {mail, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := newTestApp(t)
			a.Now = func() time.Time { return now }
			for _, ev := range tc.evs {
				a.Handle(ctx, ev)
			}
			cats := pendingIPs(t, a)[ip.String()]
			if tc.queue != (len(cats) == 2) {
				t.Errorf("live: queued with %v, want queued: %v", cats, tc.queue)
			}
			// The same after a restart in the middle: a fresh app that finds
			// all but the last event in its database.
			b := newTestApp(t)
			b.Now = a.Now
			last := len(tc.evs) - 1
			if err := b.Store.InsertEvents(ctx, tc.evs[:last]); err != nil {
				t.Fatal(err)
			}
			if err := b.Replay(ctx); err != nil {
				t.Fatal(err)
			}
			if got := pendingIPs(t, b); len(got) != 0 {
				t.Errorf("queued by the restart alone: %v", got)
			}
			b.Handle(ctx, tc.evs[last])
			if cats := pendingIPs(t, b)[ip.String()]; tc.queue != (len(cats) == 2) {
				t.Errorf("after a restart: queued with %v, want queued: %v", cats, tc.queue)
			}
		})
	}
}

func TestDailyRulesCanBeTurnedOff(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.81")
	cfg := newTestApp(t).Cfg
	cfg.Storage.Path = t.TempDir() + "/off.db"
	cfg.Sources.SSH.DailyThreshold, cfg.Sources.SSH.DailyUsernames = 0, 0
	a := appWith(t, cfg)
	for i := range 40 {
		a.Handle(context.Background(), madeUp(ip, now.Add(-time.Duration(40-i)*30*time.Minute), fmt.Sprintf("user%d", i)))
	}
	if got := pendingIPs(t, a); len(got) != 0 {
		t.Fatalf("queued: %v", got)
	}
}

// A report the owner cancelled must not come back with the next restart. The
// address counts from zero again.
func TestCancelledReportStaysCancelled(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	ip := netip.MustParseAddr("45.135.232.82")
	a := newTestApp(t)
	a.Now = func() time.Time { return now }
	for _, ev := range failures(ip, 20, time.Hour, now) {
		a.Handle(ctx, ev)
	}
	due, _ := a.Store.DuePending(ctx, now.Add(48*time.Hour), 10)
	if len(due) != 1 {
		t.Fatalf("queue = %+v", due)
	}
	if ok, err := a.Cancel(ctx, due[0].ID); err != nil || !ok {
		t.Fatalf("cancel: %v %v", ok, err)
	}
	now = now.Add(time.Hour)
	b := appWith(t, a.Cfg) // the restart
	b.Now = func() time.Time { return now }
	if err := b.Replay(ctx); err != nil {
		t.Fatal(err)
	}
	b.Handle(ctx, sshFail(ip, now, ""))
	if got := pendingIPs(t, b); len(got) != 0 {
		t.Fatalf("the cancelled report came back: %v", got)
	}
}
