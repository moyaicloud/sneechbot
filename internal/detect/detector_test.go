package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

var t0 = time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)

func ev(ip string, rule string, at time.Duration, cats ...int) event.Event {
	return event.Event{IP: netip.MustParseAddr(ip), Rule: rule, Source: "ssh", Time: t0.Add(at), Categories: cats}
}

// hp is a honeypot event on port with the given kind.
func hp(ip string, at time.Duration, port int, kind string, cats ...int) event.Event {
	return event.Event{IP: netip.MustParseAddr(ip), Rule: event.RuleHoneypot, Source: event.SourceHoneypot,
		Kind: kind, Port: port, Time: t0.Add(at), Categories: cats}
}

func newDet() *Detector {
	return New(map[string]Rule{
		event.RuleSSHAuth: {Threshold: 3, Window: 10 * time.Minute},
		// The honeypot defaults: 2 ports, 3 connections or a login attempt.
		event.RuleHoneypot: {Threshold: 3, Window: 24 * time.Hour, MinPorts: 2, InstantKinds: []string{event.KindLogin}},
	}, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}, false)
}

func TestThresholdFiresOnce(t *testing.T) {
	d := newDet()
	var fired int
	for i := 0; i < 6; i++ {
		if tr := d.Observe(ev("45.135.232.10", event.RuleSSHAuth, time.Duration(i)*time.Minute, 18, 22)); tr != nil {
			fired++
			if tr.Count != 3 {
				t.Fatalf("fired at count %d", tr.Count)
			}
		}
	}
	if fired != 1 {
		t.Fatalf("fired %d times, want 1", fired)
	}
}

func TestWindowExpires(t *testing.T) {
	d := newDet()
	d.Observe(ev("45.135.232.10", event.RuleSSHAuth, 0))
	d.Observe(ev("45.135.232.10", event.RuleSSHAuth, time.Minute))
	// Third attempt after the window: counting restarts, no trigger.
	if tr := d.Observe(ev("45.135.232.10", event.RuleSSHAuth, 11*time.Minute)); tr != nil {
		t.Fatal("fired across an expired window")
	}
	d.Observe(ev("45.135.232.10", event.RuleSSHAuth, 12*time.Minute))
	if tr := d.Observe(ev("45.135.232.10", event.RuleSSHAuth, 13*time.Minute)); tr == nil {
		t.Fatal("did not fire in the new window")
	}
}

func TestCategoriesMerged(t *testing.T) {
	d := newDet()
	d.Observe(hp("45.135.232.10", 0, 2323, event.KindConnect, 23, 14))
	tr := d.Observe(hp("45.135.232.10", time.Minute, 2222, event.KindConnect, 14, 22))
	if tr == nil || len(tr.Categories) != 3 || tr.Categories[0] != 14 || tr.Categories[2] != 23 {
		t.Fatalf("categories = %+v", tr)
	}
}

func TestIgnored(t *testing.T) {
	d := newDet()
	for ip, want := range map[string]bool{
		"8.8.8.8":         true, // user ignore list
		"10.1.2.3":        true,
		"192.168.1.1":     true,
		"127.0.0.1":       true,
		"100.64.1.1":      true, // CGNAT
		"203.0.113.9":     true, // documentation
		"169.254.1.1":     true,
		"fe80::1":         true,
		"2001:db8::1":     true,
		"::ffff:10.0.0.1": true,
		"45.135.232.10":   false,
		"2a01:4f8::1":     false,
	} {
		if got := d.IsIgnored(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsIgnored(%s) = %v, want %v", ip, got, want)
		}
	}
	p := New(nil, nil, true)
	if p.IsIgnored(netip.MustParseAddr("127.0.0.1")) {
		t.Error("allowPrivate should not ignore loopback")
	}
}

func TestSweepAndCap(t *testing.T) {
	d := newDet()
	d.maxTracked = 2
	d.Observe(ev("45.135.232.1", event.RuleSSHAuth, 0))
	d.Observe(ev("45.135.232.2", event.RuleSSHAuth, 0))
	d.Observe(ev("45.135.232.3", event.RuleSSHAuth, 0))
	if d.Tracked() != 2 || d.Untracked != 1 {
		t.Fatalf("tracked=%d untracked=%d", d.Tracked(), d.Untracked)
	}
	d.Observe(ev("45.135.232.4", event.RuleSSHAuth, 30*time.Minute))
	d.Observe(ev("45.135.232.4", event.RuleSSHAuth, 32*time.Minute))
	if d.Tracked() != 1 {
		t.Fatalf("sweep did not expire old windows: %d", d.Tracked())
	}
}

// Lines from yesterday are read while others attack right now. The live
// events must not end the windows of the old ones.
func TestOldLogBesideLiveEvents(t *testing.T) {
	d := newDet()
	var fired *Trigger
	for i := range 3 {
		d.Observe(ev("45.135.232.1", event.RuleSSHAuth, 24*time.Hour+time.Duration(i)*2*time.Minute))
		fired = d.Observe(ev("45.135.232.2", event.RuleSSHAuth, time.Duration(i)*time.Minute))
	}
	if fired == nil || fired.Count != 3 {
		t.Fatalf("3 failures within 2 minutes, trigger = %+v", fired)
	}
}

func TestLateCategoriesRetrigger(t *testing.T) {
	d := newDet()
	d.Observe(hp("45.135.232.10", 0, 2323, event.KindConnect, 14, 23))
	if tr := d.Observe(hp("45.135.232.10", time.Second, 5555, event.KindConnect, 14, 23)); tr == nil {
		t.Fatal("second port should fire")
	}
	if tr := d.Observe(hp("45.135.232.10", 2*time.Second, 5555, event.KindProbe, 14, 23)); tr != nil {
		t.Fatal("same categories must not re-trigger")
	}
	tr := d.Observe(hp("45.135.232.10", 3*time.Second, 2222, event.KindConnect, 14, 22))
	if tr == nil || len(tr.Categories) != 3 || tr.Reason != "new categories" {
		t.Fatalf("new category should re-trigger with the union: %+v", tr)
	}
	// A login attempt after the rule fired adds Brute-Force to the queued report.
	tr = d.Observe(hp("45.135.232.10", 4*time.Second, 2323, event.KindLogin, 14, 18, 23))
	if tr == nil || len(tr.Categories) != 4 {
		t.Fatalf("login attempt should add category 18: %+v", tr)
	}
}

func TestHoneypotSingleHitNotReported(t *testing.T) {
	d := newDet()
	if tr := d.Observe(hp("45.135.232.10", 0, 2222, event.KindConnect, 14, 22)); tr != nil {
		t.Fatalf("one connection to one port fired: %+v", tr)
	}
	if tr := d.Observe(hp("45.135.232.10", time.Hour, 2222, event.KindProbe, 14, 22)); tr != nil {
		t.Fatalf("two connections to one port fired: %+v", tr)
	}
	// The third connection, hours later but inside the 24h window, fires.
	tr := d.Observe(hp("45.135.232.10", 20*time.Hour, 2222, event.KindConnect, 14, 22))
	if tr == nil || tr.Count != 3 || tr.Reason != "3 events" {
		t.Fatalf("third connection: %+v", tr)
	}
}

func TestHoneypotTwoPorts(t *testing.T) {
	d := newDet()
	d.Observe(hp("45.135.232.10", 0, 2222, event.KindConnect, 14, 22))
	tr := d.Observe(hp("45.135.232.10", 5*time.Hour, 5555, event.KindConnect, 14, 23))
	if tr == nil || tr.Reason != "2 ports" || tr.Count != 2 {
		t.Fatalf("second port: %+v", tr)
	}
	// Different addresses never add up.
	if tr := d.Observe(hp("45.135.232.11", 5*time.Hour, 2323, event.KindConnect, 14, 23)); tr != nil {
		t.Fatalf("other address fired: %+v", tr)
	}
}

func TestHoneypotLoginFiresAtOnce(t *testing.T) {
	d := newDet()
	tr := d.Observe(hp("45.135.232.10", 0, 2323, event.KindLogin, 14, 18, 23))
	if tr == nil || tr.Reason != event.KindLogin || len(tr.Categories) != 3 {
		t.Fatalf("login attempt: %+v", tr)
	}
}

func TestHoneypotWindowExpires(t *testing.T) {
	d := newDet()
	d.Observe(hp("45.135.232.10", 0, 2222, event.KindConnect, 14, 22))
	// 25h later the first hit no longer counts: a second port alone is one hit.
	if tr := d.Observe(hp("45.135.232.10", 25*time.Hour, 5555, event.KindConnect, 14, 23)); tr != nil {
		t.Fatalf("fired across an expired window: %+v", tr)
	}
}

func TestPortsIgnoredWithoutMinPorts(t *testing.T) {
	d := newDet()
	// SSH events carry no port rule: two events stay below the threshold of 3.
	a, b := ev("45.135.232.10", event.RuleSSHAuth, 0), ev("45.135.232.10", event.RuleSSHAuth, time.Second)
	a.Port, b.Port = 22, 2222
	d.Observe(a)
	if tr := d.Observe(b); tr != nil {
		t.Fatalf("ports counted for a rule without MinPorts: %+v", tr)
	}
}

// rulePorts is a rule that counts only distinct ports.
const rulePorts = "ports"

// Such a rule fires on distinct ports only: hammering one port, however
// often, never does.
func TestPortsOnlyRule(t *testing.T) {
	d := New(map[string]Rule{rulePorts: {Window: 24 * time.Hour, MinPorts: 10}}, nil, false)
	blocked := func(ip string, at time.Duration, port int) event.Event {
		return event.Event{IP: netip.MustParseAddr(ip), Rule: rulePorts, Source: event.SourceHoneypot,
			Kind: event.KindConnect, Port: port, Time: t0.Add(at), Categories: []int{14}}
	}
	for i := 0; i < 500; i++ {
		if tr := d.Observe(blocked("45.135.232.10", time.Duration(i)*time.Minute, 8080)); tr != nil {
			t.Fatalf("one port fired after %d hits: %+v", i+1, tr)
		}
	}
	for p := 1; p <= 9; p++ {
		if tr := d.Observe(blocked("45.135.232.11", time.Duration(p)*time.Hour, 1000+p)); tr != nil {
			t.Fatalf("fired at %d ports", p)
		}
	}
	tr := d.Observe(blocked("45.135.232.11", 20*time.Hour, 3389))
	if tr == nil || tr.Reason != "10 ports" || !tr.FirstSeen.Equal(t0.Add(time.Hour)) {
		t.Fatalf("10th port: %+v", tr)
	}
}

func TestEvictsStaleSingleHitsWhenFull(t *testing.T) {
	d := New(map[string]Rule{rulePorts: {Window: 24 * time.Hour, MinPorts: 10}}, nil, false)
	d.maxTracked = 3
	hit := func(ip string, at time.Duration, port int) {
		d.Observe(event.Event{IP: netip.MustParseAddr(ip), Rule: rulePorts, Port: port, Time: t0.Add(at)})
	}
	hit("45.135.232.1", 0, 1)              // one-off
	hit("45.135.232.2", 0, 1)              // comes back
	hit("45.135.232.2", time.Minute, 2)    //
	hit("45.135.232.3", 90*time.Minute, 1) // recent one-off
	hit("45.135.232.4", 2*time.Hour, 1)    // table full: .1 is evicted
	if d.Tracked() != 3 || d.Untracked != 0 {
		t.Fatalf("tracked=%d untracked=%d", d.Tracked(), d.Untracked)
	}
	if _, ok := d.state[key{netip.MustParseAddr("45.135.232.2"), rulePorts}]; !ok {
		t.Fatal("a returning address was evicted")
	}
}
