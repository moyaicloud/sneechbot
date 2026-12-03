package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/moyaicloud/abusedbip-bot/internal/event"
)

var t0 = time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)

func ev(ip string, rule string, at time.Duration, cats ...int) event.Event {
	return event.Event{IP: netip.MustParseAddr(ip), Rule: rule, Source: "ssh", Time: t0.Add(at), Categories: cats}
}

func newDet() *Detector {
	return New(map[string]Rule{
		event.RuleSSHAuth:  {Threshold: 3, Window: 10 * time.Minute},
		event.RuleHoneypot: {Threshold: 1, Window: time.Hour},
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
	d.Observe(ev("45.135.232.10", event.RuleHoneypot, 0, 14, 23))
	d = newDet()
	tr := d.Observe(ev("45.135.232.10", event.RuleHoneypot, 0, 23, 14, 15))
	if tr == nil || len(tr.Categories) != 3 || tr.Categories[0] != 14 {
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
	if d.Tracked() != 1 {
		t.Fatalf("sweep did not expire old windows: %d", d.Tracked())
	}
}

func TestLateCategoriesRetrigger(t *testing.T) {
	d := newDet()
	if tr := d.Observe(ev("45.135.232.10", event.RuleHoneypot, 0, 14, 23)); tr == nil {
		t.Fatal("first hit should fire")
	}
	if tr := d.Observe(ev("45.135.232.10", event.RuleHoneypot, time.Second, 14, 23)); tr != nil {
		t.Fatal("same categories must not re-trigger")
	}
	tr := d.Observe(ev("45.135.232.10", event.RuleHoneypot, 2*time.Second, 14, 22))
	if tr == nil || len(tr.Categories) != 3 {
		t.Fatalf("new category should re-trigger with the union: %+v", tr)
	}
}
