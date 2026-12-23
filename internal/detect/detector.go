// Package detect decides when activity from an address is worth reporting.
package detect

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/event"
)

// Rule decides when events from one address trigger a report. Within
// Window, the first of these fires it:
//   - Threshold events (when Threshold > 0);
//   - events on MinPorts different ports (when MinPorts > 0);
//   - one event whose Kind is listed in InstantKinds.
type Rule struct {
	Threshold int
	Window    time.Duration
	MinPorts  int
	// Noun names what MinPorts counts in the trigger reason ("ports" if
	// empty).
	Noun         string
	InstantKinds []string
}

// Trigger asks the reporter to report an address.
type Trigger struct {
	IP         netip.Addr
	Source     string
	Rule       string
	Categories []int
	Count      int
	Time       time.Time // the event that fired the rule
	FirstSeen  time.Time // the first event counted in the rule's window
	// Reason says what fired the rule, e.g. "3 events" or "2 ports".
	Reason string
}

type key struct {
	ip   netip.Addr
	rule string
}

type window struct {
	start time.Time
	last  time.Time
	count int
	keys  []string // distinct ports or keys, at most the rule's MinPorts
	cats  []int
	fired bool
	sweep int // the detector's sweep count when it last changed
}

// Detector counts events per address and rule. It is safe for concurrent
// use: the pipeline feeds it, and dashboard actions can make it forget.
type Detector struct {
	mu           sync.Mutex
	rules        map[string]Rule
	ignore       []netip.Prefix
	allowPrivate bool
	maxTracked   int
	state        map[key]*window
	lastSweep    time.Time
	sweeps       int
	lastEvict    time.Time
	Ignored      uint64 // events from ignored addresses
	Untracked    uint64 // events not counted because the table was full
}

// New returns a detector. ignore lists addresses never to report;
// allowPrivate disables the built-in private/reserved filter (testing only).
func New(rules map[string]Rule, ignore []netip.Prefix, allowPrivate bool) *Detector {
	return &Detector{
		rules:        rules,
		ignore:       ignore,
		allowPrivate: allowPrivate,
		maxTracked:   100_000,
		state:        map[key]*window{},
	}
}

// reserved holds ranges AbuseIPDB will not accept or that cannot be the
// source of real Internet abuse, beyond what netip classifies itself.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved + broadcast
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
}

// IsReportable reports whether ip is a public unicast address.
func IsReportable(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsLinkLocalMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Ignored reports whether events from ip should be dropped entirely.
func (d *Detector) IsIgnored(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range d.ignore {
		if p.Contains(ip) {
			return true
		}
	}
	if d.allowPrivate {
		return !ip.IsValid()
	}
	return !IsReportable(ip)
}

// Observe counts ev and returns a trigger the first time its rule's threshold
// is reached within the window. The caller must check IsIgnored first.
func (d *Detector) Observe(ev event.Event) *Trigger {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ev.Time.Sub(d.lastSweep) > time.Minute {
		d.sweep(ev.Time)
	}
	r, ok := d.rules[ev.Rule]
	if !ok {
		return nil
	}
	k := key{ev.IP.Unmap(), ev.Rule}
	w := d.state[k]
	if w == nil || ev.Time.Sub(w.start) > r.Window {
		if w == nil && len(d.state) >= d.maxTracked {
			d.evictStale(ev.Time)
		}
		if w == nil && len(d.state) >= d.maxTracked {
			d.Untracked++
			return nil
		}
		w = &window{start: ev.Time}
		d.state[k] = w
	}
	w.count++
	w.last, w.sweep = ev.Time, d.sweeps
	if r.MinPorts > 0 && len(w.keys) < r.MinPorts {
		k := ev.Key
		if k == "" && ev.Port > 0 {
			k = strconv.Itoa(ev.Port)
		}
		if k != "" && !slices.Contains(w.keys, k) {
			w.keys = append(w.keys, k)
		}
	}
	before := len(w.cats)
	w.cats = abuseipdb.MergeCategories(w.cats, ev.Categories)
	// After firing, only re-trigger when the event adds categories, so the
	// queued report picks them up (e.g. a second honeypot port).
	if w.fired && len(w.cats) == before {
		return nil
	}
	reason := "new categories"
	if !w.fired {
		switch {
		case slices.Contains(r.InstantKinds, ev.Kind):
			reason = ev.Kind
		case r.MinPorts > 0 && len(w.keys) >= r.MinPorts:
			noun := r.Noun
			if noun == "" {
				noun = "ports"
			}
			reason = fmt.Sprintf("%d %s", len(w.keys), noun)
		case r.Threshold > 0 && w.count >= r.Threshold:
			reason = fmt.Sprintf("%d events", w.count)
		default:
			return nil
		}
	}
	w.fired = true
	return &Trigger{
		IP:         k.ip,
		Source:     ev.Source,
		Rule:       ev.Rule,
		Categories: w.cats,
		Count:      w.count,
		Time:       ev.Time,
		FirstSeen:  w.start,
		Reason:     reason,
	}
}

// Tracked returns how many (address, rule) windows are held in memory.
func (d *Detector) Tracked() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.state)
}

// Forget drops everything counted for ip, for example once it is trusted.
func (d *Detector) Forget(ip netip.Addr) {
	ip = ip.Unmap()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.state {
		if k.ip == ip {
			delete(d.state, k)
		}
	}
}

// evictStale makes room when the table is full: it drops addresses seen
// only once, over an hour ago, that never reached a threshold. Decoy ports
// on a busy network bring many such one-off addresses; dropping them keeps
// room for the ones that come back.
func (d *Detector) evictStale(now time.Time) {
	if now.Sub(d.lastEvict) < time.Minute {
		return // at most once a minute: each pass scans the whole table
	}
	d.lastEvict = now
	for k, w := range d.state {
		if !w.fired && w.count == 1 && now.Sub(w.last) > time.Hour {
			delete(d.state, k)
		}
	}
}

// sweep drops windows that are over. One that changed since the last sweep
// stays: its events may come from an old log that is being read right now,
// while others happen live.
func (d *Detector) sweep(now time.Time) {
	d.lastSweep = now
	d.sweeps++
	for k, w := range d.state {
		if r, ok := d.rules[k.rule]; !ok || now.Sub(w.start) > r.Window && w.sweep < d.sweeps-1 {
			delete(d.state, k)
		}
	}
}
