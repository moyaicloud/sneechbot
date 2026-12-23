// Package event defines the detection event that flows from sources to the
// detector, and a small registry sources use to publish their health.
package event

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Source names.
const (
	SourceSSH      = "ssh"
	SourceFail2ban = "fail2ban"
	SourceHoneypot = "honeypot"
	SourceUFW      = "ufw"
	SourceWeb      = "web"
	SourceMail     = "mail"
)

// Event kinds.
const (
	KindAuthFail    = "auth_fail"     // failed login for an existing (or unknown) account
	KindInvalidUser = "invalid_user"  // login attempt for an account that does not exist
	KindScan        = "scan"          // connection that never completed a protocol handshake
	KindBan         = "ban"           // fail2ban banned the address
	KindConnect     = "connect"       // honeypot connection that sent nothing
	KindProbe       = "probe"         // honeypot connection that sent data
	KindLogin       = "login_attempt" // credentials typed at a honeypot login prompt
	KindBlocked     = "blocked"       // new connection attempt blocked by the firewall
	KindLoginOK     = "login_ok"      // successful login: usually the owner (see app.handleLogin)
	KindExploit     = "exploit"       // an exploit attempt or attack tool (web, HTTP decoy)
	KindSuspicious  = "suspicious"    // a web request that only looks like an attack
)

// DetailAbandoned is the Detail of a KindAuthFail event for a connection that
// gave up before trying a password.
const DetailAbandoned = "authentication abandoned"

// Rules group events for threshold counting in the detector. Firewall events
// have none: a blocked packet never became a connection, and AbuseIPDB accepts
// reports of completed TCP connections only.
const (
	RuleSSHAuth  = "ssh_auth"
	RuleSSHDay   = "ssh_day"   // failed logins in a day, for slow attackers
	RuleSSHNames = "ssh_names" // different made-up usernames in a day
	RuleSSHScan  = "ssh_scan"
	RuleFail2ban = "fail2ban"
	RuleHoneypot = "honeypot"
	RuleWeb      = "web"
	RuleMail     = "mail_auth"
)

// Event is one observation of suspicious activity from an address.
type Event struct {
	Time       time.Time
	IP         netip.Addr
	Source     string
	Kind       string
	Rule       string // the detector rule that counts it; empty = record only
	Port       int    // honeypot or blocked port, 0 otherwise
	Username   string // only set for KindInvalidUser
	Detail     string // short, already-sanitised context (jail name, payload, reason)
	Categories []int  // AbuseIPDB categories this event supports
	// Key, when set, is what "distinct" counting counts instead of Port,
	// e.g. the path of a web probe.
	Key string
	// ByPassword is set on a KindLoginOK event when a password was used. An
	// attacker can guess a password, but not a key.
	ByPassword bool
}

// Emit sends ev on ch without blocking. It reports false when the channel is
// full, so a network flood cannot make the honeypot pile up memory.
func Emit(ch chan<- Event, ev Event) bool {
	select {
	case ch <- ev:
		return true
	default:
		return false
	}
}

// Send delivers ev on ch, waiting while the pipeline is busy. Log sources use
// it: the log file is already a buffer, so they slow down instead of losing
// events. It reports false only when ctx is cancelled.
func Send(ctx context.Context, ch chan<- Event, ev Event) bool {
	select {
	case ch <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}

// Status is the health of one source or sub-source (e.g. one honeypot port).
type Status struct {
	Name      string    `json:"name"`
	OK        bool      `json:"ok"`
	Message   string    `json:"message"`
	LastEvent time.Time `json:"last_event,omitzero"`
	Events    uint64    `json:"events"`
	Dropped   uint64    `json:"dropped"`
}

// Health is a concurrency-safe registry of source statuses.
type Health struct {
	mu sync.Mutex
	m  map[string]*Status
}

// NewHealth returns an empty registry.
func NewHealth() *Health { return &Health{m: map[string]*Status{}} }

func (h *Health) get(name string) *Status {
	s, ok := h.m[name]
	if !ok {
		s = &Status{Name: name}
		h.m[name] = s
	}
	return s
}

// Set records the current state of a source.
func (h *Health) Set(name string, ok bool, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.get(name)
	s.OK, s.Message = ok, msg
}

// Seen records that a source produced an event; dropped marks it as lost
// because the pipeline was saturated.
func (h *Health) Seen(name string, t time.Time, dropped bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.get(name)
	if dropped {
		s.Dropped++
		return
	}
	s.Events++
	if t.After(s.LastEvent) {
		s.LastEvent = t
	}
}

// Snapshot returns a copy of all statuses sorted by name.
func (h *Health) Snapshot() []Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Status, 0, len(h.m))
	for _, s := range h.m {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
