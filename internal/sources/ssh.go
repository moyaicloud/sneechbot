// Package sources turns log lines and honeypot connections into events.
package sources

import (
	"context"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
)

// sshKind is what one sshd message says about a connection.
type sshKind int

const (
	sshMadeUp   sshKind = iota // the account does not exist; logged once per connection
	sshPassword                // a wrong password
	sshRefused                 // a failure without a password, e.g. a key
	sshOver                    // the connection ended before a login
	sshAccepted                // a successful login
	sshScan                    // no SSH handshake
)

// sshRules maps sshd's messages (OpenSSH 5 to 10). IP and PORT stand for the
// client's address.
//
// The client chooses the username, so it could contain a copy of any of
// these messages with someone else's address. Every pattern therefore starts
// at the start of the message, and one that has to skip a made-up username
// ends at the end of it: what sshd wrote itself comes last.
var sshRules = compileSSH([]sshRule{
	{kind: sshMadeUp, pattern: `Invalid user (?P<user>.*?) from IP(?: port PORT)?$`},
	// sshd also writes "invalid user" for an existing account that may not
	// log in (AllowUsers, DenyUsers). Only "Invalid user" above, with a
	// capital I, says that the account does not exist.
	{kind: sshPassword, pattern: `Failed (?:password|keyboard-interactive\S*) for (?:invalid user .*|\S*) from IP port PORT ssh2$`},
	{kind: sshRefused, pattern: `Failed \S+ for \S+ from IP port PORT ssh2\b`},
	{kind: sshOver, pattern: `(?:error: )?maximum authentication attempts exceeded for .* from IP port PORT ssh2$`, failed: true},
	{kind: sshOver, pattern: `(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .* IP port PORT$`, failed: true},
	{kind: sshOver, pattern: `(?:Connection (?:closed|reset) by|Disconnected from) IP port PORT$`},
	// The account exists, so its name has no space and no fake " from X".
	{kind: sshAccepted, pattern: `Accepted (?:password|publickey|keyboard-interactive/pam|hostbased|gssapi-with-mic) for \S+ from IP port PORT ssh2\b`},
	{kind: sshScan, pattern: `Did not receive identification string from IP(?: port PORT)?$`, why: "no SSH identification string"},
	{kind: sshScan, pattern: `banner exchange: Connection from IP port PORT: (?:invalid format|could not read protocol version)`, why: "invalid SSH banner"},
	{kind: sshScan, pattern: `Bad protocol version identification .* from IP(?: port PORT)?$`, why: "bad protocol version"},
	{kind: sshScan, pattern: `Unable to negotiate with IP port PORT: no matching`, why: "no matching key exchange (scanner)"},
})

type sshRule struct {
	kind    sshKind
	pattern string
	why     string // detail of a scan
	failed  bool   // sshOver: the client had started to log in
	re      *regexp.Regexp
}

func compileSSH(rules []sshRule) []sshRule {
	r := strings.NewReplacer("IP", `(?P<ip>[0-9A-Fa-f:.]+(?:%\S+)?)`, "PORT", `(?P<port>\d+)`)
	for i := range rules {
		rules[i].re = regexp.MustCompile(`^` + r.Replace(rules[i].pattern))
	}
	return rules
}

// sshMsg is one parsed sshd message.
type sshMsg struct {
	*sshRule
	client netip.AddrPort // port 0 if sshd did not log it
	user   string         // the made-up username (sshMadeUp)
}

// parseSSH parses one sshd message, without the syslog header.
func parseSSH(msg string) (sshMsg, bool) {
	msg = strings.TrimSuffix(strings.TrimSpace(msg), " [preauth]")
	for i := range sshRules {
		r := &sshRules[i]
		m := r.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		get := func(name string) string {
			if i := r.re.SubexpIndex(name); i > 0 {
				return m[i]
			}
			return ""
		}
		ip, err := netip.ParseAddr(get("ip"))
		if err != nil {
			return sshMsg{}, false
		}
		port, _ := strconv.ParseUint(get("port"), 10, 16)
		return sshMsg{sshRule: r, client: netip.AddrPortFrom(ip.Unmap().WithZone(""), uint16(port)), user: get("user")}, true
	}
	return sshMsg{}, false
}

// Connections are remembered this long after their last line. sshd itself
// ends one after 2 minutes without a login (LoginGraceTime).
const (
	sshConnAge  = 15 * time.Minute
	maxSSHConns = 10_000
)

// sshConn is what is known about one connection.
type sshConn struct {
	seen   time.Time
	user   string // the made-up username
	madeUp bool
	tried  bool // a password was tried, and counted
	failed bool // something failed, but no password was tried yet
}

// sshCounter turns sshd's messages into events. sshd writes up to four lines
// about one failed login, and one line can stand for several; the counter
// makes one event per password tried. A connection that ends without one,
// such as with a refused key, counts once.
type sshCounter struct {
	cfg   *config.SSH
	conns map[netip.AddrPort]*sshConn
	swept time.Time
}

func newSSHCounter(cfg *config.SSH) *sshCounter {
	return &sshCounter{cfg: cfg, conns: map[netip.AddrPort]*sshConn{}}
}

// line counts one line of a log file.
func (c *sshCounter) line(line string, at time.Time) []event.Event {
	program, msg, ok := splitSyslog(line)
	if !ok || (program != "sshd" && program != "sshd-session" && program != "sshd-auth") {
		return nil
	}
	return c.message(msg, at)
}

// message counts one sshd message, logged at the given time.
func (c *sshCounter) message(msg string, at time.Time) []event.Event {
	msg, n := unrepeat(msg)
	m, ok := parseSSH(msg)
	if !ok {
		return nil
	}
	out := c.sweep(at)
	switch m.kind {
	case sshScan:
		ev := event.Event{Time: at, IP: m.client.Addr(), Source: event.SourceSSH, Kind: event.KindScan,
			Rule: event.RuleSSHScan, Categories: c.cfg.ScanCategories, Detail: m.why}
		return append(out, slices.Repeat([]event.Event{ev}, n)...)
	case sshAccepted:
		delete(c.conns, m.client)
		// No rule, no categories: a login is never counted.
		return append(out, event.Event{Time: at, IP: m.client.Addr(), Source: event.SourceSSH, Kind: event.KindLoginOK,
			ByPassword: strings.HasPrefix(msg, "Accepted password ") || strings.HasPrefix(msg, "Accepted keyboard-interactive"),
			Detail:     "logged in"})
	}

	conn := c.conn(m.client)
	if m.kind == sshMadeUp {
		if conn.failed { // an earlier connection from the same port, whose end was not logged
			out = append(out, c.failure(m.client, conn, event.DetailAbandoned))
		}
		*conn = sshConn{seen: at, madeUp: true, failed: true, user: SanitizeText(m.user, 32)}
		return out
	}
	conn.seen = at
	switch m.kind {
	case sshPassword:
		conn.tried, conn.failed = true, false
		out = append(out, slices.Repeat([]event.Event{c.failure(m.client, conn, "failed login")}, n)...)
	case sshRefused:
		conn.failed = !conn.tried
	case sshOver:
		if conn.failed || (m.failed && !conn.tried) {
			out = append(out, c.failure(m.client, conn, event.DetailAbandoned))
		}
		delete(c.conns, m.client)
	}
	return out
}

// conn finds what is known about a connection, or starts with nothing.
func (c *sshCounter) conn(client netip.AddrPort) *sshConn {
	if conn := c.conns[client]; conn != nil {
		return conn
	}
	conn := &sshConn{}
	// OpenSSH before 7.4 writes "Invalid user" without the port.
	noPort := netip.AddrPortFrom(client.Addr(), 0)
	if old := c.conns[noPort]; old != nil {
		conn = old
		delete(c.conns, noPort)
	}
	if len(c.conns) < maxSSHConns {
		c.conns[client] = conn
	}
	return conn
}

func (c *sshCounter) failure(client netip.AddrPort, conn *sshConn, detail string) event.Event {
	ev := event.Event{Time: conn.seen, IP: client.Addr(), Source: event.SourceSSH, Kind: event.KindAuthFail,
		Rule: event.RuleSSHAuth, Categories: c.cfg.Categories, Detail: detail}
	if conn.madeUp {
		ev.Kind, ev.Key = event.KindInvalidUser, conn.user
		if c.cfg.IncludeUsernames == "invalid_only" {
			ev.Username = conn.user
		}
		if detail != event.DetailAbandoned {
			ev.Detail = "invalid user"
		}
	}
	return ev
}

// sweep forgets connections whose end was never logged, and counts the ones
// that failed without a password.
func (c *sshCounter) sweep(now time.Time) []event.Event {
	if d := now.Sub(c.swept); d >= 0 && d < time.Minute {
		return nil
	}
	c.swept = now
	var out []event.Event
	for client, conn := range c.conns {
		if now.Sub(conn.seen) > sshConnAge {
			if conn.failed {
				out = append(out, c.failure(client, conn, event.DetailAbandoned))
			}
			delete(c.conns, client)
		}
	}
	return out
}

// SSH watches sshd logs.
type SSH struct {
	Cfg     *config.SSH
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time
}

// Run blocks until ctx is cancelled.
func (s *SSH) Run(ctx context.Context) error {
	c := newSSHCounter(s.Cfg)
	send := func(evs []event.Event) {
		for _, ev := range evs {
			s.Out <- ev
			s.Health.Seen(event.SourceSSH, ev.Time, false)
		}
	}
	if s.Cfg.Mode == "journald" {
		// Matches on the same field are ORed by journalctl.
		j := &journal{Bin: s.Cfg.Journalctl, What: "sshd", Name: event.SourceSSH,
			Health: s.Health, Offsets: s.Offsets, Logger: s.Logger, Now: s.Now,
			Args: []string{"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth"}}
		return j.Run(ctx, func(_, msg string, at time.Time) { send(c.message(msg, at)) })
	}
	f := &tail.Follower{
		Path:      s.Cfg.Path,
		FromStart: s.Cfg.FromStart,
		Offsets:   s.Offsets,
		Logger:    s.Logger,
		Now:       s.Now,
		Time:      syslogTime,
		OnState:   func(ok bool, msg string) { s.Health.Set(event.SourceSSH, ok, msg) },
	}
	f.Run(ctx, func(line string, at time.Time) { send(c.line(line, at)) })
	return nil
}
