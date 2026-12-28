package sources

import (
	"context"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
)

// Mail server messages. Mail usernames are often real addresses of real
// users, so none of them are ever kept. The patterns start at the start of
// the message, because clients choose some of the text that follows, such as
// the HELO name in Postfix's "reject" lines; see splitSyslog.
var (
	// Postfix: "warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: ...".
	// The host part (a checked DNS name or "unknown") cannot contain "[",
	// so the address is the first bracketed value.
	postfixFail = regexp.MustCompile(`^warning: [^\[\s]*\[([0-9A-Fa-f:.]+)\](?::\d+)?: SASL \S+ authentication failed`)
	// Postfix, a successful SMTP AUTH login: "4F2A1B: client=host[203.0.113.7], sasl_method=PLAIN, sasl_username=…".
	postfixOK = regexp.MustCompile(`^\w+: client=[^\[\s]*\[([0-9A-Fa-f:.]+)\](?::\d+)?, sasl_method=\S+, sasl_username=`)
	// Dovecot: "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<…>, method=PLAIN, rip=…".
	dovecotLogin = regexp.MustCompile(`^(imap|pop3|submission|managesieve|lmtp)-login: (.*)$`)
	// What comes before the first "<" is Dovecot's own; the username is in user=<…>.
	dovecotFail = regexp.MustCompile(`^[^<]*\(auth failed, (\d+) attempts`)
	// rip=… : the last one on the line is Dovecot's own. Anything before it
	// may sit inside user=<…>, which the client chose.
	dovecotRIP = regexp.MustCompile(`, rip=([0-9A-Fa-f:.]+)`)
)

// ParseMail parses one message of a mail server: failed logins become
// auth_fail events, successful ones login_ok. program wrote the message. n is
// how many logins the message stands for.
func ParseMail(program, msg string, cfg *config.Mail) (ev event.Event, n int) {
	msg, n = unrepeat(msg)
	ev.Source = event.SourceMail
	var ip string
	if strings.HasSuffix(program, "/smtpd") {
		if m := postfixFail.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Detail, ip = event.KindAuthFail, "smtp", m[1]
			if strings.Contains(program, "/submission") {
				ev.Detail = "submission"
			}
		} else if m := postfixOK.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Detail, ip = event.KindLoginOK, "smtp", m[1]
		}
	}
	if program == "dovecot" {
		if m := dovecotLogin.FindStringSubmatch(msg); m != nil {
			if rips := dovecotRIP.FindAllStringSubmatch(m[2], -1); len(rips) > 0 {
				ev.Detail, ip = m[1], rips[len(rips)-1][1]
			}
			if strings.HasPrefix(m[2], "Login: ") {
				ev.Kind = event.KindLoginOK
			} else if f := dovecotFail.FindStringSubmatch(m[2]); f != nil {
				// One connection, several passwords.
				ev.Kind, n = event.KindAuthFail, min(n*parseCount(f[1]), maxRepeat)
			}
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || ev.Kind == "" { // e.g. disconnected without trying, or a TLS error
		return event.Event{}, 0
	}
	ev.IP = addr.Unmap()
	if ev.Kind == event.KindAuthFail {
		ev.Rule, ev.Categories = event.RuleMail, cfg.Categories
	} else {
		ev.ByPassword, n = true, 1
	}
	return ev, n
}

// Mail follows a mail server's log (Postfix, Dovecot).
type Mail struct {
	Cfg     *config.Mail
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time
}

// Run blocks until ctx is cancelled.
func (m *Mail) Run(ctx context.Context) error {
	handle := func(program, msg string, at time.Time) {
		ev, n := ParseMail(program, msg, m.Cfg)
		ev.Time = at
		for range n {
			m.Out <- ev
			m.Health.Seen(event.SourceMail, ev.Time, false)
		}
	}
	if m.Cfg.Mode == "journald" {
		j := &journal{Bin: m.Cfg.Journalctl, What: "Postfix and Dovecot", Name: event.SourceMail,
			Health: m.Health, Offsets: m.Offsets, Logger: m.Logger, Now: m.Now,
			// A pattern finds only units that have logged something before.
			Args: []string{"--unit=postfix.service", "--unit=postfix@-.service", "--unit=dovecot.service",
				"--unit=postfix*", "--unit=dovecot*"}}
		return j.Run(ctx, handle)
	}
	f := &tail.Follower{Path: m.Cfg.Path, FromStart: m.Cfg.FromStart, Offsets: m.Offsets, Logger: m.Logger,
		Now: m.Now, Time: syslogTime,
		OnState: func(ok bool, msg string) { m.Health.Set(event.SourceMail, ok, msg) }}
	f.Run(ctx, func(line string, at time.Time) {
		if program, msg, ok := splitSyslog(line); ok {
			handle(program, msg, at)
		}
	})
	return nil
}
