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

// Mail server lines. Mail usernames are often real addresses of real
// users, so none of them are ever kept.
var (
	// Postfix: "warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: ...".
	// The host part (a checked DNS name or "unknown") cannot contain "[",
	// so the address is the first bracketed value.
	postfixFail = regexp.MustCompile(`warning: [^\[\s]*\[([0-9A-Fa-f:.]+)\]: SASL \S+ authentication failed`)
	// Postfix, a successful SMTP AUTH login: "client=host[203.0.113.7], sasl_method=PLAIN, sasl_username=…".
	postfixOK = regexp.MustCompile(`client=[^\[\s]*\[([0-9A-Fa-f:.]+)\], sasl_method=\S+, sasl_username=`)
	// Dovecot: "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<…>, method=PLAIN, rip=…".
	dovecotLogin = regexp.MustCompile(`\b(imap|pop3|submission|managesieve|lmtp)-login: (.*)$`)
	// rip=… : the last one on the line is Dovecot's own. Anything before it
	// may sit inside user=<…>, which the client chose.
	dovecotRIP = regexp.MustCompile(`, rip=([0-9A-Fa-f:.]+)`)
)

// ParseMailLine parses one mail server log line (or journal message):
// failed logins become auth_fail events, successful ones login_ok.
func ParseMailLine(line string, cfg *config.Mail) (event.Event, bool) {
	ev := event.Event{Source: event.SourceMail}
	switch {
	case postfixFail.MatchString(line):
		ev.Kind, ev.Detail = event.KindAuthFail, "smtp"
		if strings.Contains(line, "postfix/submission") {
			ev.Detail = "submission"
		}
		return withIP(ev, postfixFail.FindStringSubmatch(line)[1], cfg)
	case postfixOK.MatchString(line):
		ev.Kind, ev.Detail = event.KindLoginOK, "smtp"
		return withIP(ev, postfixOK.FindStringSubmatch(line)[1], cfg)
	}
	m := dovecotLogin.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	rips := dovecotRIP.FindAllStringSubmatch(m[2], -1)
	if len(rips) == 0 {
		return event.Event{}, false
	}
	rip := rips[len(rips)-1][1]
	msg := m[2]
	switch {
	case strings.HasPrefix(msg, "Login: "):
		ev.Kind = event.KindLoginOK
	case strings.Contains(msg, "(auth failed"):
		ev.Kind = event.KindAuthFail
	default:
		return event.Event{}, false // e.g. disconnected without trying, or a TLS error
	}
	ev.Detail = m[1]
	return withIP(ev, rip, cfg)
}

func withIP(ev event.Event, s string, cfg *config.Mail) (event.Event, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return event.Event{}, false
	}
	ev.IP = ip.Unmap()
	if ev.Kind == event.KindAuthFail {
		ev.Rule, ev.Categories = event.RuleMail, cfg.Categories
	}
	ev.ByPassword = ev.Kind == event.KindLoginOK
	return ev, true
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
	handle := func(line string) {
		ev, ok := ParseMailLine(line, m.Cfg)
		if !ok {
			return
		}
		ev.Time = m.Now()
		if event.Send(ctx, m.Out, ev) {
			m.Health.Seen(event.SourceMail, ev.Time, false)
		}
	}
	if m.Cfg.Mode == "journald" {
		j := &journal{Bin: m.Cfg.Journalctl, What: "Postfix and Dovecot", Name: event.SourceMail,
			Health: m.Health, Logger: m.Logger, Args: []string{"--unit=postfix*", "--unit=dovecot*"}}
		return j.Run(ctx, handle)
	}
	f := &tail.Follower{Path: m.Cfg.Path, FromStart: m.Cfg.FromStart, Offsets: m.Offsets, Logger: m.Logger,
		OnState: func(ok bool, msg string) { m.Health.Set(event.SourceMail, ok, msg) }}
	return f.Run(ctx, handle)
}
