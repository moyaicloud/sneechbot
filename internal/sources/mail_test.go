package sources

import (
	"testing"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

func TestParseMailLine(t *testing.T) {
	cfg := config.Default().Sources.Mail
	for _, tc := range []struct {
		name, line, ip, kind, detail string
	}{
		{"postfix SASL failure", `Dec  5 10:00:00 mail postfix/smtpd[1234]: warning: unknown[45.135.232.80]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`,
			"45.135.232.80", event.KindAuthFail, "smtp"},
		{"postfix with hostname", `Dec  5 10:00:00 mail postfix/smtpd[1234]: warning: host-80.example.net[45.135.232.80]: SASL PLAIN authentication failed: authentication failure`,
			"45.135.232.80", event.KindAuthFail, "smtp"},
		{"postfix submission", `Dec  5 10:00:00 mail postfix/submission/smtpd[99]: warning: unknown[2001:db8::80]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`,
			"2001:db8::80", event.KindAuthFail, "submission"},
		{"postfix journal message", `warning: unknown[45.135.232.80]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`,
			"45.135.232.80", event.KindAuthFail, "smtp"},
		{"postfix login", `Dec  5 10:00:00 mail postfix/submission/smtpd[99]: 4FA2B1C2D3: client=home.example.org[198.51.100.5], sasl_method=PLAIN, sasl_username=alice@example.com`,
			"198.51.100.5", event.KindLoginOK, "smtp"},
		{"dovecot imap failure", `Dec  5 10:00:00 mail dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<alice@example.com>, method=PLAIN, rip=45.135.232.81, lip=203.0.113.5, TLS, session=<abc>`,
			"45.135.232.81", event.KindAuthFail, "imap"},
		{"dovecot 2.3 wording", `Dec  5 10:00:00 mail dovecot: pop3-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 secs): user=<bob>, method=PLAIN, rip=45.135.232.81, lip=203.0.113.5, session=<x>`,
			"45.135.232.81", event.KindAuthFail, "pop3"},
		{"dovecot aborted login", `Dec  5 10:00:00 mail dovecot: imap-login: Aborted login (auth failed, 1 attempts in 4 secs): user=<x>, method=LOGIN, rip=45.135.232.82, lip=203.0.113.5, TLS`,
			"45.135.232.82", event.KindAuthFail, "imap"},
		{"dovecot login", `Dec  5 10:00:00 mail dovecot: imap-login: Login: user=<alice@example.com>, method=PLAIN, rip=198.51.100.5, lip=203.0.113.5, mpid=4242, TLS, session=<y>`,
			"198.51.100.5", event.KindLoginOK, "imap"},
		// The username is chosen by the client: a fake rip inside it must
		// not be taken for the real address, which Dovecot writes last.
		{"dovecot injected rip", `Dec  5 10:00:00 mail dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, method=PLAIN, rip=1.2.3.4, lip=5.6.7.8>, method=PLAIN, rip=45.135.232.83, lip=203.0.113.5, TLS`,
			"45.135.232.83", event.KindAuthFail, "imap"},
		{"dovecot no auth attempt", `Dec  5 10:00:00 mail dovecot: imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=45.135.232.84, lip=203.0.113.5, TLS handshaking`,
			"", "", ""},
		{"dovecot auth duplicate line", `Dec  5 10:00:00 mail dovecot: auth: passwd-file(alice,45.135.232.81): unknown user`,
			"", "", ""},
		{"other postfix line", `Dec  5 10:00:00 mail postfix/smtpd[1]: connect from unknown[45.135.232.80]`,
			"", "", ""},
	} {
		ev, ok := ParseMailLine(tc.line, &cfg)
		if (tc.kind != "") != ok || (ok && (ev.IP.String() != tc.ip || ev.Kind != tc.kind || ev.Detail != tc.detail)) {
			t.Errorf("%s: ok=%v event=%+v, want %s %s %s", tc.name, ok, ev, tc.ip, tc.kind, tc.detail)
			continue
		}
		if !ok {
			continue
		}
		if ev.Source != event.SourceMail || ev.Username != "" {
			t.Errorf("%s: event = %+v (mail usernames must never be kept)", tc.name, ev)
		}
		if (ev.Kind == event.KindAuthFail) != (ev.Rule == event.RuleMail && len(ev.Categories) == 1 && ev.Categories[0] == 18) {
			t.Errorf("%s: rule/categories = %q %v", tc.name, ev.Rule, ev.Categories)
		}
	}
}
