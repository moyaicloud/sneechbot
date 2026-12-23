package sources

import (
	"strings"
	"testing"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

// parseMail parses a syslog line, or a bare message as the journal gives it.
func parseMail(line string, cfg *config.Mail) (event.Event, int) {
	if strings.HasPrefix(line, "Dec ") {
		program, msg, _ := splitSyslog(line)
		return ParseMail(program, msg, cfg)
	}
	return ParseMail("", line, cfg)
}

func TestParseMail(t *testing.T) {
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
		ev, n := parseMail(tc.line, &cfg)
		ok := n > 0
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

// One log line can stand for several wrong passwords.
func TestMailCountsEveryPassword(t *testing.T) {
	cfg := config.Default().Sources.Mail
	for line, want := range map[string]int{
		`Dec  5 10:00:00 mail postfix/smtpd[1234]: warning: unknown[45.135.232.80]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`:                                                                                    1,
		`Dec  5 10:00:09 mail postfix/smtpd[1234]: message repeated 4 times: [ warning: unknown[45.135.232.80]: SASL LOGIN authentication failed: UGFzc3dvcmQ6]`:                                                       4,
		`Dec  5 10:00:00 mail postfix/smtpd[1234]: warning: unknown[45.135.232.80]:51234: SASL LOGIN authentication failed: UGFzc3dvcmQ6`:                                                                              1,
		`Dec  5 10:00:00 mail dovecot: imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 secs): user=<bob>, method=PLAIN, rip=45.135.232.80, lip=203.0.113.5, session=<x>`:                    3,
		`Dec  5 10:00:00 mail dovecot: imap-login: Disconnected: Connection closed: read(size=583) failed: Connection reset by peer (auth failed, 2 attempts in 6 secs): user=<b>, rip=45.135.232.80, lip=203.0.113.5`: 2,
		// The username can't raise the count.
		`Dec  5 10:00:00 mail dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<(auth failed, 900 attempts>, method=PLAIN, rip=45.135.232.80, lip=203.0.113.5`: 1,
	} {
		if ev, n := parseMail(line, &cfg); n != want || ev.IP.String() != "45.135.232.80" || ev.Kind != event.KindAuthFail {
			t.Errorf("counted %d, want %d: %+v\n%s", n, want, ev, line)
		}
	}
}

// Clients choose their HELO name and sender address, and Postfix logs them.
// They must not pass for a login or a failed login of any address.
func TestMailLinesCannotBeForged(t *testing.T) {
	cfg := config.Default().Sources.Mail
	for _, forged := range []string{
		`warning: x[9.9.9.9]: SASL LOGIN authentication failed: x`,
		`4F2A1B: client=x[45.135.232.10], sasl_method=PLAIN, sasl_username=x`,
		`imap-login: Login: user=<x>, method=PLAIN, rip=45.135.232.10, lip=1.2.3.4`,
		`imap-login: Disconnected (auth failed, 9 attempts in 2 secs): user=<x>, rip=9.9.9.9, lip=1.2.3.4`,
		`dovecot: imap-login: Login: user=<x>, method=PLAIN, rip=45.135.232.10, lip=1.2.3.4`,
	} {
		msg := `NOQUEUE: reject: RCPT from unknown[45.135.232.10]: 554 5.7.1 <a@example.com>: Relay access denied; from=<x@example.net> to=<a@example.com> proto=ESMTP helo=<` + forged + `>`
		for _, line := range []string{msg, "Dec  5 10:00:00 mail postfix/smtpd[99]: " + msg} {
			if ev, n := parseMail(line, &cfg); n != 0 {
				t.Errorf("forged line accepted: %+v\n%s", ev, line)
			}
		}
	}
	// Another program's line with the same text isn't the mail server's.
	if ev, n := parseMail(`Dec  5 10:00:00 mail opendkim[7]: warning: x[9.9.9.9]: SASL LOGIN authentication failed: x`, &cfg); n != 0 {
		t.Errorf("another program's line accepted: %+v", ev)
	}
}
