package sources

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

func sshCfg() *config.SSH {
	c := config.Default().Sources.SSH
	return &c
}

var sshT0 = time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)

// countSSH feeds log lines to a fresh counter, one second apart. A line
// without a syslog header gets one.
func countSSH(cfg *config.SSH, lines ...string) []event.Event {
	c := newSSHCounter(cfg)
	var out []event.Event
	for i, l := range lines {
		if !strings.HasPrefix(l, "Dec ") && !strings.HasPrefix(l, "2026-") {
			l = "Dec 23 14:00:00 web1 sshd[812]: " + l
		}
		out = append(out, c.line(l, sshT0.Add(time.Duration(i)*time.Second))...)
	}
	return out
}

// describe writes events as "2 kind/username abandoned, 1 kind".
func describe(evs []event.Event) string {
	var labels []string
	n := map[string]int{}
	for _, ev := range evs {
		l := ev.Kind
		if ev.Username != "" {
			l += "/" + ev.Username
		}
		if ev.Detail == event.DetailAbandoned {
			l += " abandoned"
		}
		if n[l]++; n[l] == 1 {
			labels = append(labels, l)
		}
	}
	for i, l := range labels {
		labels[i] = fmt.Sprintf("%d %s", n[l], l)
	}
	return strings.Join(labels, ", ")
}

// Log lines written by a real OpenSSH 9.6 for logins that failed in known
// ways. Every password counts once; a connection without one counts once.
func TestCountSSHLogins(t *testing.T) {
	const ip = "45.135.232.10"
	for _, tc := range []struct {
		name  string
		want  string
		lines []string
	}{
		{"1 wrong password, real account", "1 auth_fail", []string{
			"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.135.232.10  user=alice",
			"Failed password for alice from 45.135.232.10 port 53541 ssh2",
			"Connection closed by authenticating user alice 45.135.232.10 port 53541 [preauth]"}},
		{"3 wrong passwords, real account", "3 auth_fail", []string{
			"Failed password for alice from 45.135.232.10 port 45971 ssh2",
			"Failed password for alice from 45.135.232.10 port 45971 ssh2",
			"Failed password for alice from 45.135.232.10 port 45971 ssh2",
			"Connection closed by authenticating user alice 45.135.232.10 port 45971 [preauth]",
			"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.135.232.10  user=alice"}},
		{"1 wrong password, made-up account", "1 invalid_user/nosuch1", []string{
			"Invalid user nosuch1 from 45.135.232.10 port 35253",
			"Failed password for invalid user nosuch1 from 45.135.232.10 port 35253 ssh2",
			"Connection closed by invalid user nosuch1 45.135.232.10 port 35253 [preauth]"}},
		{"3 wrong passwords, made-up account", "3 invalid_user/nosuch2", []string{
			"Invalid user nosuch2 from 45.135.232.10 port 43975",
			"pam_unix(sshd:auth): check pass; user unknown",
			"Failed password for invalid user nosuch2 from 45.135.232.10 port 43975 ssh2",
			"pam_unix(sshd:auth): check pass; user unknown",
			"Failed password for invalid user nosuch2 from 45.135.232.10 port 43975 ssh2",
			"Failed password for invalid user nosuch2 from 45.135.232.10 port 43975 ssh2",
			"Connection closed by invalid user nosuch2 45.135.232.10 port 43975 [preauth]"}},
		{"key only, real account", "1 auth_fail abandoned", []string{
			"Connection closed by authenticating user alice 45.135.232.10 port 40659 [preauth]"}},
		{"key only, made-up account", "1 invalid_user/nosuch3 abandoned", []string{
			"Invalid user nosuch3 from 45.135.232.10 port 58413",
			"Connection closed by invalid user nosuch3 45.135.232.10 port 58413 [preauth]"}},
		// The account is real, so its name is never kept.
		{"3 wrong passwords, account not in AllowUsers", "3 auth_fail", []string{
			"User bob from 45.135.232.10 not allowed because not listed in AllowUsers",
			"Failed password for invalid user bob from 45.135.232.10 port 40543 ssh2",
			"Failed password for invalid user bob from 45.135.232.10 port 40543 ssh2",
			"Failed password for invalid user bob from 45.135.232.10 port 40543 ssh2",
			"Connection closed by invalid user bob 45.135.232.10 port 40543 [preauth]"}},
		{"key only, account not in AllowUsers", "1 auth_fail abandoned", []string{
			"User bob from 45.135.232.10 not allowed because not listed in AllowUsers",
			"Connection closed by invalid user bob 45.135.232.10 port 40543 [preauth]"}},
		{"rsyslog merged 5 repeats", "6 auth_fail", []string{
			"Failed password for root from 45.135.232.10 port 51869 ssh2",
			"message repeated 5 times: [ Failed password for root from 45.135.232.10 port 51869 ssh2]",
			"error: maximum authentication attempts exceeded for root from 45.135.232.10 port 51869 ssh2 [preauth]",
			"Disconnecting authenticating user root 45.135.232.10 port 51869: Too many authentication failures [preauth]",
			"PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.135.232.10  user=root"}},
		{"rsyslog merged 2 repeats, made-up account", "3 invalid_user/x", []string{
			"Invalid user x from 45.135.232.10 port 51870",
			"Failed password for invalid user x from 45.135.232.10 port 51870 ssh2",
			"message repeated 2 times: [ Failed password for invalid user x from 45.135.232.10 port 51870 ssh2]",
			"Connection closed by invalid user x 45.135.232.10 port 51870 [preauth]"}},
		{"3 keys, then 2 passwords (older OpenSSH logs refused keys)", "2 auth_fail", []string{
			"Failed publickey for alice from 45.135.232.10 port 50413 ssh2: ED25519 SHA256:abc",
			"Failed password for alice from 45.135.232.10 port 50413 ssh2",
			"Failed password for alice from 45.135.232.10 port 50413 ssh2",
			"Connection closed by authenticating user alice 45.135.232.10 port 50413 [preauth]"}},
		{"6 keys", "1 auth_fail abandoned", []string{
			"Failed publickey for alice from 45.135.232.10 port 50414 ssh2: ED25519 SHA256:abc",
			"Failed publickey for alice from 45.135.232.10 port 50414 ssh2: ED25519 SHA256:def",
			"error: maximum authentication attempts exceeded for alice from 45.135.232.10 port 50414 ssh2 [preauth]",
			"Disconnecting authenticating user alice 45.135.232.10 port 50414: Too many authentication failures [preauth]"}},
		{"connection reset", "1 auth_fail abandoned", []string{
			"Connection reset by authenticating user root 45.135.232.10 port 50415 [preauth]"}},
		{"keyboard-interactive", "2 auth_fail", []string{
			"Failed keyboard-interactive/pam for root from 45.135.232.10 port 50416 ssh2",
			"Failed keyboard-interactive/pam for root from 45.135.232.10 port 50416 ssh2"}},
		{"\"none\" is not a try", "1 invalid_user/x", []string{
			"Invalid user x from 45.135.232.10 port 50417",
			"Failed none for invalid user x from 45.135.232.10 port 50417 ssh2",
			"Failed password for invalid user x from 45.135.232.10 port 50417 ssh2",
			"Connection closed by invalid user x 45.135.232.10 port 50417 [preauth]"}},
		{"wrong password, then the right one", "1 auth_fail, 1 login_ok", []string{
			"Failed password for alice from 45.135.232.10 port 46397 ssh2",
			"Accepted password for alice from 45.135.232.10 port 46397 ssh2",
			"Received disconnect from 45.135.232.10 port 46397:11: disconnected by user",
			"Disconnected from user alice 45.135.232.10 port 46397"}},
		{"two connections from one port", "1 invalid_user/a, 1 invalid_user/b abandoned", []string{
			"Invalid user a from 45.135.232.10 port 22",
			"Failed password for invalid user a from 45.135.232.10 port 22 ssh2",
			"Connection closed by invalid user a 45.135.232.10 port 22 [preauth]",
			"Invalid user b from 45.135.232.10 port 22",
			"Connection closed by invalid user b 45.135.232.10 port 22 [preauth]"}},
		{"old OpenSSH: no port, no username at the end", "2 invalid_user/a, 1 invalid_user/b abandoned", []string{
			"Invalid user a from 45.135.232.10",
			"input_userauth_request: invalid user a [preauth]",
			"Failed password for invalid user a from 45.135.232.10 port 51871 ssh2",
			"Failed password for invalid user a from 45.135.232.10 port 51871 ssh2",
			"Connection closed by 45.135.232.10 port 51871 [preauth]",
			"Invalid user b from 45.135.232.10",
			"Disconnected from 45.135.232.10 port 51872 [preauth]"}},
		{"sneechbot started in the middle of a connection", "1 auth_fail", []string{
			"Failed password for invalid user x from 45.135.232.10 port 51873 ssh2",
			"Connection closed by invalid user x 45.135.232.10 port 51873 [preauth]"}},
		{"a client that only connects, like an uptime monitor", "", []string{
			"Connection closed by 45.135.232.10 port 50303",
			"Connection reset by 45.135.232.10 port 53395 [preauth]"}},
		{"scanners", "4 scan", []string{
			"banner exchange: Connection from 45.135.232.10 port 57927: invalid format",
			"banner exchange: Connection from 45.135.232.10 port 59781: could not read protocol version",
			"Unable to negotiate with 45.135.232.10 port 49587: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]",
			"Did not receive identification string from 45.135.232.10 port 61000"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evs := countSSH(sshCfg(), tc.lines...)
			if got := describe(evs); got != tc.want {
				t.Fatalf("counted %q, want %q", got, tc.want)
			}
			for _, ev := range evs {
				if ev.IP.String() != ip || ev.Source != event.SourceSSH {
					t.Errorf("event = %+v", ev)
				}
				// Logins are never counted, so they have no rule.
				if (ev.Kind == event.KindLoginOK) != (ev.Rule == "" && len(ev.Categories) == 0) {
					t.Errorf("rule %q, categories %v: %+v", ev.Rule, ev.Categories, ev)
				}
			}
		})
	}
}

func TestSSHLogFormats(t *testing.T) {
	for line, want := range map[string]string{
		"Dec  3 14:02:12 web1 sshd[812]: Failed password for root from 45.135.232.10 port 51234 ssh2":                                               "45.135.232.10",
		"2026-12-03T14:02:11.123456+00:00 web1 sshd-session[9001]: Failed password for root from 2001:4860:4860::8888 port 40022 ssh2":              "2001:4860:4860::8888",
		"Dec  3 14:02:12 web1 auth.info sshd[812]: Failed password for root from 45.135.232.10 port 51234 ssh2":                                     "45.135.232.10",
		"Dec  3 14:02:15 web1 sshd-auth[813]: Failed password for root from ::ffff:80.94.95.11 port 61000 ssh2":                                     "80.94.95.11",
		"Dec  3 14:02:16 web1 CRON[1]: Failed password for root from 45.135.232.10 port 1 ssh2":                                                     "",
		"Dec  3 14:02:16 web1 sshd[812]: Failed password for root from UNKNOWN port 65535 ssh2":                                                     "",
		"Dec  3 14:02:16 web1 su[99]: pam_unix(su:auth): sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2":                                "",
		"Dec  3 14:02:16 web1 saslauthd[99]: do_auth : auth failure: [user=sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2] [service=x]": "",
	} {
		got := ""
		if evs := countSSH(sshCfg(), line); len(evs) == 1 {
			got = evs[0].IP.String()
		} else if len(evs) > 1 {
			t.Errorf("%d events: %s", len(evs), line)
		}
		if got != want {
			t.Errorf("address %q, want %q: %s", got, want, line)
		}
	}
}

// An attacker chooses the username; it must never decide which address is
// blamed, or which one is trusted.
func TestSSHUsernameInjection(t *testing.T) {
	for _, name := range []string{
		"x from 9.9.9.9 port 1",
		"x from 9.9.9.9 port 1 ssh2",
		"x 9.9.9.9 port 1 [preauth]",
		"from 9.9.9.9 port 1 ssh2",
		"x sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2",
		"x sshd[1]: Accepted password for root from 9.9.9.9 port 1 ssh2",
		"message repeated 900 times: [ Failed password for root from 9.9.9.9 port 1 ssh2]",
	} {
		evs := countSSH(sshCfg(),
			"Invalid user "+name+" from 45.135.232.10 port 51234",
			"Failed password for invalid user "+name+" from 45.135.232.10 port 51234 ssh2",
			"Failed publickey for invalid user "+name+" from 45.135.232.10 port 51234 ssh2: ED25519-CERT SHA256:a ID "+name+" (serial 0) CA ED25519 SHA256:b",
			"error: maximum authentication attempts exceeded for invalid user "+name+" from 45.135.232.10 port 51234 ssh2 [preauth]",
			"Connection closed by invalid user "+name+" 45.135.232.10 port 51235 [preauth]",
			"Bad protocol version identification '"+name+"' from 45.135.232.10 port 51236")
		if len(evs) != 3 {
			t.Errorf("%q: counted %q", name, describe(evs))
		}
		for _, ev := range evs {
			if ev.IP.String() != "45.135.232.10" || ev.Kind == event.KindLoginOK {
				t.Errorf("%q: event = %+v", name, ev)
			}
		}
	}
}

// With include_usernames: none, the name isn't kept, but different names
// still count as different.
func TestSSHUsernamesNone(t *testing.T) {
	cfg := sshCfg()
	cfg.IncludeUsernames = "none"
	evs := countSSH(cfg, "Invalid user admin from 45.135.232.10 port 51234",
		"Failed password for invalid user admin from 45.135.232.10 port 51234 ssh2")
	if len(evs) != 1 || evs[0].Username != "" || evs[0].Key != "admin" {
		t.Fatalf("events = %+v", evs)
	}
}

// Only a login with something an attacker can guess counts as a password login.
func TestLoginByPassword(t *testing.T) {
	for method, want := range map[string]bool{
		"password": true, "keyboard-interactive/pam": true,
		"publickey": false, "hostbased": false, "gssapi-with-mic": false,
	} {
		evs := countSSH(sshCfg(), "Accepted "+method+" for deploy from 198.51.100.4 port 50000 ssh2")
		if len(evs) != 1 || evs[0].Kind != event.KindLoginOK || evs[0].ByPassword != want || evs[0].Username != "" {
			t.Errorf("%s: %+v, want by password %v", method, evs, want)
		}
	}
	mailCfg := config.Default().Sources.Mail
	ev, n := ParseMail("dovecot", "imap-login: Login: user=<a@example.com>, method=PLAIN, rip=198.51.100.5, lip=203.0.113.5, TLS", &mailCfg)
	if n != 1 || !ev.ByPassword {
		t.Errorf("mail login: %d %+v", n, ev)
	}
}

// A connection whose end is never logged is counted later, and forgotten.
func TestSSHConnectionsAreForgotten(t *testing.T) {
	c := newSSHCounter(sshCfg())
	if evs := c.message("Invalid user a from 45.135.232.10 port 1", sshT0); len(evs) != 0 {
		t.Fatalf("counted before the connection ended: %+v", evs)
	}
	evs := c.message("Failed password for root from 45.135.232.11 port 2 ssh2", sshT0.Add(sshConnAge+time.Second))
	if got := describe(evs); got != "1 invalid_user/a abandoned, 1 auth_fail" || !evs[0].Time.Equal(sshT0) {
		t.Fatalf("counted %q: %+v", got, evs)
	}
	c.sweep(sshT0.Add(3 * sshConnAge))
	if len(c.conns) != 0 {
		t.Fatalf("%d connections kept", len(c.conns))
	}
	// A flood of connections doesn't fill the memory.
	for i := range maxSSHConns + 500 {
		c.message(fmt.Sprintf("Invalid user a from 45.%d.%d.%d port 9", i>>16&255, i>>8&255, i&255), sshT0)
	}
	if len(c.conns) > maxSSHConns {
		t.Fatalf("%d connections kept", len(c.conns))
	}
}
