package setup

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
)

func TestListening(t *testing.T) {
	w := newWorld(t, "")
	w.file("/proc/net/tcp", listen("00000000:0016", "0100007F:0CEA", "0500000A:0019")+
		"   9: 0500000A:01BB 0B00000A:D431 01 00000000:00000000 00:00000000 00000000     0\n   10: broken\n")
	w.file("/proc/net/tcp6", listen("00000000000000000000000000000000:0050", "00000000000000000000000001000000:0277",
		"0000000000000000FFFF00000100007F:1F90", "0000000000000000FFFF00000500000A:1F91"))
	want := map[int]bool{22: true, 3306: false, 25: true, 80: true, 631: false, 8080: false, 8081: true}
	if got := w.sys.listening(); !maps.Equal(got, want) {
		t.Errorf("listening: %v, want %v", got, want)
	}
}

const (
	oracleRules = `-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m limit --limit 30/min -j LOG --log-prefix "FW-DROP: "
-A INPUT -j REJECT --reject-with icmp-host-prohibited`
	fail2banAndDocker = `-P INPUT ACCEPT
-P FORWARD DROP
-N DOCKER
-N f2b-sshd
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -s 203.0.113.7/32 -j DROP
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A f2b-sshd -s 198.51.100.4/32 -j REJECT --reject-with icmp-port-unreachable`
	nftRules = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state { established, related } accept
		tcp dport 22 accept
		tcp flags syn / syn,ack limit rate 30/minute log prefix "FW-DROP: "
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}`
	nftReject = `table ip mine {
	set bad { type ipv4_addr; }
	chain in {
		type filter hook input priority filter; policy accept;
		ip saddr @bad drop
		ct state invalid drop
		tcp dport 22 accept
		counter packets 5 bytes 300 reject with icmp port-unreachable
	}
}`
	nftFail2ban = `table inet f2b-table {
	set addr-set-sshd { type ipv4_addr; elements = { 198.51.100.4 } }
	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable
	}
}
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
}`
	firewalldRules = `table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state invalid log prefix "STATE_INVALID_DROP: "
		log prefix "FINAL_REJECT: "
	}
}`
)

func TestFindFirewall(t *testing.T) {
	const all = "23,1433"
	for name, tc := range map[string]struct {
		says     map[string]string
		kind     string
		prefixes string
		commands string // to open 23 and 1433
	}{
		"nothing":             {},
		"inactive UFW":        {says: map[string]string{"ufw status verbose": "Status: inactive"}},
		"fail2ban and Docker": {says: map[string]string{"iptables -S": fail2banAndDocker, "nft list ruleset": nftFail2ban}},
		"firewalld is not on": {says: map[string]string{"firewall-cmd --state": "!not running"}},
		"iptables drops by default": {
			says: map[string]string{"iptables -S": "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"},
			kind: iptables, commands: "sudo iptables -I INPUT -p tcp -m multiport --dports " + all + " -j ACCEPT",
		},
		"Oracle Cloud": {
			says: map[string]string{"iptables -S": oracleRules}, kind: iptables, prefixes: "FW-DROP:",
			commands: "sudo iptables -I INPUT -p tcp -m multiport --dports " + all + " -j ACCEPT",
		},
		"nftables": {
			says: map[string]string{"iptables -S": "-P INPUT ACCEPT", "nft list ruleset": nftFail2ban + "\n" + nftRules}, kind: nftables,
			prefixes: "FW-DROP:", commands: "sudo nft insert rule inet filter input tcp dport { 23, 1433 } accept",
		},
		"nftables with a last rule": {
			says: map[string]string{"nft list ruleset": nftReject}, kind: nftables,
			commands: "sudo nft insert rule ip mine in tcp dport { 23, 1433 } accept",
		},
		"firewalld": {
			says: map[string]string{"firewall-cmd --state": "running", "nft list ruleset": firewalldRules}, kind: firewalld,
			prefixes: "STATE_INVALID_DROP:|FINAL_REJECT:", commands: "sudo firewall-cmd --permanent --add-port=23/tcp --add-port=1433/tcp",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "")
			maps.Copy(w.says, tc.says)
			fw := w.sys.findFirewall()
			if fw.kind != tc.kind || strings.Join(fw.prefixes, "|") != tc.prefixes {
				t.Errorf("%q with prefixes %q, want %q with %q", fw.kind, fw.prefixes, tc.kind, tc.prefixes)
			}
			if got := fw.openCommands([]int{23, 1433}); (tc.commands == "") != (len(got) == 0) || len(got) > 0 && got[0] != tc.commands {
				t.Errorf("commands %q, want %q", got, tc.commands)
			}
		})
	}
}

func TestUFWOpen(t *testing.T) {
	var got []int
	open := ufwOpen(ufwStatus)
	for _, p := range []int{23, 80, 443, 1433, 2200, 2221, 2222, 2300, 2323, 2324, 3389, 5555, 8088} {
		if open(p) {
			got = append(got, p)
		}
	}
	// 80 and 443 are open in an application profile. 3389 is open for one
	// address, 5555 is denied, and 8088 is open for IPv6 only.
	if want := []int{80, 443, 2200, 2222, 2300, 2323}; !slices.Equal(got, want) {
		t.Errorf("open: %v, want %v", got, want)
	}
	if !ufwOpen("Status: active\nDefault: allow (incoming), allow (outgoing)")(23) {
		t.Error("everything is allowed, so 23 is open, too")
	}
}

func TestDecoysOfOtherPrograms(t *testing.T) {
	w := newWorld(t, "\n\n\n")
	w.file("/proc/net/tcp", listen("00000000:0017", "0100007F:0599", "00000000:1F90", "00000000:1F91")) // 23, 1433, 8080, 8081
	os.Unsetenv("SNEECHBOT_WEB_LISTEN")
	f := w.sys.look(config.Default(), &firewall{})
	h := f.cfg.Sources.Honeypot
	if !slices.Equal(h.SkipPorts, []int{23, 1433}) || !h.Enabled || h.MinPorts != 2 || f.cfg.Web.Listen != "127.0.0.1:8082" {
		t.Errorf("honeypot %+v, dashboard %s", h, f.cfg.Web.Listen)
	}

	// One decoy is left: a rule about two different ones could never apply.
	w.file("/proc/net/tcp", listen("00000000:0017", "0100007F:0599", "00000000:08AE", "00000000:0913", "00000000:0D3D", "00000000:15B3"))
	f = w.sys.look(config.Default(), &firewall{})
	if h := f.cfg.Sources.Honeypot; h.MinPorts != 0 || !h.Enabled || len(f.notes) != 0 {
		t.Errorf("one left: %+v, notes %q", h, f.notes)
	}

	// None is left: usually because sneechbot runs in Docker as well.
	w.file("/proc/net/tcp6", listen("00000000000000000000000000000000:1F98"))
	f = w.sys.look(config.Default(), &firewall{})
	if h := f.cfg.Sources.Honeypot; h.Enabled || len(f.notes) != 1 || !strings.Contains(f.notes[0], "docker compose down") {
		t.Errorf("none left: %+v, notes %q", h, f.notes)
	}
}

func TestLogs(t *testing.T) {
	cloudflare := strings.Replace(accessLine, "93.184.216.34", "172.70.1.2", 1)
	tunnel := strings.Replace(accessLine, "93.184.216.34", "127.0.0.1", 1)
	const mailOpen, mailLocal = "00000000:0019", "0100007F:0019"
	for name, tc := range map[string]struct {
		files     map[string]string
		listening string
		secret    []string // only root may read these
		stale     []string // nothing writes to these any more
		fw        *firewall
		want      string // what changed, as YAML
		note      string
	}{
		"Red Hat": {
			files: map[string]string{"/var/log/secure": "x", "/var/log/fail2ban.log": "x", "/var/log/httpd/access_log": accessLine,
				"/var/log/nginx/access.log": accessLine, "/var/log/nginx/shop.access.log": accessLine},
			secret: []string{"/var/log/secure", "/var/log/fail2ban.log", "/var/log/httpd/access_log", "/var/log/nginx"},
			fw:     &firewall{kind: firewalld, prefixes: []string{"FINAL_REJECT:"}},
			want: "ssh journald; fail2ban off; ufw journald [UFW BLOCK] FINAL_REJECT:; " +
				"web /var/log/nginx/access.log /var/log/nginx/shop.access.log",
			note: "/var/log/httpd/*access_log: only root may read these logs",
		},
		"rsyslog was removed": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/ufw.log": "x", "/var/log/mail.log": "x"},
			stale: []string{"/var/log/auth.log", "/var/log/ufw.log", "/var/log/mail.log"}, listening: mailOpen,
			fw: &firewall{kind: ufw}, want: "ssh journald; fail2ban off; ufw journald [UFW BLOCK]; mail journald",
		},
		"mail server": {
			files:     map[string]string{"/var/log/auth.log": "x", "/var/log/mail.log": "x"},
			listening: mailOpen, want: "fail2ban off; ufw off; mail /var/log/mail.log",
		},
		"mail only from the server itself": {
			files:     map[string]string{"/var/log/auth.log": "x", "/var/log/mail.log": "x"},
			listening: mailLocal, want: "fail2ban off; ufw off",
		},
		"behind Cloudflare": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/nginx/access.log": cloudflare + tunnel},
			want:  "fail2ban off; ufw off", note: "holds only addresses of Cloudflare",
		},
		"partly behind Cloudflare": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/nginx/access.log": cloudflare, "/var/log/nginx/b.access.log": accessLine},
			want:  "fail2ban off; ufw off; web /var/log/nginx/*access.log",
		},
		"two web servers, one still without visitors": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/nginx/access.log": accessLine, "/var/log/apache2/access.log": ""},
			want:  "fail2ban off; ufw off; web /var/log/nginx/*access.log /var/log/apache2/*access.log",
		},
		"another log format": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/nginx/access.log": `{"ip":"93.184.216.34"}` + "\n"},
			want:  "fail2ban off; ufw off", note: "has a format that sneechbot can't read",
		},
		"fail2ban reports, too": {
			files: map[string]string{"/var/log/auth.log": "x", "/var/log/fail2ban.log": "x",
				"/etc/fail2ban/jail.local":     "[DEFAULT]\naction_abuseipdb = abuseipdb\n#action = abuseipdb\n",
				"/etc/fail2ban/jail.d/a.local": "[sshd]\naction = %(action_)s\n         %(action_abuseipdb)s[abuseipdb_category=\"18,22\"]\n"},
			want: "ufw off", note: "Remove its abuseipdb action from /etc/fail2ban/jail.d/a.local,",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "")
			w.file("/proc/net/tcp", listen(append([]string{"00000000:0016"}, strings.Fields(tc.listening)...)...))
			for path, text := range tc.files {
				w.file(path, text)
			}
			for _, path := range tc.stale {
				old := time.Now().Add(-8 * 24 * time.Hour)
				w.must(os.Chtimes(w.sys.path(path), old, old))
			}
			w.sys.readable = func(p string) bool { return !slices.Contains(tc.secret, strings.TrimPrefix(p, w.sys.root)) }
			fw := tc.fw
			if fw == nil {
				fw = &firewall{}
			}
			f := w.sys.look(config.Default(), fw)

			var got []string
			src := f.cfg.Sources
			if src.SSH.Mode != "file" {
				got = append(got, "ssh "+src.SSH.Mode)
			}
			if !src.Fail2ban.Enabled {
				got = append(got, "fail2ban off")
			}
			if !src.UFW.Enabled {
				got = append(got, "ufw off")
			} else if src.UFW.Mode != "file" {
				got = append(got, "ufw "+src.UFW.Mode+" "+strings.Join(src.UFW.LogPrefixes, " "))
			}
			if src.Webserver.Enabled {
				got = append(got, "web "+strings.Join(src.Webserver.Paths, " "))
			}
			if src.Mail.Enabled && src.Mail.Mode == "file" {
				got = append(got, "mail "+src.Mail.Path)
			} else if src.Mail.Enabled {
				got = append(got, "mail "+src.Mail.Mode)
			}
			if s := strings.Join(got, "; "); s != tc.want {
				t.Errorf("found %q, want %q", s, tc.want)
			}
			if notes := strings.Join(f.notes, "\n"); tc.note == "" && notes != "" || !strings.Contains(notes, tc.note) {
				t.Errorf("notes %q, want %q", notes, tc.note)
			}
		})
	}
}

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write(t, path, "one\ntwo\nthree\n")
	for n, want := range map[int64]string{100: "one\ntwo\nthree\n", 14: "one\ntwo\nthree\n", 12: "two\nthree\n", 6: "", 7: "three\n"} {
		if got := tail(path, n); got != want {
			t.Errorf("last %d bytes: %q, want %q", n, got, want)
		}
	}
}

// What the setup found must come out of config.yml again.
func TestConfigText(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	load := func(text string) *config.Config {
		t.Helper()
		for name := range secrets(config.Default()) {
			t.Setenv(name, "")
		}
		path := filepath.Join(t.TempDir(), "config.yml")
		write(t, path, text)
		c, err := config.Load(path)
		if err != nil {
			t.Fatalf("%v\n%s", err, text)
		}
		return c
	}

	plain := config.Default()
	plain.AbuseIPDB.DryRun = true
	if got, want := configText(plain, now), `# sneechbot's settings, written by `+"`sneechbot setup`"+` on 2026-12-28.
# What isn't here has its default. All settings, with explanations:
# https://github.com/moyaicloud/sneechbot/blob/main/config.example.yml
#
# Indent with spaces, not tabs. After a change: sudo systemctl restart sneechbot

abuseipdb:
  # true: a dry run. The dashboard shows every report, but nothing is sent.
  # false: the reports go to AbuseIPDB.
  dry_run: true

sources:
  ssh:
    enabled: true
  fail2ban:
    enabled: true
  ufw:  # what the firewall blocks, for the dashboard
    enabled: true
  webserver:
    enabled: false
  mail:
    enabled: false
  honeypot:  # the decoy ports
    enabled: true
`; got != want {
		t.Errorf("text:\n%s\nwant\n%s", got, want)
	}

	c := config.Default()
	c.AbuseIPDB.Redact = []string{"2001:db8::1", "93.184.216.34"}
	c.Ignore = []string{"2a01:4f8::1"}
	src := &c.Sources
	src.SSH.Mode, src.UFW.Mode, src.Mail.Mode = "journald", "journald", "journald"
	src.UFW.LogPrefixes = append(src.UFW.LogPrefixes, `it's: #1 "DROP"`, "yes")
	src.Webserver.Enabled, src.Webserver.Paths = true, []string{"/var/log/nginx/*access.log", "/var/log/a, b/[x]access.log"}
	src.Mail.Enabled, src.Fail2ban.Enabled = true, false
	src.Honeypot.SkipPorts, src.Honeypot.MinPorts = []int{23, 1433, 2222, 2323, 3389, 5555}, 0
	c.Web.Listen, c.Notify.SummaryTime = "127.0.0.1:8081", "07:05"
	got := load(configText(c, now))
	c.AbuseIPDB.DryRun = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Errorf("read back:\n%+v\nwant\n%+v\nfrom\n%s", got, c, configText(c, now))
	}

	c = config.Default()
	c.Sources.SSH.Path, c.Sources.Mail.Enabled, c.Sources.Mail.Path = "/var/log/secure", true, "/var/log/maillog"
	c.Sources.Honeypot.Enabled = false
	if got := load(configText(c, now)); got.Sources.SSH.Path != "/var/log/secure" || got.Sources.Mail.Path != "/var/log/maillog" || got.Sources.Honeypot.Enabled {
		t.Errorf("read back: %+v", got.Sources)
	}
}

func TestTelegram(t *testing.T) {
	const token = "123456789:AAFabcdefghijklmnopqrstuvwxyz12345"
	asked, sent := 0, ""
	chats{"api.telegram.org": func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !strings.Contains(r.URL.Path, token):
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"ok":false,"description":"Unauthorized"}`)
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			fmt.Fprint(w, `{"ok":true,"result":{"username":"anna_sneech_bot"}}`)
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			if asked++; asked < 3 { // the first time to try the token, then too early
				fmt.Fprint(w, `{"ok":true,"result":[]}`)
				return
			}
			fmt.Fprint(w, `{"ok":true,"result":[{"message":{"chat":{"id":7,"type":"private","first_name":"Stranger"}}},`+
				`{"message":{"chat":{"id":42,"type":"private","first_name":"Anna","username":"anna"}}}]}`)
		default:
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			fmt.Fprint(w, `{"ok":true,"result":{}}`)
		}
	}}.use(t)
	wrong := strings.Replace(token, "AAF", "BBF", 1)
	w := newWorld(t, "2\n25:00\n\nnonsense\n2\n"+wrong+"\n2\n"+token+"\n\n\nn\ny\ny\n")
	n := config.Default().Notify
	w.alerts(t.Context(), &n, true)
	if n.TelegramToken != token || n.TelegramChat != "42" || n.SummaryTime != "08:00" || w.err != nil {
		t.Errorf("settings: %+v, %v\n%s", n, w.err, w.out)
	}
	w.printed("Please write it like 08:00 or 19:30.", "That didn't work: this is not a bot token (it looks like 123456789:AAF...).",
		"That didn't work: Telegram doesn't know the bot token.", "OK, that's @anna_sneech_bot.", "Nothing has arrived yet.",
		"Send the messages to Stranger (private chat)?", "Send the messages to Anna (@anna) (private chat)?")
	w.notPrinted(token, "SNEECHBOT_")
	if !strings.Contains(sent, `"chat_id":42`) {
		t.Errorf("sent %s", sent)
	}
	if strings.Count(w.out.String(), "daily summary come") != 2 { // the first answer wasn't a time
		t.Errorf("asked for the time again\n%s", w.out)
	}
}

// If a service doesn't work, the owner can choose another one, or none.
func TestAlertsDoNotWork(t *testing.T) {
	chats{
		"discord.com":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"ntfy.example.com": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
	}.use(t)
	w := newWorld(t, "3\n\nnot a webhook\n3\nhttps://discord.com/api/webhooks/1/abcdef-123\n3\n\n1\nhttps://ntfy.example.com/x\ntk_1\n9\n\n")
	n := config.Default().Notify
	w.alerts(t.Context(), &n, true)
	if !reflect.DeepEqual(n, config.Default().Notify) || w.err != nil {
		t.Errorf("settings: %+v, %v\n%s", n, w.err, w.out)
	}
	w.printed("this is not a webhook URL", "Discord doesn't know the webhook", "ntfy doesn't let sneechbot write", "No alerts.")
	w.notPrinted("abcdef-123", "tk_1", "SNEECHBOT_")
}
