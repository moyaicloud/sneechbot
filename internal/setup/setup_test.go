package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
)

// world is a made-up server: a temporary folder, commands with fixed answers,
// and an owner who types what the test wants.
type world struct {
	*setup
	t    *testing.T
	out  *strings.Builder
	says map[string]string // what commands print; with "!" in front, they fail
	ran  []string          // the commands that changed something
}

const goodKey = "0123456789abcdef"

func newWorld(t *testing.T, typed string) *world {
	t.Helper()
	for name := range secrets(config.Default()) {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	t.Setenv("SUDO_USER", "anna")

	dashboard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"sources":[{"name":"ssh","ok":true,"message":"following the log"},`+
			`{"name":"honeypot:23","ok":false,"message":"the firewall blocks this port"}],"alerts":[]}`)
	}))
	t.Cleanup(dashboard.Close)
	t.Setenv("SNEECHBOT_WEB_LISTEN", dashboard.Listener.Addr().String())

	w := &world{t: t, out: &strings.Builder{}, says: map[string]string{}}
	in := bufio.NewReader(strings.NewReader(typed))
	w.setup = &setup{
		Options: Options{Version: "v2.0.0", TestKey: func(_ context.Context, a config.AbuseIPDB) error {
			if a.APIKey != goodKey {
				return &abuseipdb.APIError{Status: 401, Detail: "Your API key is incorrect."}
			}
			return nil
		}},
		asker: asker{in: in, out: w.out, hidden: func() (string, error) { return in.ReadString('\n') }},
		sys: &system{
			root: t.TempDir(), run: w.run, readable: func(string) bool { return true },
			session:  func() string { return "93.184.216.34 50122 8.8.4.4 2200" },
			ownAddrs: func() []string { return []string{"10.0.0.5", "8.8.4.4"} },
			now:      time.Now,
		},
		poll: time.Millisecond,
	}
	w.program = filepath.Join(t.TempDir(), "download")
	write(t, w.program, "the new program")
	w.file("/etc/group", "root:x:0:\nadm:x:4:syslog\nsystemd-journal:x:999:\n")
	return w
}

func (w *world) run(name string, args ...string) (string, error) {
	line := strings.ReplaceAll(strings.Join(append([]string{name}, args...), " "), w.sys.root, "")
	if answer, ok := w.says[line]; ok {
		if why, failed := strings.CutPrefix(answer, "!"); failed {
			return why, errors.New(why)
		}
		return answer, nil
	}
	for _, change := range []string{"useradd", "chgrp", "ufw allow", "ufw logging", "systemctl daemon-reload",
		"systemctl enable", "systemctl restart", "systemctl reset-failed"} {
		if strings.HasPrefix(line, change) {
			w.ran = append(w.ran, line)
			return "", nil
		}
	}
	return "", errors.New(line + ": not found")
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) file(path, text string) { w.t.Helper(); write(w.t, w.sys.path(path), text) }

func (w *world) read(path string) string {
	b, _ := os.ReadFile(w.sys.path(path))
	return string(b)
}

// tree is everything in the made-up server, to see whether it changed.
func (w *world) tree() string {
	var b strings.Builder
	_ = filepath.WalkDir(w.sys.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, _ := d.Info()
		text := ""
		if !d.IsDir() {
			data, _ := os.ReadFile(path)
			text = string(data)
		}
		fmt.Fprintf(&b, "%s %s %q\n", strings.TrimPrefix(path, w.sys.root), fi.Mode(), text)
		return nil
	})
	return b.String()
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatalf("%v\n%s", err, w.out)
	}
}

// printed checks what the owner could read, wherever the lines were broken.
func (w *world) printed(want ...string) {
	w.t.Helper()
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for _, s := range want {
		if !strings.Contains(oneLine(w.out.String()), oneLine(s)) {
			w.t.Errorf("not printed: %q in\n%s", s, w.out)
		}
	}
}

func (w *world) notPrinted(bad ...string) {
	w.t.Helper()
	for _, s := range bad {
		if strings.Contains(w.out.String(), s) {
			w.t.Errorf("printed: %q in\n%s", s, w.out)
		}
	}
}

func (w *world) config() *config.Config {
	w.t.Helper()
	c, err := config.Load(w.sys.path(configFile))
	w.must(err)
	return c
}

// chats answers for the chat services instead of the internet.
type chats map[string]http.HandlerFunc

func (c chats) RoundTrip(r *http.Request) (*http.Response, error) {
	answer, ok := c[r.URL.Host]
	if !ok {
		return (&http.Transport{}).RoundTrip(r)
	}
	rec := httptest.NewRecorder()
	answer(rec, r)
	return rec.Result(), nil
}

func (c chats) use(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = c
	t.Cleanup(func() { http.DefaultTransport = old })
}

const accessLine = `93.184.216.34 - - [28/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/8.5.0"` + "\n"

const ufwStatus = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
2200/tcp                   LIMIT IN    Anywhere
80,443/tcp (Nginx Full)    ALLOW IN    Anywhere
2222:2323/tcp              ALLOW IN    Anywhere                   # decoys
3389/tcp                   ALLOW IN    203.0.113.9
5555/tcp                   DENY IN     Anywhere
2200/tcp (v6)              LIMIT IN    Anywhere (v6)
8088/tcp (v6)              ALLOW IN    Anywhere (v6)`

// ubuntu has log files, UFW, fail2ban, nginx and a database that only the
// server itself can reach.
func ubuntu(t *testing.T, typed string) *world {
	w := newWorld(t, typed)
	w.file("/var/log/auth.log", "x\n")
	w.file("/var/log/ufw.log", "x\n")
	w.file("/var/log/fail2ban.log", "x\n")
	w.file("/var/log/nginx/access.log", accessLine)
	w.file("/proc/net/tcp", listen("00000000:0898", "00000000:0050", "0100007F:0CEA", "0100007F:1F90"))
	w.says["ufw status verbose"] = ufwStatus
	return w
}

func listen(addrs ...string) string {
	text := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
	for i, a := range addrs {
		text += fmt.Sprintf("%4d: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n", i, a)
	}
	return text
}

// answers for a new Ubuntu server: a wrong key, the right one, dry run, ntfy,
// the time of the summary, subscribed, arrived, open the decoys
const ubuntuAnswers = "wrong\n" + goodKey + "\n\n1\n19:30\n\ny\n\n"

func TestNewServer(t *testing.T) {
	var sent []string
	chats{"ntfy.sh": func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 1000)
		n, _ := r.Body.Read(body)
		sent = append(sent, string(body[:n]))
		fmt.Fprint(w, `{"id":"1"}`)
	}}.use(t)
	w := ubuntu(t, ubuntuAnswers)
	w.must(w.setup.run(t.Context()))

	w.printed("sneechbot v2.0.0\n",
		"  SSH logins    /var/log/auth.log\n",
		"  fail2ban      /var/log/fail2ban.log\n",
		"  firewall      UFW, /var/log/ufw.log\n",
		"  website       /var/log/nginx/*access.log\n",
		"  mail server   none\n",
		"  decoy ports   23, 1433, 2222, 2323, 3389, 5555, 8088\n",
		"  your address  93.184.216.34, never reported\n",
		"1. Your AbuseIPDB key", "AbuseIPDB doesn't accept this key", "OK, the key works.",
		"2. Dry run", "3. Alerts", "4. Decoy ports", "Open 23, 1433, 3389, 5555, 8088 in UFW? [Y/n]",
		"  UFW lets 23, 1433, 3389, 5555, 8088 through\n",
		"  ssh             OK    following the log\n",
		"  honeypot:23     Down  the firewall blocks this port\n",
		"anna@8.8.4.4\n", "ssh -p 2200 -L ", "This is a dry run")
	w.notPrinted(goodKey, "public address")

	if got := strings.Join(w.ran, "\n"); got != strings.TrimSpace(`
useradd --system --no-create-home --shell /usr/sbin/nologin sneechbot
chgrp sneechbot /etc/sneechbot /etc/sneechbot/config.yml
systemctl daemon-reload
ufw allow 23,1433,3389,5555,8088/tcp comment sneechbot decoys
systemctl enable sneechbot
systemctl reset-failed sneechbot
systemctl restart sneechbot`) {
		t.Errorf("ran\n%s", got)
	}
	if got := w.read(binary); got != "the new program" {
		t.Errorf("installed %q", got)
	}
	for path, mode := range map[string]fs.FileMode{binary: 0o755, configFile: 0o640, envFile: 0o600, unitFile: 0o644} {
		if fi, err := os.Stat(w.sys.path(path)); err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v, %v; want mode %v", path, fi, err, mode)
		}
	}
	if !strings.Contains(w.read(unitFile), "\nSupplementaryGroups=adm systemd-journal\n") {
		t.Errorf("unit:\n%s", w.read(unitFile))
	}

	c := w.config()
	if c.AbuseIPDB.APIKey != goodKey || !c.AbuseIPDB.DryRun || c.Notify.SummaryTime != "19:30" ||
		!strings.HasPrefix(c.Notify.NtfyURL, "https://ntfy.sh/sneechbot-") || c.Sources.Mail.Enabled || !c.Sources.Webserver.Enabled {
		t.Errorf("config: %+v", c)
	}
	env := w.read(envFile)
	if !strings.Contains(env, "\nABUSEIPDB_API_KEY="+goodKey+"\nSNEECHBOT_NTFY_URL="+c.Notify.NtfyURL+"\n") || strings.Contains(env, "=\n") {
		t.Errorf("env file:\n%s", env)
	}
	if strings.Contains(w.read(configFile), goodKey) {
		t.Error("the key is in config.yml, which more users may read")
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "a daily summary at 19:30") {
		t.Errorf("test messages: %q", sent)
	}
}

// Stopping at any question must leave the server as it was.
func TestStopAnywhere(t *testing.T) {
	chats{"ntfy.sh": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"id":"1"}`) }}.use(t)
	lines := strings.SplitAfter(strings.TrimSuffix(ubuntuAnswers, "\n"), "\n")
	for n := range lines {
		w := ubuntu(t, strings.Join(lines[:n], ""))
		before := w.tree()
		if err := w.setup.run(t.Context()); !errors.Is(err, errStopped) {
			t.Errorf("after %d answers: %v\n%s", n, err, w.out)
		}
		if after := w.tree(); after != before || len(w.ran) > 0 {
			t.Errorf("after %d answers: ran %q, and the files are\n%s", n, w.ran, after)
		}
	}
}

func TestNobodyThere(t *testing.T) {
	w := ubuntu(t, "")
	w.yes = true
	w.says["ufw status verbose"] = strings.Replace(ufwStatus, "on (low)", "off", 1)
	w.must(w.setup.run(t.Context()))
	w.printed("there is no AbuseIPDB key", "  UFW lets 23, 1433, 3389, 5555, 8088 through\n", "  UFW logs what it blocks\n")
	w.notPrinted("?", "1. ")
	if c := w.config(); !c.AbuseIPDB.DryRun || c.AbuseIPDB.APIKey != "" {
		t.Errorf("config: %+v", c.AbuseIPDB)
	}

	// The key can come from the environment.
	w = ubuntu(t, "")
	w.yes = true
	t.Setenv("ABUSEIPDB_API_KEY", goodKey)
	w.must(w.setup.run(t.Context()))
	w.notPrinted("there is no AbuseIPDB key", goodKey)
	if env := w.read(envFile); !strings.Contains(env, "ABUSEIPDB_API_KEY="+goodKey+"\n") {
		t.Errorf("env file:\n%s", env)
	}
}

// Debian without rsyslog has no log files, and at AWS a server doesn't know
// its public address.
func TestJournalAndPrivateAddress(t *testing.T) {
	w := newWorld(t, goodKey+"\n10.0.0.5\n54.93.1.2\nn\n\n")
	w.sys.ownAddrs = func() []string { return []string{"172.31.4.4"} }
	w.sys.session = func() string { return "93.184.216.34 50122 172.31.4.4 22" }
	w.file("/etc/group", "root:x:0:\nsystemd-journal:x:999:\n")
	w.must(w.setup.run(t.Context()))
	w.printed("SSH logins    in the systemd journal", "fail2ban      not found", "firewall      none, no log",
		"2. This server's public address", "That's not a public IP address.", "This server has no firewall that blocks them.",
		"security groups at AWS,\n   open these ports there, too: 23, 1433, 2222, 2323, 3389, 5555, 8088",
		"anna@54.93.1.2\n", "ssh -L ")
	w.notPrinted("This is a dry run")
	c := w.config()
	if c.AbuseIPDB.DryRun || c.Sources.SSH.Mode != "journald" || c.Sources.UFW.Enabled || c.Sources.Fail2ban.Enabled ||
		strings.Join(c.AbuseIPDB.Redact, " ") != "54.93.1.2" {
		t.Errorf("config: %+v", c)
	}
	if !strings.Contains(w.read(unitFile), "\nSupplementaryGroups=systemd-journal\n") {
		t.Error("the service wants a group that doesn't exist")
	}
}

func TestKeyCannotBeTried(t *testing.T) {
	w := ubuntu(t, "has a space\nabcdef\n\n\n\n")
	w.TestKey = func(context.Context, config.AbuseIPDB) error { return errors.New("no route to host") }
	w.must(w.setup.run(t.Context()))
	w.printed("That's not a key", "couldn't be tried now: no route to host")
	if c := w.config(); c.AbuseIPDB.APIKey != "abcdef" {
		t.Errorf("key: %q", c.AbuseIPDB.APIKey)
	}
}

const oldConfig = `# mine
abuseipdb:
  dry_run: false
ignore: [203.0.113.0/24]
sources:
  ssh: {path: /somewhere/auth.log}
  honeypot:
    ports:
      - {port: 2222, name: ssh, banner: "SSH-2.0-x\r\n", categories: [14, 18, 22]}
      - {port: 2323, name: telnet, categories: [14, 23]}
`

// installed is a server with sneechbot on it.
func installed(t *testing.T, typed string) *world {
	w := ubuntu(t, typed)
	w.file(configFile, oldConfig)
	w.file(envFile, "# secret\nABUSEIPDB_API_KEY="+goodKey+"\nSNEECHBOT_NTFY_URL=\n")
	w.file(binary, "the old program")
	w.says["/usr/local/bin/sneechbot version"] = "sneechbot v1.0.0"
	w.says["systemctl is-active sneechbot"] = "active"
	w.says["id -u sneechbot"] = "997"
	return w
}

func TestUpdate(t *testing.T) {
	w := installed(t, "")
	w.yes = true
	env := w.read(envFile)
	w.must(w.setup.run(t.Context()))
	w.printed("sneechbot v2.0.0 (so far: v1.0.0)\n", "Your settings in /etc/sneechbot stay as they are.",
		"there are decoys that you don't have: ports 23, 1433, 3389, 5555, 8088", "skip_ports: [23]", "sneechbot is running.")
	w.notPrinted("?", "dry_run", "UFW blocks", "This is a dry run", goodKey)
	if w.read(configFile) != oldConfig || w.read(envFile) != env {
		t.Errorf("the settings changed:\n%s\n%s", w.read(configFile), w.read(envFile))
	}
	if w.read(binary) != "the new program" {
		t.Error("the program wasn't updated")
	}
	if got := strings.Join(w.ran, "; "); got != "chgrp sneechbot /etc/sneechbot /etc/sneechbot/config.yml; "+
		"systemctl daemon-reload; systemctl restart sneechbot" {
		t.Errorf("ran %s", got)
	}
}

// An update asks for what is missing, and keeps the other lines.
func TestUpdateAsks(t *testing.T) {
	chats{"discord.com": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{}`) }}.use(t)
	const hook = "https://discord.com/api/webhooks/1/abcdef-123"
	w := installed(t, goodKey+"\ny\n3\n"+hook+"\n\n\nn\n")
	w.file(configFile, "abuseipdb: {}\n") // no dry_run, and the default decoys
	w.file(envFile, "# secret\nABUSEIPDB_API_KEY=\nSNEECHBOT_WEB_PASSWORD=pw\n")
	w.says["systemctl is-active sneechbot"] = "!inactive"
	w.must(w.setup.run(t.Context()))
	w.printed("your settings don't mention dry_run, so this is a dry run", "Alerts on your phone or in Discord are off",
		"Open 23, 1433, 3389, 5555, 8088 in UFW?", "sneechbot isn't running. To start it: sudo systemctl enable --now sneechbot")
	w.notPrinted("there are decoys that you don't have", "daily summary come", "sneechbot is running.", "pw\n")
	if got, want := w.read(envFile), "# secret\nABUSEIPDB_API_KEY="+goodKey+"\nSNEECHBOT_WEB_PASSWORD=pw\nSNEECHBOT_DISCORD_WEBHOOK="+hook+"\n"; got != want {
		t.Errorf("env file:\n%s\nwant\n%s", got, want)
	}
	if got := strings.Join(w.ran, "; "); strings.Contains(got, "restart") || !strings.Contains(got, "ufw allow 23,1433,3389,5555,8088/tcp") {
		t.Errorf("ran %s", got)
	}
}

func TestUpdateChangesNothingIfConfigIsBroken(t *testing.T) {
	w := installed(t, "")
	w.yes = true
	w.file(configFile, oldConfig+"  sssh: {}\n")
	before := w.tree()
	err := w.setup.run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "sssh") {
		t.Errorf("error: %v", err)
	}
	if w.tree() != before || len(w.ran) > 0 {
		t.Errorf("ran %q, files\n%s", w.ran, w.tree())
	}
}

func TestRunningWithoutConfig(t *testing.T) {
	w := ubuntu(t, "")
	w.says["systemctl is-active sneechbot"] = "active"
	if err := w.setup.run(t.Context()); err == nil || !strings.Contains(err.Error(), "sudo systemctl stop sneechbot") {
		t.Errorf("error: %v", err)
	}
}

func TestDoesNotStart(t *testing.T) {
	w := installed(t, "")
	w.yes = true
	t.Setenv("SNEECHBOT_WEB_LISTEN", "127.0.0.1:1")
	w.says["journalctl -u sneechbot -n 10 --no-pager -o cat"] = "listen tcp 127.0.0.1:1: permission denied"
	err := w.setup.run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "doesn't answer") || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("error: %v", err)
	}
}

func TestDecoysStayClosed(t *testing.T) {
	w := ubuntu(t, "\n\nn\n") // no key, no alerts, no open ports
	w.must(w.setup.run(t.Context()))
	w.printed("Open 23, 1433, 3389, 5555, 8088 in UFW? [Y/n]", "they stay closed", "sneechbot is running.")
	if got := strings.Join(w.ran, "; "); strings.Contains(got, "ufw") {
		t.Errorf("ran %s", got)
	}
}

func TestNote(t *testing.T) {
	var out strings.Builder
	a := &asker{out: &out}
	a.note("UFW blocks " + strings.Repeat("these decoy ports ", 6) + "here. To open them:\n" +
		"  sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp comment 'sneechbot decoys'\nThat's all.")
	want := `
  Note: UFW blocks these decoy ports these decoy ports these decoy ports these
  decoy ports these decoy ports these decoy ports here. To open them:
    sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp comment 'sneechbot decoys'
  That's all.
`
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", &out, want)
	}
}
