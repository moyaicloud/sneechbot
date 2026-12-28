package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/moyaicloud/sneechbot/deploy"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

const (
	service     = "sneechbot"
	serviceUser = "sneechbot"
	binary      = "/usr/local/bin/sneechbot"
	dir         = "/etc/sneechbot"
	configFile  = dir + "/config.yml"
	envFile     = dir + "/sneechbot.env"
	unitFile    = "/etc/systemd/system/sneechbot.service"
)

// install puts everything in its place. Doing it again does no harm.
func (s *setup) install(cfg *config.Config, fresh bool) error {
	if err := s.copyProgram(); err != nil {
		return err
	}
	s.say("  %s", binary)
	if _, err := s.sys.run("id", "-u", serviceUser); err != nil {
		if _, err := s.sys.run("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", serviceUser); err != nil {
			return err
		}
		s.say("  user %s, without a password and without rights", serviceUser)
	}
	if err := os.MkdirAll(s.sys.path(dir), 0o750); err != nil {
		return err
	}
	if err := s.saveSecrets(); err != nil {
		return err
	}
	if fresh {
		if err := s.sys.write(configFile, configText(cfg, s.sys.now()), 0o640, func(tmp string) error {
			_, err := config.Load(tmp)
			return err
		}); err != nil {
			return err
		}
		s.say("  %s", configFile)
	}
	if _, err := s.sys.run("chgrp", serviceUser, s.sys.path(dir), s.sys.path(configFile)); err != nil {
		return err
	}
	if err := s.sys.write(unitFile, s.sys.unit(), 0o644, nil); err != nil {
		return err
	}
	if _, err := s.sys.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	s.say("  %s", unitFile)
	for _, c := range s.later {
		if _, err := s.sys.run(c.command[0], c.command[1:]...); err != nil {
			return err
		}
		s.say("  %s", c.done)
	}
	return nil
}

// copyProgram copies the running program to its place, unless it already
// runs from there. The old one can still be running: it keeps its file.
func (s *setup) copyProgram() error {
	if s.program == s.sys.path(binary) {
		return nil
	}
	b, err := os.ReadFile(s.program)
	if err != nil {
		return err
	}
	return s.sys.write(binary, string(b), 0o755, nil)
}

// write replaces a file at once, after check has approved it.
func (s *system) write(path, text string, mode fs.FileMode, check func(tmp string) error) error {
	path = s.path(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(text), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil { // whatever the umask is
		return err
	}
	if check != nil {
		if err := check(tmp); err != nil {
			return err
		}
	}
	return os.Rename(tmp, path)
}

// unit is the service file, with only those groups that exist here.
func (s *system) unit() string {
	known, _ := os.ReadFile(s.path("/etc/group"))
	groups := slices.DeleteFunc(slices.Clone(serviceGroups), func(g string) bool {
		return !strings.Contains("\n"+string(known), "\n"+g+":")
	})
	line := "SupplementaryGroups=" + strings.Join(groups, " ")
	return regexp.MustCompile(`(?m)^SupplementaryGroups=.*$`).ReplaceAllString(deploy.Unit, line)
}

// secrets are the settings that belong into the env file.
func secrets(c *config.Config) map[string]string {
	return map[string]string{
		"ABUSEIPDB_API_KEY":         c.AbuseIPDB.APIKey,
		"SNEECHBOT_WEB_PASSWORD":    c.Web.Password,
		"SNEECHBOT_DISCORD_WEBHOOK": c.Notify.DiscordWebhook,
		"SNEECHBOT_TELEGRAM_TOKEN":  c.Notify.TelegramToken,
		"SNEECHBOT_TELEGRAM_CHAT":   c.Notify.TelegramChat,
		"SNEECHBOT_NTFY_URL":        c.Notify.NtfyURL,
		"SNEECHBOT_NTFY_TOKEN":      c.Notify.NtfyToken,
	}
}

// saveSecrets adds the new secrets to the env file. The other lines stay.
func (s *setup) saveSecrets() error {
	if len(s.secrets) == 0 && s.sys.exists(envFile) {
		return nil
	}
	old, err := os.ReadFile(s.sys.path(envFile))
	if errors.Is(err, fs.ErrNotExist) {
		old = []byte("# sneechbot's secrets: only root can read this file.\n# After a change: sudo systemctl restart sneechbot\n")
	} else if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(old), "\n"), "\n")
	for _, name := range slices.Sorted(maps.Keys(s.secrets)) {
		_ = os.Setenv(name, s.secrets[name]) // for config.Load
		line := name + "=" + s.secrets[name]
		if i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, name+"=") }); i >= 0 {
			lines[i] = line
		} else {
			lines = append(lines, line)
		}
	}
	if err := s.sys.write(envFile, strings.Join(lines, "\n")+"\n", 0o600, nil); err != nil {
		return err
	}
	s.say("  %s", envFile)
	return nil
}

// configText writes the settings that aren't defaults, so that better
// defaults of later versions arrive with an update.
func configText(c *config.Config, now time.Time) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("# sneechbot's settings, written by `sneechbot setup` on %s.", now.Format(time.DateOnly))
	p("# What isn't here has its default. All settings, with explanations:")
	p("# https://github.com/moyaicloud/sneechbot/blob/main/config.example.yml")
	p("#")
	p("# Indent with spaces, not tabs. After a change: sudo systemctl restart sneechbot")
	p("")
	p("abuseipdb:")
	p("  # true: a dry run. The dashboard shows every report, but nothing is sent.")
	p("  # false: the reports go to AbuseIPDB.")
	p("  dry_run: %v", c.AbuseIPDB.DryRun)
	if len(c.AbuseIPDB.Redact) > 0 {
		p("  # Must never appear in a report. You can add your domains here.")
		p("  redact: %s", flow(c.AbuseIPDB.Redact))
	}
	if len(c.Ignore) > 0 {
		p("")
		p("# Never reported. (Addresses that log in successfully aren't either.)")
		p("ignore:")
		for _, ip := range c.Ignore {
			p("  - %s  # you, when you ran the setup", ip)
		}
	}

	d := config.Default()
	src, def := &c.Sources, &d.Sources
	p("")
	p("sources:")
	p("  ssh:")
	p("    enabled: true")
	if src.SSH.Mode != def.SSH.Mode {
		p("    mode: %s", src.SSH.Mode)
	} else if src.SSH.Path != def.SSH.Path {
		p("    path: %s", flow(src.SSH.Path))
	}
	p("  fail2ban:")
	p("    enabled: %v", src.Fail2ban.Enabled)
	p("  ufw:  # what the firewall blocks, for the dashboard")
	p("    enabled: %v", src.UFW.Enabled)
	if src.UFW.Mode != def.UFW.Mode {
		p("    mode: %s", src.UFW.Mode)
	}
	if !slices.Equal(src.UFW.LogPrefixes, def.UFW.LogPrefixes) {
		p("    log_prefixes: %s", flow(src.UFW.LogPrefixes))
	}
	p("  webserver:")
	p("    enabled: %v", src.Webserver.Enabled)
	if !slices.Equal(src.Webserver.Paths, def.Webserver.Paths) {
		p("    paths: %s", flow(src.Webserver.Paths))
	}
	p("  mail:")
	p("    enabled: %v", src.Mail.Enabled)
	if src.Mail.Mode != def.Mail.Mode {
		p("    mode: %s", src.Mail.Mode)
	} else if src.Mail.Path != def.Mail.Path {
		p("    path: %s", flow(src.Mail.Path))
	}
	p("  honeypot:  # the decoy ports")
	p("    enabled: %v", src.Honeypot.Enabled)
	if len(src.Honeypot.SkipPorts) > 0 {
		p("    skip_ports: %s  # other programs use these", flow(src.Honeypot.SkipPorts))
	}
	if src.Honeypot.MinPorts != def.Honeypot.MinPorts {
		p("    min_ports: %d", src.Honeypot.MinPorts)
	}
	if c.Web.Listen != d.Web.Listen {
		p("")
		p("web:")
		p("  listen: %s  # the dashboard", flow(c.Web.Listen))
	}
	if c.Notify.SummaryTime != d.Notify.SummaryTime {
		p("")
		p("notify:")
		p("  summary_time: %q  # when the daily summary comes, in the server's time zone", c.Notify.SummaryTime)
	}
	return b.String()
}

// flow writes a value as YAML on one line.
func flow(v any) string {
	var n yaml.Node
	_ = n.Encode(v)
	n.Style |= yaml.FlowStyle
	b, _ := yaml.Marshal(&n)
	return strings.TrimSpace(string(b))
}

// ---- the service ----

func (s *system) active() bool {
	state, _ := s.run("systemctl", "is-active", service)
	return state == "active" || state == "activating"
}

func (s *setup) start(active bool) error {
	if !active {
		if _, err := s.sys.run("systemctl", "enable", service); err != nil {
			return err
		}
		_, _ = s.sys.run("systemctl", "reset-failed", service) // after too many attempts, it wouldn't start
	}
	_, err := s.sys.run("systemctl", "restart", service)
	return err
}

// status waits until sneechbot answers, and shows how its sources do.
func (s *setup) status(ctx context.Context, cfg *config.Config) error {
	var st struct {
		Sources, Alerts []event.Status
	}
	ready := false
	for range 40 {
		time.Sleep(s.poll)
		if !cfg.Web.Enabled {
			if ready = s.sys.active(); !ready {
				break
			}
			continue
		}
		if fetch(ctx, cfg, &st) == nil && !slices.ContainsFunc(st.Sources, func(x event.Status) bool { return x.Message == "starting" }) {
			ready = true
			break
		}
	}
	if !ready {
		last, _ := s.sys.run("journalctl", "-u", service, "-n", "10", "--no-pager", "-o", "cat")
		return fmt.Errorf("it was installed, but doesn't answer. Its last messages:\n\n%s\n\nHelp: %stroubleshooting.md", last, docs)
	}
	s.say("\nsneechbot is running.")
	for _, x := range append(st.Sources, st.Alerts...) {
		state := "OK"
		if !x.OK {
			state = "Down"
		}
		s.say("  %-15s %-5s %s", x.Name, state, x.Message)
	}
	return nil
}

func fetch(ctx context.Context, cfg *config.Config, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Web.LocalURL()+"/api/stats.json", nil)
	if err != nil {
		return err
	}
	if cfg.Web.Password != "" {
		req.SetBasicAuth(cfg.Web.Username, cfg.Web.Password)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(into)
}
