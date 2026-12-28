package setup

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/sources"
	"github.com/moyaicloud/sneechbot/internal/websig"
)

const (
	journald = "journald"
	docs     = "https://github.com/moyaicloud/sneechbot/blob/main/docs/"
)

// found is what the setup learned about the server.
type found struct {
	cfg   *config.Config // the defaults, changed to fit this server
	rows  [][2]string    // for the owner to read
	notes []string       // likewise
}

func (f *found) row(what, value string) { f.rows = append(f.rows, [2]string{what, value}) }

func (f *found) note(format string, args ...any) {
	f.notes = append(f.notes, fmt.Sprintf(format, args...))
}

// look finds the logs, the ports in use and the owner's address, and changes
// cfg to fit.
func (s *system) look(cfg *config.Config, fw *firewall) *found {
	f := &found{cfg: cfg}
	src := &cfg.Sources
	ports := s.listening()
	used := func(port int) bool { _, ok := ports[port]; return ok }

	if path := s.log(24*time.Hour, "/var/log/auth.log", "/var/log/secure"); path != "" {
		src.SSH.Path = path
		f.row("SSH logins", path)
	} else {
		src.SSH.Mode = journald
		f.row("SSH logins", "in the systemd journal")
	}
	s.lookFail2ban(f)
	s.lookFirewall(f, fw)
	s.lookWebsite(f)
	s.lookMail(f, ports)

	// A decoy must not take the port of a real program.
	decoys, taken := []string{}, []string{}
	for _, p := range src.Honeypot.Ports {
		if used(p.Port) {
			src.Honeypot.SkipPorts = append(src.Honeypot.SkipPorts, p.Port)
			taken = append(taken, fmt.Sprint(p.Port))
		} else {
			decoys = append(decoys, fmt.Sprint(p.Port))
		}
	}
	src.Honeypot.Enabled = len(decoys) > 0
	if len(decoys) < src.Honeypot.MinPorts {
		src.Honeypot.MinPorts = 0
	}
	value := cmp.Or(strings.Join(decoys, ", "), "none")
	if len(taken) > 0 {
		value += " (not " + strings.Join(taken, ", ") + ": in use)"
	}
	f.row("decoy ports", value)
	if len(decoys) == 0 {
		f.note("every decoy port is in use. If sneechbot runs in Docker here, stop it first " +
			"(docker compose down) and start the setup again.")
	}

	port := config.ListenPort(cfg.Web.Listen)
	for used(port) || slices.ContainsFunc(src.Honeypot.Ports, func(p config.HoneypotPort) bool { return p.Port == port }) {
		port++
	}
	cfg.Web.Listen = config.WithPort(cfg.Web.Listen, fmt.Sprint(port))
	f.row("dashboard", fmt.Sprintf("port %d, open only to this server itself", port))

	// The owner's address. It is trusted after the next login anyway, but
	// this way it is safe from the first minute.
	client, _, _ := strings.Cut(s.session(), " ")
	if ip, err := netip.ParseAddr(client); err == nil && detect.IsReportable(ip) {
		cfg.Ignore = append(cfg.Ignore, ip.Unmap().String())
		f.row("your address", ip.Unmap().String()+", never reported")
	}
	return f
}

// log returns the first of the files that something still writes to and that
// the service may read, or "".
func (s *system) log(within time.Duration, paths ...string) string {
	for _, p := range paths {
		if fi, err := os.Stat(s.path(p)); err == nil && s.now().Sub(fi.ModTime()) < within && s.readable(s.path(p)) {
			return p
		}
	}
	return ""
}

// ownAction finds jails that use fail2ban's own action for AbuseIPDB. The
// line "action_abuseipdb = abuseipdb" is in every copy of jail.conf and only
// gives it a name.
var ownAction = regexp.MustCompile(`(?m)^(?:action\s*=[^#\n]*|[ \t]+[^#\n]*)abuseipdb`)

func (s *system) lookFail2ban(f *found) {
	path := f.cfg.Sources.Fail2ban.Path
	switch {
	case !s.exists(path):
		f.cfg.Sources.Fail2ban.Enabled = false
		f.row("fail2ban", "not found")
		return
	case !s.readable(s.path(path)):
		f.cfg.Sources.Fail2ban.Enabled = false
		f.row("fail2ban", path+" is readable only by root, so it stays off")
		return
	}
	f.row("fail2ban", path)

	// Its own action for AbuseIPDB would report the same addresses again.
	for _, pattern := range []string{"jail.local", "jail.d/*.conf", "jail.d/*.local"} {
		files, _ := filepath.Glob(s.path("/etc/fail2ban/" + pattern))
		for _, file := range files {
			if data, _ := os.ReadFile(file); ownAction.Match(data) {
				f.note("fail2ban reports to AbuseIPDB itself, too. Remove its abuseipdb action from %s, "+
					"or the same addresses are reported twice.", strings.TrimPrefix(file, s.root))
			}
		}
	}
}

func (s *system) lookFirewall(f *found, fw *firewall) {
	u := &f.cfg.Sources.UFW
	switch log := s.log(7*24*time.Hour, u.Path); {
	case fw.kind == ufw && log != "":
		f.row("firewall", "UFW, "+log)
	case fw.kind == ufw:
		u.Mode = journald
		f.row("firewall", "UFW, in the systemd journal")
	case len(fw.prefixes) > 0:
		u.Mode = journald
		u.LogPrefixes = append(u.LogPrefixes, fw.prefixes...)
		f.row("firewall", fmt.Sprintf("%s, in the systemd journal (%s)", fw.kind, strings.Join(fw.prefixes, ", ")))
	default:
		u.Enabled = false
		f.row("firewall", cmp.Or(fw.kind, "none")+", no log of blocked connections")
	}
}

// lookWebsite looks for access logs. Whether sneechbot can use them shows in
// their last lines.
func (s *system) lookWebsite(f *found) {
	w := &f.cfg.Sources.Webserver
	w.Paths = nil
	for _, pattern := range []string{"/var/log/nginx/*access.log", "/var/log/apache2/*access.log", "/var/log/httpd/*access_log"} {
		files, _ := filepath.Glob(s.path(pattern))
		if len(files) == 0 {
			continue
		}
		files = slices.DeleteFunc(files, func(file string) bool { return !s.readable(file) })
		if len(files) == 0 {
			f.note("%s: only root may read these logs, so the website stays off.", pattern)
			continue
		}
		lines, usable, proxied := 0, 0, 0
		for _, file := range files {
			for line := range strings.Lines(tail(file, 64<<10)) {
				lines++
				if ip, ok := sources.AccessAddr(line); ok {
					usable++
					if websig.IsCloudflare(ip) || !detect.IsReportable(ip) {
						proxied++
					}
				}
			}
		}
		switch {
		case lines > 0 && usable == 0:
			f.note("%s has a format that sneechbot can't read, so it stays off.", pattern)
		case proxied > 0 && proxied == usable:
			f.note("%s holds only addresses of Cloudflare or this network, not those of your "+
				"visitors, so it stays off. How to change that:\n  %sconfiguration.md#web-server-nginx-apache", pattern, docs)
		case !s.readable(s.path(filepath.Dir(pattern))): // the service may open the files, but not look for them
			for _, file := range files {
				w.Paths = append(w.Paths, strings.TrimPrefix(file, s.root))
			}
		default:
			w.Paths = append(w.Paths, pattern)
		}
	}
	w.Enabled = len(w.Paths) > 0
	if !w.Enabled {
		w.Paths = config.Default().Sources.Webserver.Paths
		f.row("website", "none")
		return
	}
	f.row("website", strings.Join(w.Paths, ", "))
}

// tail returns the whole lines within the last n bytes of a file.
func tail(path string, n int64) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	pos, err := file.Seek(-n, io.SeekEnd)
	if err != nil { // the file is shorter
		pos, _ = file.Seek(0, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(file, 1<<20))
	text := string(b)
	if pos > 0 {
		_, text, _ = strings.Cut(text, "\n") // starts in the middle of a line
	}
	return text
}

// lookMail turns the mail source on if others can reach a mail server here.
func (s *system) lookMail(f *found, ports map[int]bool) {
	m := &f.cfg.Sources.Mail
	m.Enabled = slices.ContainsFunc([]int{25, 465, 587, 110, 143, 993, 995}, func(p int) bool { return ports[p] })
	if !m.Enabled {
		f.row("mail server", "none")
		return
	}
	if path := s.log(7*24*time.Hour, "/var/log/mail.log", "/var/log/maillog"); path != "" {
		m.Path = path
		f.row("mail server", path)
		return
	}
	m.Mode = journald
	f.row("mail server", "in the systemd journal")
}
