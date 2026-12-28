// Package config loads and validates the sneechbot YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from strings like "10m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q: %w", n.Line, s, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Config is the full configuration file.
type Config struct {
	LogLevel  string    `yaml:"log_level"`
	AbuseIPDB AbuseIPDB `yaml:"abuseipdb"`
	Ignore    []string  `yaml:"ignore"`
	Trust     Trust     `yaml:"trust"`
	Sources   Sources   `yaml:"sources"`
	Web       Web       `yaml:"web"`
	Notify    Notify    `yaml:"notify"`
	Storage   Storage   `yaml:"storage"`
	Testing   Testing   `yaml:"testing"`

	// IgnorePrefixes is Ignore parsed during Validate.
	IgnorePrefixes []netip.Prefix `yaml:"-"`
}

// AbuseIPDB holds API and reporting settings.
type AbuseIPDB struct {
	APIKey         string   `yaml:"api_key"`
	BaseURL        string   `yaml:"base_url"`
	DryRun         bool     `yaml:"dry_run"`
	ReportCooldown Duration `yaml:"report_cooldown"`
	// QuietPeriod: a queued report is sent once the address has been
	// silent this long, so it describes the whole episode.
	QuietPeriod Duration `yaml:"quiet_period"`
	// MaxWait: an address that never goes quiet is reported once it has
	// been active this long (counted from its first event).
	MaxWait Duration `yaml:"max_wait"`
	// PendingMaxAge: how long a report may stay unsent after MaxWait (for
	// example while AbuseIPDB's daily limit pauses sending) before it is
	// dropped.
	PendingMaxAge    Duration `yaml:"pending_max_age"`
	MaxReportsPerDay int      `yaml:"max_reports_per_day"`
	Enrich           bool     `yaml:"enrich"`
	EnrichTTL        Duration `yaml:"enrich_ttl"`
	MaxChecksPerDay  int      `yaml:"max_checks_per_day"`
	CheckMaxAgeDays  int      `yaml:"check_max_age_days"`
	CommentSuffix    string   `yaml:"comment_suffix"`
	Redact           []string `yaml:"redact"`
}

// Trust decides which addresses sneechbot trusts by itself.
type Trust struct {
	// SuccessfulLogins: an address that logs in successfully (SSH, mail) is
	// never reported, and its queued report is cancelled. Protects against
	// reporting yourself after a few mistyped passwords.
	SuccessfulLogins bool `yaml:"successful_logins"`
	// Duration: how long the trust lasts after the last login.
	Duration Duration `yaml:"duration"`
	// MaxFailures: a password login after this many failed ones within 24
	// hours looks like a guessed password. It earns no trust, and the
	// dashboard warns of a possible break-in.
	MaxFailures int `yaml:"max_failures"`
}

// Sources groups all detection sources.
type Sources struct {
	SSH       SSH       `yaml:"ssh"`
	Fail2ban  Fail2ban  `yaml:"fail2ban"`
	Honeypot  Honeypot  `yaml:"honeypot"`
	UFW       UFW       `yaml:"ufw"`
	Webserver Webserver `yaml:"webserver"`
	Mail      Mail      `yaml:"mail"`
}

// Mail configures the mail server source (Postfix SASL, Dovecot): failed
// logins count like SSH; a successful login trusts the address.
type Mail struct {
	Enabled    bool     `yaml:"enabled"`
	Mode       string   `yaml:"mode"` // file | journald
	Path       string   `yaml:"path"`
	Journalctl string   `yaml:"journalctl"`
	FromStart  bool     `yaml:"from_start"`
	Threshold  int      `yaml:"threshold"`
	Window     Duration `yaml:"window"`
	Categories []int    `yaml:"categories"`
}

// Webserver configures the web server log source (nginx, Apache). An exploit
// attempt counts on its own. Requests that only look like an attack, and
// probes for sensitive paths that the server refused, count from
// ProbeThreshold different ones within Window.
type Webserver struct {
	Enabled bool `yaml:"enabled"`
	// Paths are access logs in the combined or common format. Globs work.
	Paths     []string `yaml:"paths"`
	FromStart bool     `yaml:"from_start"`
	// ProbeThreshold: this many different requests within Window trigger a
	// report, if they look like an attack or probe a sensitive path (and were
	// refused with a 4xx status).
	ProbeThreshold  int      `yaml:"probe_threshold"`
	Window          Duration `yaml:"window"`
	Categories      []int    `yaml:"categories"`       // for exploit attempts
	ProbeCategories []int    `yaml:"probe_categories"` // for probes
	// IgnorePaths are path prefixes that are legitimate on your site and
	// never count, e.g. /wp-login.php on a WordPress site.
	IgnorePaths []string `yaml:"ignore_paths"`
}

// UFW configures the firewall source: new connection attempts that UFW
// blocked, read from its log. They are recorded for the dashboard and never
// lead to a report, because AbuseIPDB accepts only completed connections.
type UFW struct {
	Enabled    bool   `yaml:"enabled"`
	Mode       string `yaml:"mode"` // file | journald
	Path       string `yaml:"path"`
	Journalctl string `yaml:"journalctl"`
	FromStart  bool   `yaml:"from_start"`
	// MinPorts, Window and Categories decided when blocked connections were
	// reported. They do nothing now and only still exist so that older
	// config files load; Notes mentions them.
	MinPorts   int      `yaml:"min_ports"`
	Window     Duration `yaml:"window"`
	Categories []int    `yaml:"categories"`
	// IncludeUDP also records UDP probes (not replies, which come from
	// low or well-known source ports).
	IncludeUDP bool `yaml:"include_udp"`
	// IgnorePorts lists destination ports whose blocks are not recorded,
	// e.g. a service you closed that old clients still try.
	IgnorePorts []int `yaml:"ignore_ports"`
	// RetentionDays keeps firewall events shorter than other events: a
	// busy firewall logs far more.
	RetentionDays int `yaml:"retention_days"`
	// LogPrefixes are the kernel log prefixes of blocked packets. UFW uses
	// "[UFW BLOCK]"; add the prefix of your own iptables LOG rule or
	// nftables `log prefix` to read those too.
	LogPrefixes []string `yaml:"log_prefixes"`
}

// SSH configures the sshd log source.
type SSH struct {
	Enabled    bool     `yaml:"enabled"`
	Mode       string   `yaml:"mode"` // file | journald
	Path       string   `yaml:"path"`
	Journalctl string   `yaml:"journalctl"`
	FromStart  bool     `yaml:"from_start"`
	Threshold  int      `yaml:"threshold"`
	Window     Duration `yaml:"window"`
	// DailyThreshold and DailyUsernames catch attackers who try too slowly
	// for Threshold: this many failed logins, or this many different
	// usernames that do not exist, within 24 hours. 0 turns one off.
	DailyThreshold   int    `yaml:"daily_threshold"`
	DailyUsernames   int    `yaml:"daily_usernames"`
	Categories       []int  `yaml:"categories"`
	ScanThreshold    int    `yaml:"scan_threshold"`
	ScanCategories   []int  `yaml:"scan_categories"`
	IncludeUsernames string `yaml:"include_usernames"` // invalid_only | none
}

// Fail2ban configures the fail2ban log source.
type Fail2ban struct {
	Enabled           bool             `yaml:"enabled"`
	Path              string           `yaml:"path"`
	FromStart         bool             `yaml:"from_start"`
	Jails             map[string][]int `yaml:"jails"`
	DefaultCategories []int            `yaml:"default_categories"`
	// IgnoreJails are jails whose bans never count, on top of the built-in
	// list for firewall-log and UDP jails (see sources.JailReportable).
	IgnoreJails []string `yaml:"ignore_jails"`
}

// Honeypot configures the decoy TCP listeners.
//
// An address is reported once, within Window, it hits MinPorts different
// ports, connects MinConnections times, or (with ReportLoginAttempts) types
// a login at a decoy's login prompt. A single connection to one port is
// never enough: research scanners and stray clients do exactly that.
type Honeypot struct {
	Enabled             bool           `yaml:"enabled"`
	Listen              string         `yaml:"listen"` // bind address, "" = all interfaces
	Ports               []HoneypotPort `yaml:"ports"`
	SkipPorts           []int          `yaml:"skip_ports"` // decoys to leave out of Ports
	MinPorts            int            `yaml:"min_ports"`
	MinConnections      int            `yaml:"min_connections"`
	ReportLoginAttempts bool           `yaml:"report_login_attempts"`
	Window              Duration       `yaml:"window"`
	MaxConns            int            `yaml:"max_conns"`
	ReadTimeout         Duration       `yaml:"read_timeout"`
	MaxPayload          int            `yaml:"max_payload"`
}

// HoneypotPort is one decoy port.
type HoneypotPort struct {
	Port       int      `yaml:"port"`
	Name       string   `yaml:"name"`
	Banner     string   `yaml:"banner"`
	Prompts    []string `yaml:"prompts"`
	Categories []int    `yaml:"categories"`
	// Protocol "http" makes the port answer like a web server and record
	// the request; exploit attempts then count on their own.
	Protocol string `yaml:"protocol"`
}

// Web configures the dashboard.
type Web struct {
	Enabled        bool   `yaml:"enabled"`
	Listen         string `yaml:"listen"`
	Username       string `yaml:"username"`
	Password       string `yaml:"password"`
	RefreshSeconds int    `yaml:"refresh_seconds"`
}

// Notify decides which messages the owner gets on Discord, Telegram or ntfy.
type Notify struct {
	BreakIn      bool   `yaml:"break_in"`
	Problems     bool   `yaml:"problems"`
	DailySummary bool   `yaml:"daily_summary"`
	SummaryTime  string `yaml:"summary_time"` // "08:00", in the server's time zone
	NewLogin     bool   `yaml:"new_login"`
	// ServerName is added to every message, to tell several servers apart.
	ServerName string `yaml:"server_name"`
	// DashboardURL is where the dashboard is reached, for links in messages.
	DashboardURL string `yaml:"dashboard_url"`

	// Where the messages go. These only come from the environment: whoever
	// knows them can write to you, or read along.
	DiscordWebhook string `yaml:"-"`
	TelegramToken  string `yaml:"-"`
	TelegramChat   string `yaml:"-"`
	NtfyURL        string `yaml:"-"`
	NtfyToken      string `yaml:"-"`
}

// Storage configures the SQLite database.
type Storage struct {
	Path                string `yaml:"path"`
	RetentionDays       int    `yaml:"retention_days"`
	ReportRetentionDays int    `yaml:"report_retention_days"`
}

// Testing holds options that only make sense while trying the bot out.
type Testing struct {
	// AllowPrivateIPs stops the detector from ignoring private, loopback and
	// reserved addresses. Only allowed together with dry_run.
	AllowPrivateIPs bool `yaml:"allow_private_ips"`
}

// Default returns a configuration with every default filled in.
func Default() *Config {
	return &Config{
		LogLevel: "info",
		AbuseIPDB: AbuseIPDB{
			BaseURL:          "https://api.abuseipdb.com/api/v2/",
			DryRun:           true, // nothing goes out until the owner says so
			ReportCooldown:   Duration(24 * time.Hour),
			QuietPeriod:      Duration(6 * time.Hour),
			MaxWait:          Duration(24 * time.Hour),
			PendingMaxAge:    Duration(24 * time.Hour),
			MaxReportsPerDay: 950,
			Enrich:           true,
			EnrichTTL:        Duration(24 * time.Hour),
			MaxChecksPerDay:  950,
			CheckMaxAgeDays:  90,
			CommentSuffix:    "Automatically reported by sneechbot.",
		},
		Trust: Trust{SuccessfulLogins: true, Duration: Duration(30 * 24 * time.Hour), MaxFailures: 10},
		Sources: Sources{
			SSH: SSH{
				Enabled:          true,
				Mode:             "file",
				Path:             "/var/log/auth.log",
				Journalctl:       "journalctl",
				Threshold:        5,
				Window:           Duration(10 * time.Minute),
				DailyThreshold:   20,
				DailyUsernames:   5,
				Categories:       []int{18, 22},
				ScanThreshold:    3,
				ScanCategories:   []int{14, 22},
				IncludeUsernames: "invalid_only",
			},
			Fail2ban: Fail2ban{
				Enabled: true,
				Path:    "/var/log/fail2ban.log",
				Jails: map[string][]int{
					"sshd":            {18, 22},
					"ssh":             {18, 22},
					"sshd-ddos":       {4, 22},
					"recidive":        {15, 18},
					"nginx-http-auth": {18, 21},
					"nginx-botsearch": {19, 21},
					"nginx-*":         {21},
					"apache-*":        {21},
					"postfix*":        {11, 18},
					"dovecot":         {18},
					"vsftpd":          {5, 18},
					"proftpd":         {5, 18},
					"pure-ftpd":       {5, 18},
				},
				DefaultCategories: []int{15},
			},
			UFW: UFW{
				Enabled:       true,
				Mode:          "file",
				Path:          "/var/log/ufw.log",
				Journalctl:    "journalctl",
				IncludeUDP:    true,
				RetentionDays: 14,
				LogPrefixes:   []string{"[UFW BLOCK]"},
			},
			Mail: Mail{
				Enabled:    false,
				Mode:       "file",
				Path:       "/var/log/mail.log",
				Journalctl: "journalctl",
				Threshold:  5,
				Window:     Duration(10 * time.Minute),
				Categories: []int{18}, // Brute-Force
			},
			Webserver: Webserver{
				Enabled:         false,
				Paths:           []string{"/var/log/nginx/access.log"},
				ProbeThreshold:  3,
				Window:          Duration(24 * time.Hour),
				Categories:      []int{21},     // Web App Attack
				ProbeCategories: []int{19, 21}, // Bad Web Bot, Web App Attack
			},
			Honeypot: Honeypot{
				Enabled: true,
				Ports: []HoneypotPort{
					{Port: 23, Name: "telnet", Banner: "\r\nlogin: ", Prompts: []string{"Password: "}, Categories: []int{14, 23}},
					{Port: 1433, Name: "mssql", Categories: []int{14}},
					{Port: 2222, Name: "ssh", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", Categories: []int{14, 22}},
					{Port: 2323, Name: "telnet", Banner: "\r\nlogin: ", Prompts: []string{"Password: "}, Categories: []int{14, 23}},
					{Port: 3389, Name: "rdp", Categories: []int{14}},
					{Port: 5555, Name: "adb", Categories: []int{14, 23}},
					{Port: 8088, Name: "http", Protocol: "http", Categories: []int{14}},
				},
				MinPorts:            2,
				MinConnections:      3,
				ReportLoginAttempts: true,
				Window:              Duration(24 * time.Hour),
				MaxConns:            64,
				ReadTimeout:         Duration(5 * time.Second),
				MaxPayload:          512,
			},
		},
		Web: Web{
			Enabled:        true,
			Listen:         "127.0.0.1:8080",
			Username:       "admin",
			RefreshSeconds: 30,
		},
		Notify: Notify{BreakIn: true, Problems: true, DailySummary: true, SummaryTime: "08:00"},
		Storage: Storage{
			Path:                "/var/lib/sneechbot/sneechbot.db",
			RetentionDays:       90,
			ReportRetentionDays: 365,
		},
	}
}

// Load reads path, applies environment
// overrides and validates the result.
func Load(path string) (*Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.ApplyEnv()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// ApplyEnv overrides secrets from the environment so they need not live in
// the config file.
func (c *Config) ApplyEnv() {
	if v := os.Getenv("ABUSEIPDB_API_KEY"); v != "" {
		c.AbuseIPDB.APIKey = v
	}
	if v := os.Getenv("SNEECHBOT_WEB_PASSWORD"); v != "" {
		c.Web.Password = v
	}
	if v := os.Getenv("SNEECHBOT_WEB_USERNAME"); v != "" {
		c.Web.Username = v
	}
	if v := os.Getenv("SNEECHBOT_DRY_RUN"); v == "1" || strings.EqualFold(v, "true") {
		c.AbuseIPDB.DryRun = true
	}
	if v := strings.TrimSpace(os.Getenv("SNEECHBOT_WEB_LISTEN")); v != "" {
		c.Web.Listen = v
	}
	if v := strings.TrimSpace(os.Getenv("SNEECHBOT_WEB_PORT")); v != "" {
		c.Web.Listen = WithPort(c.Web.Listen, v)
	}
	n := &c.Notify
	n.DiscordWebhook = strings.TrimSpace(os.Getenv("SNEECHBOT_DISCORD_WEBHOOK"))
	n.TelegramToken = strings.TrimSpace(os.Getenv("SNEECHBOT_TELEGRAM_TOKEN"))
	n.TelegramChat = strings.TrimSpace(os.Getenv("SNEECHBOT_TELEGRAM_CHAT"))
	n.NtfyURL = strings.TrimSpace(os.Getenv("SNEECHBOT_NTFY_URL"))
	n.NtfyToken = strings.TrimSpace(os.Getenv("SNEECHBOT_NTFY_TOKEN"))
}

// WithPort replaces the port of a listen address and keeps its host
// ("127.0.0.1:8080" with "9090" gives "127.0.0.1:9090"). An address without
// a usable host gets 127.0.0.1.
func WithPort(listen, port string) string {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// LocalURL is the address of the dashboard as seen from this server.
func (w *Web) LocalURL() string {
	host, port, err := net.SplitHostPort(w.Listen)
	if ip, _ := netip.ParseAddr(host); err == nil && (host == "" || ip.IsUnspecified()) {
		host = "127.0.0.1"
		if ip.Is6() {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, port)
}

// ListenPort returns the port of a listen address, or 0 if it has none.
func ListenPort(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

// Validate checks the configuration and fills derived fields.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		add("log_level must be debug, info, warn or error")
	}

	a := &c.AbuseIPDB
	if !a.DryRun && a.APIKey == "" {
		add("abuseipdb: no API key; set ABUSEIPDB_API_KEY (or abuseipdb.api_key), or write dry_run: true under abuseipdb")
	}
	if a.ReportCooldown.D() < 15*time.Minute {
		add("abuseipdb.report_cooldown must be at least 15m (AbuseIPDB rejects repeat reports within 15 minutes)")
	}
	if a.QuietPeriod.D() < 0 || a.QuietPeriod.D() > 24*time.Hour {
		add("abuseipdb.quiet_period must be between 0s and 24h")
	}
	if a.MaxWait.D() < time.Minute || a.MaxWait.D() > 7*24*time.Hour {
		add("abuseipdb.max_wait must be between 1m and 168h (7 days)")
	} else if a.QuietPeriod.D() > a.MaxWait.D() {
		add("abuseipdb.quiet_period (%s) must not be longer than max_wait (%s)", a.QuietPeriod.D(), a.MaxWait.D())
	}
	if a.PendingMaxAge.D() < time.Minute {
		add("abuseipdb.pending_max_age must be at least 1m")
	}
	if a.MaxReportsPerDay < 1 {
		add("abuseipdb.max_reports_per_day must be at least 1")
	}
	if a.MaxChecksPerDay < 0 {
		add("abuseipdb.max_checks_per_day must not be negative")
	}
	if a.CheckMaxAgeDays < 1 || a.CheckMaxAgeDays > 365 {
		add("abuseipdb.check_max_age_days must be between 1 and 365")
	}
	if !strings.HasSuffix(a.BaseURL, "/") {
		a.BaseURL += "/"
	}

	c.IgnorePrefixes = c.IgnorePrefixes[:0]
	for _, s := range c.Ignore {
		p, err := ParsePrefix(s)
		if err != nil {
			add("ignore: %v", err)
			continue
		}
		c.IgnorePrefixes = append(c.IgnorePrefixes, p)
	}

	s := &c.Sources.SSH
	if s.Enabled {
		switch s.Mode {
		case "file":
			if s.Path == "" {
				add("sources.ssh.path is required in file mode")
			}
		case "journald":
			if s.Journalctl == "" {
				add("sources.ssh.journalctl is required in journald mode")
			}
		default:
			add("sources.ssh.mode must be file or journald")
		}
		if s.Threshold < 1 || s.ScanThreshold < 1 {
			add("sources.ssh.threshold and scan_threshold must be at least 1")
		}
		if s.DailyThreshold < 0 || s.DailyThreshold == 1 || s.DailyUsernames < 0 || s.DailyUsernames == 1 {
			add("sources.ssh.daily_threshold and daily_usernames must be 0 (off) or at least 2")
		}
		if s.Window.D() < time.Second {
			add("sources.ssh.window must be at least 1s")
		}
		switch s.IncludeUsernames {
		case "invalid_only", "none":
		default:
			add("sources.ssh.include_usernames must be invalid_only or none")
		}
		checkCats(add, "sources.ssh.categories", s.Categories)
		checkCats(add, "sources.ssh.scan_categories", s.ScanCategories)
	}

	f := &c.Sources.Fail2ban
	if f.Enabled {
		if f.Path == "" {
			add("sources.fail2ban.path is required")
		}
		for jail, cats := range f.Jails {
			checkCats(add, "sources.fail2ban.jails."+jail, cats)
		}
		checkCats(add, "sources.fail2ban.default_categories", f.DefaultCategories)
	}

	if d := c.Trust.Duration.D(); d < time.Hour || d > 365*24*time.Hour {
		if c.Trust.SuccessfulLogins {
			add("trust.duration must be between 1h and 8760h (365 days)")
		}
		c.Trust.Duration = Default().Trust.Duration // still used by "That was me"
	}
	if c.Trust.MaxFailures < 1 {
		add("trust.max_failures must be at least 1")
	}

	u := &c.Sources.UFW
	if u.Enabled {
		switch u.Mode {
		case "file":
			if u.Path == "" {
				add("sources.ufw.path is required in file mode")
			}
		case "journald":
			if u.Journalctl == "" {
				add("sources.ufw.journalctl is required in journald mode")
			}
		default:
			add("sources.ufw.mode must be file or journald")
		}
		if u.RetentionDays < 1 {
			add("sources.ufw.retention_days must be at least 1")
		}
		if len(u.LogPrefixes) == 0 {
			add("sources.ufw.log_prefixes is empty")
		}
		for _, p := range u.LogPrefixes {
			if strings.TrimSpace(p) == "" {
				add("sources.ufw.log_prefixes: empty prefix")
			}
		}
		for _, p := range u.IgnorePorts {
			if p < 1 || p > 65535 {
				add("sources.ufw.ignore_ports: port %d out of range", p)
			}
		}
	}

	if ml := &c.Sources.Mail; ml.Enabled {
		switch ml.Mode {
		case "file":
			if ml.Path == "" {
				add("sources.mail.path is required in file mode")
			}
		case "journald":
			if ml.Journalctl == "" {
				add("sources.mail.journalctl is required in journald mode")
			}
		default:
			add("sources.mail.mode must be file or journald")
		}
		if ml.Threshold < 2 {
			add("sources.mail.threshold must be at least 2")
		}
		if ml.Window.D() < time.Second {
			add("sources.mail.window must be at least 1s")
		}
		checkCats(add, "sources.mail.categories", ml.Categories)
	}

	if wb := &c.Sources.Webserver; wb.Enabled {
		if len(wb.Paths) == 0 {
			add("sources.webserver.paths is empty")
		}
		if wb.ProbeThreshold < 2 {
			add("sources.webserver.probe_threshold must be at least 2: one refused request is not a scan")
		}
		if wb.Window.D() < time.Minute || wb.Window.D() > 7*24*time.Hour {
			add("sources.webserver.window must be between 1m and 168h (7 days)")
		}
		checkCats(add, "sources.webserver.categories", wb.Categories)
		checkCats(add, "sources.webserver.probe_categories", wb.ProbeCategories)
	}

	h := &c.Sources.Honeypot
	if h.Enabled {
		h.Ports = slices.DeleteFunc(slices.Clone(h.Ports), func(p HoneypotPort) bool { return slices.Contains(h.SkipPorts, p.Port) })
		if len(h.Ports) == 0 {
			add("sources.honeypot has no decoy port left: list one under ports, or set enabled: false")
		}
		seen := map[int]bool{}
		for i := range h.Ports {
			p := &h.Ports[i]
			if p.Port < 1 || p.Port > 65535 {
				add("sources.honeypot.ports[%d]: port %d out of range", i, p.Port)
			}
			if seen[p.Port] {
				add("sources.honeypot.ports: port %d listed twice", p.Port)
			}
			seen[p.Port] = true
			if len(p.Categories) == 0 {
				p.Categories = []int{14}
			}
			switch p.Protocol {
			case "":
			case "http":
				if p.Banner != "" || len(p.Prompts) > 0 {
					add("sources.honeypot.ports[%d]: banner and prompts are not used with protocol: http", i)
				}
			default:
				add("sources.honeypot.ports[%d]: protocol must be empty or http", i)
			}
			checkCats(add, fmt.Sprintf("sources.honeypot.ports[%d].categories", i), p.Categories)
		}
		if h.MinConnections < 2 {
			add("sources.honeypot.min_connections must be at least 2 (one connection alone is not reported)")
		}
		if h.MinPorts == 1 || h.MinPorts < 0 {
			add("sources.honeypot.min_ports must be 0 (off) or at least 2")
		} else if h.MinPorts > len(h.Ports) && len(h.Ports) > 0 {
			add("sources.honeypot.min_ports is %d, but only %d decoy port(s) are configured: add another one, or set min_ports: 0", h.MinPorts, len(h.Ports))
		}
		if h.MaxConns < 1 {
			add("sources.honeypot.max_conns must be at least 1")
		}
		if h.ReadTimeout.D() < 100*time.Millisecond {
			add("sources.honeypot.read_timeout must be at least 100ms")
		}
		if h.MaxPayload < 0 || h.MaxPayload > 64*1024 {
			add("sources.honeypot.max_payload must be between 0 and 65536")
		}
		if h.Window.D() < time.Minute || h.Window.D() > 7*24*time.Hour {
			add("sources.honeypot.window must be between 1m and 168h (7 days)")
		}
	}

	w := &c.Web
	if w.Enabled {
		port := ListenPort(w.Listen)
		if _, _, err := net.SplitHostPort(w.Listen); err != nil {
			add("web.listen %q: %v (expected host:port, e.g. 127.0.0.1:8080)", w.Listen, err)
		} else if port == 0 {
			add("web.listen %q: the port must be a number from 1 to 65535 (set web.listen or SNEECHBOT_WEB_PORT)", w.Listen)
		} else if !IsLoopbackListen(w.Listen) && w.Password == "" {
			add("web.listen %q is reachable from the network; set SNEECHBOT_WEB_PASSWORD (or web.password), or listen on 127.0.0.1", w.Listen)
		}
		if w.Password != "" && w.Username == "" {
			add("web.username is required when a password is set")
		}
		if w.RefreshSeconds < 0 {
			add("web.refresh_seconds must not be negative")
		}
		if h := c.Sources.Honeypot; port != 0 && h.Enabled {
			for _, p := range h.Ports {
				if p.Port == port {
					add("web.listen port %d is also a honeypot port; pick a different port for the dashboard", port)
				}
			}
		}
	}

	c.Notify.validate(add)

	if c.Storage.Path == "" {
		add("storage.path is required")
	}
	if c.Storage.RetentionDays < 1 || c.Storage.ReportRetentionDays < 1 {
		add("storage.retention_days and report_retention_days must be at least 1")
	}

	if c.Testing.AllowPrivateIPs && !a.DryRun {
		add("testing.allow_private_ips requires abuseipdb.dry_run: true")
	}

	return errors.Join(errs...)
}

// Notes lists settings that have no effect, in words for the owner. An old
// config file keeps loading; `verify` and the startup log say what is left
// over in it.
func (c *Config) Notes() []string {
	var out []string
	if n := c.Notify; n.TelegramToken != "" && n.TelegramChat == "" {
		out = append(out, "SNEECHBOT_TELEGRAM_CHAT is not set, so nothing is sent on Telegram. `sudo sneechbot verify notify` shows your chat ID.")
	}
	if u := c.Sources.UFW; u.MinPorts != 0 || u.Window != 0 || len(u.Categories) > 0 {
		out = append(out, "sources.ufw: min_ports, window and categories do nothing any more and can be deleted. "+
			"Blocked connections are shown on the dashboard but never reported, because AbuseIPDB accepts only completed connections.")
	}
	return out
}

func checkCats(add func(string, ...any), field string, cats []int) {
	if len(cats) == 0 {
		add("%s: at least one category is required", field)
	}
	for _, id := range cats {
		if id < 1 || id > 23 {
			add("%s: unknown AbuseIPDB category %d (valid: 1-23)", field, id)
		}
	}
}

// ParsePrefix accepts an address ("203.0.113.7") or a CIDR ("203.0.113.0/24").
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// IsLoopbackListen reports whether a listen address only accepts local
// connections.
func IsLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
