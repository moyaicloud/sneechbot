package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsDryRun(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	c, err := Load(write(t, "abuseipdb:\n  dry_run: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Sources.SSH.Threshold != 5 || len(c.Sources.Honeypot.Ports) != 3 || c.Web.Listen != "127.0.0.1:8080" {
		t.Fatalf("defaults lost: %+v", c)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "test-key")
	c, err := Load("../../config.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 0 {
		t.Fatalf("example config has warnings: %v", c.Warnings)
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "from-env")
	t.Setenv("SNEECHBOT_WEB_PASSWORD", "pw")
	c, err := Load(write(t, "web:\n  listen: 0.0.0.0:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.AbuseIPDB.APIKey != "from-env" || c.Web.Password != "pw" {
		t.Fatalf("env not applied: %+v", c.AbuseIPDB)
	}
}

func TestValidationErrors(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	t.Setenv("SNEECHBOT_WEB_PASSWORD", "")
	cases := map[string]string{
		"no key":         "{}",
		"short cooldown": "abuseipdb: {dry_run: true, report_cooldown: 5m}",
		"public no pass": "abuseipdb: {dry_run: true}\nweb: {listen: '0.0.0.0:8080'}",
		"bad category":   "abuseipdb: {dry_run: true}\nsources: {ssh: {categories: [99]}}",
		"private live":   "abuseipdb: {api_key: x}\ntesting: {allow_private_ips: true}",
		"bad ignore":     "abuseipdb: {dry_run: true}\nignore: ['not-an-ip']",
		"unknown field":  "abuseipdb: {dry_run: true, typo_field: 1}",
		"dup honeypot":   "abuseipdb: {dry_run: true}\nsources: {honeypot: {ports: [{port: 2222}, {port: 2222}]}}",
		"bad duration":   "abuseipdb: {dry_run: true, settle_delay: soon}",
		"bad ssh mode":   "abuseipdb: {dry_run: true}\nsources: {ssh: {mode: syslog}}",
		"zero threshold": "abuseipdb: {dry_run: true}\nsources: {ssh: {threshold: 0}}",
		"web port text":  "abuseipdb: {dry_run: true}\nweb: {listen: '127.0.0.1:web'}",
		"web port zero":  "abuseipdb: {dry_run: true}\nweb: {listen: '127.0.0.1:0'}",
		"web port high":  "abuseipdb: {dry_run: true}\nweb: {listen: '127.0.0.1:70000'}",
		"web no port":    "abuseipdb: {dry_run: true}\nweb: {listen: '127.0.0.1'}",
		"web on decoy":   "abuseipdb: {dry_run: true}\nweb: {listen: '127.0.0.1:2222'}",
		"quiet > wait":   "abuseipdb: {dry_run: true, quiet_period: 2h, max_wait: 1h}",
		"wait too short": "abuseipdb: {dry_run: true, max_wait: 10s}",
		"quiet too long": "abuseipdb: {dry_run: true, quiet_period: 25h, max_wait: 48h}",
		"one connection": "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_connections: 1}}",
		"min ports one":  "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 1}}",
		"min ports high": "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 4}}",
		"one port, two":  "abuseipdb: {dry_run: true}\nsources: {honeypot: {ports: [{port: 2222}]}}",
		"short window":   "abuseipdb: {dry_run: true}\nsources: {honeypot: {window: 10s}}",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, body)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":     "203.0.113.7/32",
		"203.0.113.77/24": "203.0.113.0/24",
		"2001:db8::1":     "2001:db8::1/128",
		"::ffff:1.2.3.4":  "1.2.3.4/32",
	} {
		p, err := ParsePrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("ParsePrefix(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080": true, "localhost:80": true, "[::1]:80": true,
		":8080": false, "0.0.0.0:80": false, "10.0.0.5:80": false,
	} {
		if got := IsLoopbackListen(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestHoneypotDefaultsAndOldThreshold(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	c, err := Load(write(t, "abuseipdb: {dry_run: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := c.Sources.Honeypot
	if h.MinPorts != 2 || h.MinConnections != 3 || !h.ReportLoginAttempts || h.Window.D().Hours() != 24 || len(c.Warnings) != 0 {
		t.Fatalf("honeypot defaults = %+v warnings=%v", h, c.Warnings)
	}

	// A config written for the old one-hit rule still loads, with a warning.
	c, err = Load(write(t, "abuseipdb: {dry_run: true}\nsources: {honeypot: {threshold: 1, window: 1h}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 1 || c.Sources.Honeypot.MinConnections != 3 {
		t.Fatalf("warnings = %v", c.Warnings)
	}

	// With a single decoy port, the port rule can be turned off.
	if _, err := Load(write(t, "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 0, ports: [{port: 2323}]}}\n")); err != nil {
		t.Fatal(err)
	}
}

func TestWebPortEnv(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	t.Setenv("SNEECHBOT_WEB_PASSWORD", "")
	for _, tc := range []struct{ file, listenEnv, portEnv, want string }{
		{"", "", "9090", "127.0.0.1:9090"},
		{"web: {listen: '[::1]:8080'}", "", "9443", "[::1]:9443"},
		{"web: {listen: 'localhost:8080'}", "", "8181", "localhost:8181"},
		{"", "127.0.0.2:7000", "", "127.0.0.2:7000"},
		{"", "127.0.0.2:7000", "7001", "127.0.0.2:7001"}, // the port wins over the full address
		{"web: {listen: '127.0.0.1:8088'}", "", "", "127.0.0.1:8088"},
	} {
		t.Setenv("SNEECHBOT_WEB_LISTEN", tc.listenEnv)
		t.Setenv("SNEECHBOT_WEB_PORT", tc.portEnv)
		c, err := Load(write(t, "abuseipdb: {dry_run: true}\n"+tc.file+"\n"))
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if c.Web.Listen != tc.want {
			t.Errorf("%+v: listen = %q, want %q", tc, c.Web.Listen, tc.want)
		}
	}

	t.Setenv("SNEECHBOT_WEB_LISTEN", "")
	t.Setenv("SNEECHBOT_WEB_PORT", "dashboard")
	if _, err := Load(write(t, "abuseipdb: {dry_run: true}\n")); err == nil || !strings.Contains(err.Error(), "SNEECHBOT_WEB_PORT") {
		t.Fatalf("bad port from env: err = %v", err)
	}
	// Moving the dashboard to a public address still needs a password.
	t.Setenv("SNEECHBOT_WEB_PORT", "")
	t.Setenv("SNEECHBOT_WEB_LISTEN", "0.0.0.0:9090")
	if _, err := Load(write(t, "abuseipdb: {dry_run: true}\n")); err == nil {
		t.Fatal("public dashboard without a password was accepted")
	}
}

func TestOldSettleDelayWarns(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	c, err := Load(write(t, "abuseipdb: {dry_run: true, settle_delay: 2m}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "settle_delay") ||
		c.AbuseIPDB.QuietPeriod.D() != 6*time.Hour || c.AbuseIPDB.MaxWait.D() != 24*time.Hour {
		t.Fatalf("warnings=%v abuseipdb=%+v", c.Warnings, c.AbuseIPDB)
	}
}
