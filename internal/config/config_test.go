package config

import (
	"os"
	"path/filepath"
	"testing"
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
	if _, err := Load("../../config.example.yml"); err != nil {
		t.Fatal(err)
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "from-env")
	t.Setenv("ABUSEBOT_WEB_PASSWORD", "pw")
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
	t.Setenv("ABUSEBOT_WEB_PASSWORD", "")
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
