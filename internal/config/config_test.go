package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
	if c.Sources.SSH.Threshold != 5 || len(c.Sources.Honeypot.Ports) != 7 || c.Web.Listen != "127.0.0.1:8080" {
		t.Fatalf("defaults lost: %+v", c)
	}
}

// The example says that it shows the defaults, and to delete what you don't
// change. So deleting a line must not change anything.
func TestExampleConfigShowsTheDefaults(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	flat := func(path string) map[string]string {
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		var walk func(name string, v reflect.Value)
		walk = func(name string, v reflect.Value) {
			switch v.Kind() {
			case reflect.Struct:
				for i := range v.NumField() {
					walk(name+"."+v.Type().Field(i).Name, v.Field(i))
				}
			case reflect.Slice:
				out[name+" (number of entries)"] = fmt.Sprint(v.Len())
				for i := range v.Len() {
					walk(fmt.Sprintf("%s[%d]", name, i), v.Index(i))
				}
			case reflect.Pointer:
				if !v.IsNil() {
					walk(name, v.Elem())
				}
			default:
				out[name] = fmt.Sprintf("%#v", v)
			}
		}
		walk("", reflect.ValueOf(*c))
		return out
	}
	example, defaults := flat("../../config.example.yml"), flat(write(t, "{}"))
	for name, v := range defaults {
		if example[name] != v {
			t.Errorf("%s is %s without a setting, but the example shows %q", name, v, example[name])
		}
	}
	for name, v := range example {
		if _, ok := defaults[name]; !ok {
			t.Errorf("the example sets %s to %s, which is not a default", name, v)
		}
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
		"no key":         "abuseipdb: {dry_run: false}",
		"short cooldown": "abuseipdb: {dry_run: true, report_cooldown: 5m}",
		"public no pass": "abuseipdb: {dry_run: true}\nweb: {listen: '0.0.0.0:8080'}",
		"bad category":   "abuseipdb: {dry_run: true}\nsources: {ssh: {categories: [99]}}",
		"private live":   "abuseipdb: {dry_run: false, api_key: x}\ntesting: {allow_private_ips: true}",
		"bad ignore":     "abuseipdb: {dry_run: true}\nignore: ['not-an-ip']",
		"unknown field":  "abuseipdb: {dry_run: true, typo_field: 1}",
		"dup honeypot":   "abuseipdb: {dry_run: true}\nsources: {honeypot: {ports: [{port: 2222}, {port: 2222}]}}",
		"bad duration":   "abuseipdb: {dry_run: true, quiet_period: soon}",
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
		"min ports high": "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 8}}",
		"bad protocol":   "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 0, ports: [{port: 8088, protocol: ftp}]}}",
		"http banner":    "abuseipdb: {dry_run: true}\nsources: {honeypot: {min_ports: 0, ports: [{port: 8088, protocol: http, banner: x}]}}",
		"one port, two":  "abuseipdb: {dry_run: true}\nsources: {honeypot: {ports: [{port: 2222}]}}",
		"one port left":  "abuseipdb: {dry_run: true}\nsources: {honeypot: {skip_ports: [23, 1433, 2323, 3389, 5555, 8088]}}",
		"no port left":   "abuseipdb: {dry_run: true}\nsources: {honeypot: {ports: [{port: 2222}], skip_ports: [2222]}}",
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

func TestLocalURL(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1:8080": "http://127.0.0.1:8080", ":9090": "http://127.0.0.1:9090", "0.0.0.0:80": "http://127.0.0.1:80",
		"[::]:8080": "http://[::1]:8080", "[::1]:8080": "http://[::1]:8080", "localhost:8080": "http://localhost:8080",
		"10.0.0.5:8080": "http://10.0.0.5:8080",
	} {
		if got := (&Web{Listen: listen}).LocalURL(); got != want {
			t.Errorf("%s: %s, want %s", listen, got, want)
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
	if h.MinPorts != 2 || h.MinConnections != 3 || !h.ReportLoginAttempts || h.Window.D().Hours() != 24 {
		t.Fatalf("honeypot defaults = %+v", h)
	}

	// Leaving out decoys keeps the others as they are.
	c, err = Load(write(t, "sources: {honeypot: {skip_ports: [2222, 3389, 9]}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var left []int
	for _, p := range c.Sources.Honeypot.Ports {
		left = append(left, p.Port)
	}
	if !slices.Equal(left, []int{23, 1433, 2323, 5555, 8088}) || len(Default().Sources.Honeypot.Ports) != 7 {
		t.Fatalf("decoys left: %v", left)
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
		{"web: {listen: '127.0.0.1:8089'}", "", "", "127.0.0.1:8089"},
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

// config.yml files written for older versions set the firewall's thresholds.
// They must keep loading, with a note that the settings do nothing now.
func TestOldFirewallSettingsStillLoad(t *testing.T) {
	t.Setenv("ABUSEIPDB_API_KEY", "")
	c, err := Load(write(t, "abuseipdb: {dry_run: true}\nsources: {ufw: {min_ports: 10, window: 24h, categories: [14], include_udp: true}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(c.Notes(), "\n")
	for _, want := range []string{"sources.ufw", "min_ports", "window", "categories"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes %q do not mention %q", notes, want)
		}
	}
	c, err = Load(write(t, "abuseipdb: {dry_run: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n := c.Notes(); len(n) != 0 {
		t.Errorf("notes for a default config: %q", n)
	}
}

// Decoys on the ports scanners look for most.
func TestDefaultDecoys(t *testing.T) {
	got := map[int]HoneypotPort{}
	for _, p := range Default().Sources.Honeypot.Ports {
		got[p.Port] = p
	}
	for _, port := range []int{23, 1433, 2222, 2323, 3389, 5555, 8088} {
		if got[port].Name == "" || len(got[port].Categories) == 0 {
			t.Errorf("decoy %d = %+v", port, got[port])
		}
	}
	if len(got[23].Prompts) == 0 || got[23].Banner == "" {
		t.Errorf("port 23 has no login prompt: %+v", got[23])
	}
}
