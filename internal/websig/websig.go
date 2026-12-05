// Package websig recognises malicious HTTP requests: exploit attempts, which
// are attacks on their own, and probes for sensitive paths that scanners
// look for. It is used by the web server log source and the honeypot's HTTP
// decoy.
//
// The lists favour precision over recall: a pattern is only here if an
// ordinary visitor of an ordinary site would practically never request it.
package websig

import (
	"net/url"
	"slices"
	"strings"
)

// Kinds of match.
const (
	None    = ""
	Probe   = "probe"   // a sensitive path scanners look for
	Exploit = "exploit" // an exploit attempt or an attack tool
)

// Match is the result of Classify.
type Match struct {
	Kind   string
	Labels []string // what was recognised, e.g. "Log4Shell", "/.env"
	Path   string   // the normalized path (lowercase, decoded, no query)
}

type sig struct {
	label string
	any   []string // matches if the lowercased, decoded target contains any
}

// exploits are attacks whatever the server answers.
var exploits = []sig{
	{"path traversal", []string{"../", "..\\", "..;/"}},
	{"system file read", []string{"/etc/passwd", "/etc/shadow", "/proc/self/environ", "win.ini", "boot.ini"}},
	{"Log4Shell", []string{"${jndi:", "${${", "${lower:j", "${::-j"}},
	{"command injection", []string{"wget http", "wget+http", "curl http", "curl+http", "chmod 777", "chmod+777",
		"/bin/sh", "/bin/bash", "busybox", "$(wget", "$(curl", "`wget", "`curl", ";wget ", ";curl ", "|wget ", "|curl "}},
	{"PHP code injection", []string{"eval-stdin.php", "php://input", "allow_url_include", "auto_prepend_file",
		"call_user_func_array", "invokefunction", "<?php", "base64_decode("}},
	{"SQL injection", []string{"union select", "union all select", "information_schema", "' or '1'='1", "' or 1=1", "\" or 1=1"}},
	{"XSS", []string{"<script", "javascript:alert", "onerror=alert"}},
	{"Laravel Ignition RCE", []string{"/_ignition/execute-solution"}},
	{"router/IoT exploit", []string{
		"/boaform/", "/gponform/", "/hnap1", "/cgi-bin/luci/;stok=", "/shell?", "/tmunblock.cgi",
		"/setup.cgi?next_file=", "/picsdesc.xml", "/goform/", "/ctrlt/devicemanagement_endpoint",
		"/soap.cgi?service=", "/device.rsp?", "/cgi-bin/mainfunction.cgi", "/cgi-bin/vitogate.cgi",
		"/userrpm/", "/apply.cgi", "/language/swedish", "/board.cgi?cmd="}},
	{"Shellshock", []string{"() { :; };", "() {:;};"}},
}

// tools are attack tools that announce themselves in the User-Agent.
// Research scanners (zgrab, CensysInspect, Expanse) are deliberately absent.
var tools = []string{"sqlmap", "nikto", "nuclei", "wpscan", "gobuster", "dirbuster", "dirb/", "ffuf",
	"fuzz faster u fool", "masscan", "acunetix", "netsparker", "jaeles", "zmeu", "commix", "hydra", "nmap scripting engine"}

// probeContains are sensitive locations, matched anywhere in the path.
var probeContains = []string{"/.env", "/.git/", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.docker/", "/.vscode/",
	"/.ds_store", "/.htpasswd", "/.htaccess", "/wp-config.php", "/phpinfo.php", "/.git"}

// probePrefixes are sensitive applications, matched at the start of the path.
var probePrefixes = []string{"/wp-login.php", "/xmlrpc.php", "/wp-admin", "/phpmyadmin", "/pma/", "/myadmin",
	"/mysqladmin", "/adminer", "/manager/html", "/jmx-console", "/web-console", "/solr/", "/actuator",
	"/server-status", "/server-info", "/owa/", "/ecp/", "/telescope", "/config.json",
	"/configuration.php", "/druid/", "/api/v1/pods", "/v2/_catalog", "/containers/json", "/geoserver/",
	"/remote/login", "/global-protect/", "/dana-na/", "/cgi-bin/", "/backup", "/admin/config.php",
	"/console/login", "/hudson", "/jenkins/login", "/_profiler", "/debug/default/view", "/elmah.axd",
	"/trace.axd", "/sftp-config.json", "/aws.yml", "/docker-compose.yml", "/id_rsa"}

// probeSuffixes are leaked backups and dumps.
var probeSuffixes = []string{".sql", ".sql.gz", ".sql.zip", ".sqlite", ".bak", ".old", ".swp", "~",
	"/backup.zip", "/backup.tar.gz", "/www.zip", "/site.zip", "/db.zip", ".env"}

// never are paths that look sensitive but are legitimate.
var never = []string{"/.well-known/"}

// Classify looks at a request target (path and query, as logged) and its
// User-Agent.
func Classify(target, userAgent string) Match {
	low := strings.ToLower(target)
	dec := decode(low)
	path := dec
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	m := Match{Path: path}
	ua := strings.ToLower(userAgent)

	for _, s := range exploits {
		for _, needle := range s.any {
			if strings.Contains(low, needle) || strings.Contains(dec, needle) ||
				(s.label == "Log4Shell" || s.label == "Shellshock") && strings.Contains(ua, needle) {
				m.Labels = append(m.Labels, s.label)
				break
			}
		}
	}
	for _, t := range tools {
		if strings.Contains(ua, t) {
			m.Labels = append(m.Labels, "attack tool "+strings.TrimSuffix(t, "/"))
			break
		}
	}
	if len(m.Labels) > 0 {
		m.Kind = Exploit
		return m
	}

	for _, n := range never {
		if strings.HasPrefix(path, n) {
			return m
		}
	}
	if slices.ContainsFunc(probeContains, func(s string) bool { return strings.Contains(path, s) }) ||
		slices.ContainsFunc(probePrefixes, func(s string) bool { return strings.HasPrefix(path, s) }) ||
		slices.ContainsFunc(probeSuffixes, func(s string) bool { return strings.HasSuffix(path, s) }) {
		m.Kind = Probe
		m.Labels = []string{shorten(path, 40)}
	}
	return m
}

// decode undoes URL encoding, twice (scanners double-encode), keeping the
// input where decoding fails.
func decode(s string) string {
	for range 2 {
		d, err := url.PathUnescape(strings.ReplaceAll(s, "+", " "))
		if err != nil || d == s {
			break
		}
		s = d
	}
	return s
}

func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ParseDetail splits an event detail written as "<request line>" or
// "<request line>\nUser-Agent: <agent>" (after SanitizeText, which writes
// the newline as the two characters `\n`) into the target and agent.
func ParseDetail(detail string) (target, userAgent string) {
	line, rest, _ := strings.Cut(detail, `\n`)
	if ua, ok := strings.CutPrefix(rest, "User-Agent: "); ok {
		userAgent = ua
	}
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		target = parts[1]
	} else if len(parts) == 1 {
		target = parts[0]
	}
	return target, userAgent
}
