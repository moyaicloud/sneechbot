// Package websig judges HTTP requests from web server logs and from the
// honeypot's HTTP decoy. A wrong verdict gets an innocent visitor reported,
// so there are three:
//
//   - Exploit: no visitor ever sends this. One is enough for a report.
//   - Suspect: it looks like an attack, but a visitor can send it too, by
//     typing it into a search box or by following a prepared link.
//   - Probe: a sensitive path that scanners look for.
//
// Suspects and probes only count when several different ones come in.
//
// What a request contains is not enough: visitors search for "union select",
// and statistics scripts send along page titles such as "What is
// /etc/passwd?". So the rules look for payloads that break out of the value
// they are in, which text about attacks does not do.
package websig

import (
	"regexp"
	"slices"
	"strings"
)

// Kinds of match. They are also the kinds of web events.
const (
	None    = ""
	Probe   = "probe"
	Suspect = "suspicious"
	Exploit = "exploit"
)

// Match is the result of Classify.
type Match struct {
	Kind   string
	Labels []string // what was recognised, e.g. "Log4Shell", "/.env"
	Path   string   // the decoded path in lower case, without the query
	// Key tells probes and suspicious requests apart: only those with
	// different keys add up.
	Key string
	// IfRefused is set when only the path gives the request away. If the
	// server has that path, the request proves nothing.
	IfRefused bool
}

// request is an HTTP request, decoded and in lower case.
type request struct {
	method, path, agent string
	rawPath             string // still URL-encoded
	params              []param
}

type param struct{ name, value string }

// freeText are query parameters that carry what visitors typed, or titles
// and addresses that statistics scripts and login redirects pass along. A
// payload in one of them is only suspicious.
var freeText = set("q", "s", "query", "search", "searchword", "search_query", "searchterm", "search_term",
	"keyword", "keywords", "kw", "term", "text", "title", "t", "subject", "message", "msg", "comment",
	"content", "body", "description", "code", "snippet", "url", "uri", "u", "link", "ref", "referer", "referrer",
	"urlref", "action_name", "dt", "dl", "dr", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
	"next", "return", "return_to", "returnurl", "redirect", "redirect_to", "redirect_uri", "continue", "goto", "back")

// rules judge the path, every query parameter and the User-Agent. Each
// knows one kind of attack; a nil function means it does not look there.
var rules = []struct {
	label string
	path  func(*request) string
	param func(*request, param) string
	agent func(string) string
}{
	{label: "path traversal", path: traversalPath, param: traversalParam},
	{label: "system file read", path: systemFilePath, param: systemFileParam},
	// Certain even in a search box: scanners put it everywhere, and nobody
	// types a complete one.
	{label: "Log4Shell", path: func(r *request) string { return log4shell(firstWord(r.path)) },
		param: func(_ *request, p param) string { return log4shell(firstWord(p.value)) }, agent: log4shell},
	{label: "Shellshock", agent: func(a string) string { return when(shellshock.MatchString(a)) }},
	{label: "command injection", path: commandPath, param: commandParam},
	{label: "PHP code injection", path: func(r *request) string { return when(strings.HasSuffix(r.path, "/eval-stdin.php")) },
		param: phpParam},
	{label: "SQL injection", param: func(_ *request, p param) string { return p.verdict(sqlInjection.MatchString(p.value)) }},
	{label: "XSS", param: xssParam},
	{label: "Laravel Ignition RCE", path: func(r *request) string { return when(strings.Contains(r.path, "/_ignition/execute-solution")) }},
}

// Classify judges a request line, such as "GET /.env HTTP/1.1", and the
// User-Agent sent with it.
func Classify(line, userAgent string) Match {
	r := parse(line, userAgent)
	m := Match{Path: r.path}
	for _, rule := range rules {
		found := None
		if rule.path != nil {
			found = rule.path(r)
		}
		if rule.agent != nil {
			found = worst(found, rule.agent(r.agent))
		}
		if rule.param != nil {
			for _, p := range r.params {
				if p.plain() {
					continue
				}
				v := rule.param(r, p)
				if v == Suspect && m.Key == "" {
					// Only the payload: statistics scripts add a random
					// number to every request.
					m.Key = cut(r.path+"?"+p.name+"="+p.value, 200)
				}
				found = worst(found, v)
			}
		}
		if found != None {
			m.Labels = append(m.Labels, rule.label)
			m.Kind = worst(m.Kind, found)
		}
	}
	for _, t := range tools {
		if strings.Contains(r.agent, t.sign) {
			m.Labels = append(m.Labels, "attack tool "+t.name)
			m.Kind = Exploit
			break
		}
	}
	if r.routerExploit() {
		m.Labels = append(m.Labels, "router/IoT exploit")
		m.IfRefused = m.Kind != Exploit
		m.Kind = Exploit
	}
	switch m.Kind {
	case Exploit:
		m.Key = "" // counts on its own
	case Suspect:
		if m.Key == "" { // in the User-Agent
			m.Key = cut(r.path+" "+r.agent, 200)
		}
	default:
		if m.Key = r.probe(); m.Key != "" {
			m.Kind, m.IfRefused, m.Labels = Probe, true, []string{shorten(r.path, 40)}
		}
	}
	return m
}

// ClassifyDecoy judges a request to the HTTP decoy. It has no real visitors,
// so there anything that looks like an attack is one.
func ClassifyDecoy(line, userAgent string) Match {
	m := Classify(line, userAgent)
	if m.Kind == Exploit {
		return m
	}
	r := parse(line, userAgent)
	all := r.path + "\n" + r.agent
	for _, p := range r.params {
		all += "\n" + p.name + "=" + p.value
	}
	var labels []string
	if m.Kind == Suspect {
		labels = m.Labels
	}
	for _, w := range words {
		if slices.ContainsFunc(w.any, func(s string) bool { return strings.Contains(all, s) }) && !slices.Contains(labels, w.label) {
			labels = append(labels, w.label)
		}
	}
	if len(labels) > 0 {
		m = Match{Kind: Exploit, Labels: labels, Path: m.Path}
	}
	return m
}

// words mark an attack on the decoy, but not on a real website.
var words = []struct {
	label string
	any   []string
}{
	{"path traversal", []string{"../", "..\\"}},
	{"system file read", []string{"/etc/passwd", "/etc/shadow", "/proc/self/", "win.ini", "boot.ini"}},
	{"Log4Shell", []string{"${jndi", "${${"}},
	{"command injection", []string{"wget ", "curl ", "chmod ", "/bin/sh", "/bin/bash", "busybox", "${ifs}"}},
	{"PHP code injection", []string{"php://", "allow_url_include", "auto_prepend_file", "call_user_func", "<?php", "base64_decode("}},
	{"SQL injection", []string{"union select", "union all select", "information_schema", "' or ", "\" or "}},
	{"XSS", []string{"<script", "onerror=", "javascript:"}},
}

// tools are attack tools that announce themselves in the User-Agent.
// Research scanners (zgrab, CensysInspect, Expanse) are deliberately absent.
var tools = []struct{ sign, name string }{
	{"sqlmap/", "sqlmap"}, {"nikto", "nikto"}, {"projectdiscovery/nuclei", "nuclei"}, {"wpscan", "wpscan"},
	{"gobuster", "gobuster"}, {"dirbuster", "dirbuster"}, {"fuzz faster u fool", "ffuf"}, {"masscan", "masscan"},
	{"acunetix", "acunetix"}, {"netsparker", "netsparker"}, {"jaeles", "jaeles"}, {"zmeu", "zmeu"},
	{"commix/", "commix"}, {"(hydra)", "hydra"}, {"nmap scripting engine", "nmap scripting engine"},
}

// Path traversal. Browsers resolve ".." in a path before they send it, and
// encoded dots too, so those never come from a visitor. Simple crawlers do
// send a plain "/blog/../style.css".
var (
	encodedDot = regexp.MustCompile(`%(?:25)*2e|%%32%65`)
	secretFile = regexp.MustCompile(`(?:^|[/\\])(?:etc[/\\]+(?:passwd|shadow|hosts|group)|proc[/\\]+self[/\\]|win\.ini|boot\.ini|` +
		`wp-config\.php|web\.config|\.env|\.ht(?:passwd|access)|\.git[/\\]|\.aws[/\\]|\.ssh[/\\]|id_rsa)`)
	osFile = regexp.MustCompile(`(?:^|[/\\])(?:etc[/\\]+(?:passwd|shadow|hosts|group)|proc[/\\]+self[/\\]|win\.ini|boot\.ini)`)
	// osFileValue is a parameter that is nothing but a system file.
	osFileValue = regexp.MustCompile(`^(?:file:/+)?/(?:etc/(?:passwd|shadow|hosts|group)|proc/self/\w+)(?:\x00.*)?$|` +
		`^(?:file:/+)?[a-z]:[/\\]+(?:windows[/\\]+win\.ini|boot\.ini)$`)
)

func traversalPath(r *request) string {
	up, above := climbs(r.path)
	return when(up > 0 && (above >= 3 || encodedDot.MatchString(r.rawPath) || strings.Contains(r.path, "..;/") ||
		strings.Contains(r.path, `..\`) || secretFile.MatchString(r.path)))
}

func traversalParam(_ *request, p param) string {
	v := firstWord(p.value)
	switch up := strings.Count(v, "../") + strings.Count(v, `..\`); {
	case up > 0 && secretFile.MatchString(v):
		return p.verdict(true)
	case up >= 3: // climbs far, to nowhere in particular
		return Suspect
	}
	return None
}

func systemFilePath(r *request) string {
	up, _ := climbs(r.path)
	return when(up > 0 && osFile.MatchString(r.path))
}

func systemFileParam(_ *request, p param) string {
	v := firstWord(p.value)
	switch {
	case strings.Contains(v, "..") && osFile.MatchString(v):
		return p.verdict(true)
	case osFileValue.MatchString(p.value) && (!freeText[p.name] || strings.HasPrefix(v, "file:")):
		return Suspect
	}
	return None
}

// climbs counts the ".." in a path, and how far it leads above the root.
func climbs(path string) (up, above int) {
	depth := 0
	for _, seg := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }) {
		switch strings.TrimSuffix(seg, ";") {
		case ".":
		case "..":
			up++
			depth--
			above = max(above, -depth)
		default:
			depth++
		}
	}
	return up, above
}

// Log4Shell hides behind nested lookups: ${${lower:j}ndi:...}.
var (
	lookupDefault = regexp.MustCompile(`\$\{[^${}]*?:-([^${}]*)\}`)       // ${anything:-x} is x
	lookupCase    = regexp.MustCompile(`\$\{(?:lower|upper):([^${}]*)\}`) // ${lower:x} is x
	jndiURL       = regexp.MustCompile(`\$\{jndi:[a-z]+:/*[^/\s}]`)
)

func log4shell(s string) string {
	if !strings.Contains(s, "${") {
		return None
	}
	for range 10 {
		t := lookupCase.ReplaceAllString(lookupDefault.ReplaceAllString(s, "$1"), "$1")
		if t == s {
			break
		}
		s = t
	}
	switch {
	case jndiURL.MatchString(s):
		return Exploit
	case strings.Contains(s, "${jndi:"):
		return Suspect
	}
	return None
}

// Shellshock arrives in headers. A function in a query is just code.
var shellshock = regexp.MustCompile(`^\(\)\s*\{`)

// Command injection: a shell separator, then a command with an argument that
// makes sense. Nothing but one word may come before it.
var (
	shellSpace = regexp.MustCompile(`\$\{ifs[^}]*\}|\$ifs(?:\$\d)?`)
	injected   = regexp.MustCompile("^\\S*?(?:[;|`\n]|&&|\\$\\()\\s*(?:/(?:usr/)?s?bin/)?(?:" +
		`(?:wget|curl|tftp|ftpget)\s+(?:-|https?:|ftp:|\d|\$)|` +
		`(?:cd|cat|ls|rm|cp|mv|sh|bash|ash|nc|ncat|perl|python3?|php|ping|nslookup|echo|uname|mkdir|touch)\s+(?:-|\.{0,2}/|\$)|` +
		`chmod\s+(?:\d|\+|u\+|-)|sleep\s+\d|busybox\s+\w)`)
	// loader downloads a file from a bare address and runs it, as malware
	// that spreads by itself does.
	loader = regexp.MustCompile(`^[^a-z]*(?:(?:/bin/)?(?:cd|rm|busybox|sh|cat|mkdir)\s.*?)?\b(?:wget|curl|tftp|ftpget)\s.*?` +
		`\b(?:\d{1,3}\.){3}\d{1,3}\b.*?[;|&]\s*(?:/bin/)?(?:sh|bash|chmod|busybox|perl|python|\.?/)`)
	startsWithCommand = regexp.MustCompile(`^\s*(?:/bin/)?(?:cd|rm|wget|curl|tftp|busybox|cat|echo|id|uname|ls|killall|sh)\b`)
)

// shellChars: without one of these there is no injected command.
const shellChars = ";|&$`\n"

func commandPath(r *request) string {
	if !strings.ContainsAny(r.path, shellChars) {
		return None
	}
	v := strings.ReplaceAll(r.path, "+", " ")
	return when(shellSpace.MatchString(v) || injected.MatchString(v))
}

func commandParam(_ *request, p param) string {
	if !strings.ContainsAny(p.value, shellChars) {
		return None
	}
	v := shellSpace.ReplaceAllString(p.value, " ")
	return p.verdict(injected.MatchString(v) || loader.MatchString(v) || v != p.value && !freeText[p.name])
}

// PHP: PHPUnit's eval-stdin.php, PHP's own wrappers, options passed to
// php-cgi, and the ThinkPHP hole, which reuses the search parameter "s".
var (
	phpValue = regexp.MustCompile(`^(?:php://(?:input$|filter/)|data://text/plain|expect://)|` +
		`^\S*?<\?(?:php|=).*?\b(?:eval|system|exec|shell_exec|passthru|assert|file_put_contents|phpinfo|md5)\s*\(`)
	phpOption = regexp.MustCompile(`^\W?d\s+(?:allow_url_include|auto_prepend_file|cgi\.|disable_functions|open_basedir|safe_mode)`)
	thinkPHP  = regexp.MustCompile(`^\S*?think\\+(?:app|container)/invokefunction|^\S*?\\think\\+(?:request|template|view|module)`)
)

func phpParam(r *request, p param) string {
	switch {
	case phpOption.MatchString(p.value):
		return Exploit
	case thinkPHP.MatchString(p.value) && len(r.params) > 1: // with the function to call
		return Exploit
	}
	return p.verdict(phpValue.MatchString(p.value) || thinkPHP.MatchString(p.value))
}

// SQL injection: a number, or something that closes a string, and then SQL.
var sqlInjection = regexp.MustCompile(`^(?:-?\d+\)*|\S*?['")]+)\s*(?:` +
	`union\s+(?:all\s+|distinct\s+)?select\b|` +
	`(?:or|and|xor|\|\|)\s*\(*\s*(?:['"]?\d+['"]?\s*=\s*['"]?\d+|['"]\w*['"]\s*=\s*['"]\w*)|` +
	`(?:or|and|xor|\|\||;)\W.*?\b(?:(?:pg_)?sleep\(|benchmark\(|extractvalue\(|updatexml\(|information_schema\.)|` +
	`.*?\bwaitfor\s+delay\s*')`)

var sqlComment = regexp.MustCompile(`/\*.*?\*/`)

var xss = regexp.MustCompile(`^\S*?(?:<script\b[^>]*>[^<]*\b(?:alert|prompt|confirm|eval|fetch|document|atob)\b|<script\s+src\s*=|` +
	`<(?:img|svg|iframe|body|input|details)\b[^>]*\bon\w+\s*=|["']\s*on(?:error|load|focus|mouseover|click)\s*=|` +
	`javascript:\s*(?:alert|prompt|confirm|eval)\b)`)

// xssParam is never certain: the browser of someone who followed a prepared
// link sends the payload, so the sender can be the victim.
func xssParam(_ *request, p param) string {
	if xss.MatchString(p.value) {
		return Suspect
	}
	return None
}

// routerPaths belong to routers and cameras with known holes.
var routerPaths = []string{"/boaform/", "/gponform/", "/goform/", "/hnap1", "/tmunblock.cgi", "/picsdesc.xml", "/ctrlt/",
	"/userrpm/", "/device.rsp", "/cgi-bin/mainfunction.cgi", "/cgi-bin/vitogate.cgi", "/cgi-bin/luci/;stok=/"}

func (r *request) routerExploit() bool {
	return hasPrefix(r.path, routerPaths) != "" ||
		r.path == "/shell" && len(r.params) > 0 && startsWithCommand.MatchString(r.params[0].value) ||
		r.path == "/setup.cgi" && slices.Contains(r.params, param{"todo", "syscmd"})
}

// probeContains are sensitive locations, matched anywhere in the path.
var probeContains = []string{"/.env", "/.git", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.docker/", "/.vscode/",
	"/.ds_store", "/.htpasswd", "/.htaccess", "/wp-config.php", "/phpinfo.php"}

// oldLinks are probed by scanners, but bookmarks and search engines lead
// there too, on a site that used to have them. All of them are one probe.
var oldLinks = []string{"/wp-login.php", "/wp-admin", "/xmlrpc.php", "/cgi-bin/", "/backup",
	"/apply.cgi", "/setup.cgi", "/soap.cgi", "/board.cgi"}

// probePrefixes are sensitive applications, matched at the start of the path.
var probePrefixes = []string{"/phpmyadmin", "/pma/", "/myadmin",
	"/mysqladmin", "/adminer", "/manager/html", "/jmx-console", "/web-console", "/solr/", "/actuator",
	"/server-status", "/server-info", "/owa/", "/ecp/", "/telescope", "/config.json",
	"/configuration.php", "/druid/", "/api/v1/pods", "/v2/_catalog", "/containers/json", "/geoserver/",
	"/remote/login", "/global-protect/", "/dana-na/", "/admin/config.php",
	"/console/login", "/hudson", "/jenkins/login", "/_profiler", "/debug/default/view", "/elmah.axd",
	"/trace.axd", "/sftp-config.json", "/aws.yml", "/docker-compose.yml", "/id_rsa",
	"/etc/passwd", "/etc/shadow", "/proc/self/"}

// probeSuffixes are leaked backups and dumps.
var probeSuffixes = []string{".sql", ".sql.gz", ".sql.zip", ".sqlite", ".bak", ".old", ".swp", "~",
	"/backup.zip", "/backup.tar.gz", "/www.zip", "/site.zip", "/db.zip", ".env"}

// never are paths that look sensitive, but that ordinary clients request:
// certificates, and what a WordPress site's own pages load.
var never = []string{"/.well-known/", "/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php", "/wp-admin/css/",
	"/wp-admin/js/", "/wp-admin/images/", "/wp-admin/load-styles.php", "/wp-admin/load-scripts.php"}

// probe returns what a request for a sensitive path counts as, or "".
// Different pages of one application are one probe.
func (r *request) probe() string {
	// Other methods are for tools such as WebDAV clients: macOS asks every
	// shared folder for its .DS_Store.
	if m := r.method; m != "GET" && m != "HEAD" && m != "POST" || hasPrefix(r.path, never) != "" {
		return ""
	}
	if slices.ContainsFunc(probeContains, func(s string) bool { return strings.Contains(r.path, s) }) ||
		slices.ContainsFunc(probeSuffixes, func(s string) bool { return strings.HasSuffix(r.path, s) }) {
		return r.path
	}
	if hasPrefix(r.path, oldLinks) != "" {
		return "old links"
	}
	return hasPrefix(r.path, probePrefixes)
}

// plain reports whether p is only letters, digits and "_-.", which no payload
// is. It saves work, because most parameters are.
func (p param) plain() bool {
	return !strings.ContainsFunc(p.value, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.')
	})
}

// verdict is what a payload in p means.
func (p param) verdict(payload bool) string {
	switch {
	case !payload:
		return None
	case freeText[p.name]:
		return Suspect
	}
	return Exploit
}

// requestLine is "METHOD target HTTP/x.y". Older web servers accept spaces in
// the target, and a stored line can be cut off.
var requestLine = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z-]{2,19}) +(\S.*?)(?: +HTTP/[\d.]+)?$`)

// plainName is what the name of a query parameter looks like. A payload can
// contain "=" too, and then the part before it is no name.
var plainName = regexp.MustCompile(`^[\w\[\].:$~-]*$`)

// These bound the work an attacker can cause with one long request.
const (
	maxTarget = 4096
	maxParams = 100
)

func parse(line, agent string) *request {
	r := &request{agent: strings.ToLower(agent)}
	m := requestLine.FindStringSubmatch(line)
	if m == nil {
		return r // no HTTP, such as a TLS handshake on port 80
	}
	r.method = strings.ToUpper(m[1])
	target := strings.ToLower(cut(m[2], maxTarget))
	if scheme, rest, ok := strings.Cut(target, "://"); ok && (scheme == "http" || scheme == "https") {
		_, target, _ = strings.Cut(rest, "/") // "GET http://host/path", as sent to a proxy
		target = "/" + target
	}
	raw, query, _ := strings.Cut(target, "?")
	r.rawPath = raw
	r.path = strings.ToLower(slashes.ReplaceAllString(decode(raw), "/"))
	if query == "" {
		return r
	}
	// A single & separates parameters; && belongs to a shell command.
	for _, p := range strings.SplitN(strings.ReplaceAll(query, "&&", "%26%26"), "&", maxParams) {
		name, value, ok := strings.Cut(p, "=")
		if name = decodeQuery(name); !ok || !plainName.MatchString(name) {
			name, value = "", p
		}
		r.params = append(r.params, param{name, sqlComment.ReplaceAllString(decodeQuery(value), " ")})
	}
	return r
}

var slashes = regexp.MustCompile(`/{2,}`)

func decodeQuery(s string) string {
	return strings.ToLower(decode(strings.ReplaceAll(s, "+", " ")))
}

// decode undoes URL encoding, twice, because scanners encode twice to get
// past filters. Broken escapes stay as they are.
func decode(s string) string {
	for range 2 {
		if !strings.Contains(s, "%") {
			break
		}
		s = percentEscape.ReplaceAllStringFunc(s, func(e string) string { return string([]byte{unhex(e[1])<<4 | unhex(e[2])}) })
	}
	return s
}

var percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// logEscape is how nginx, Apache and SanitizeText write special characters.
var logEscape = regexp.MustCompile(`\\(?:x[0-9A-Fa-f]{2}|[\\"nrtvbf])`)

// Unescape restores what a log or a stored detail has escaped: \x22, \\, \n.
func Unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return logEscape.ReplaceAllStringFunc(s, func(e string) string {
		switch e[1] {
		case 'x':
			return string([]byte{unhex(e[2])<<4 | unhex(e[3])})
		case 'n':
			return "\n"
		case 'r':
			return "\r"
		case 't', 'v', 'b', 'f':
			return "\t"
		}
		return e[1:]
	})
}

// SplitDetail splits a stored event detail, "<request line>\nUser-Agent:
// <agent>", in which the newline is written as the two characters `\n`.
func SplitDetail(detail string) (line, userAgent string) {
	line, userAgent, _ = strings.Cut(detail, `\nUser-Agent: `)
	return Unescape(line), Unescape(userAgent)
}

// Reclassify judges a stored web request again, so that what an older version
// got wrong is not reported. kind is the verdict it was stored with. It
// stands if the request was cut off, because the reason may be missing.
func Reclassify(detail, kind string) Match {
	m := Classify(SplitDetail(detail))
	if m.Kind == None && strings.HasSuffix(detail, "…") {
		m.Kind, m.Key = kind, m.Path
	}
	return m
}

func when(certain bool) string {
	if certain {
		return Exploit
	}
	return None
}

// worst returns the more certain of two verdicts.
func worst(a, b string) string {
	if a == Exploit || b == Exploit {
		return Exploit
	}
	if a == Suspect || b == Suspect {
		return Suspect
	}
	return None
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// hasPrefix returns the first of prefixes that s starts with, or "".
func hasPrefix(s string, prefixes []string) string {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return p
		}
	}
	return ""
}

func set(items ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range items {
		m[s] = true
	}
	return m
}

func cut(s string, n int) string { return s[:min(n, len(s))] }

func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
