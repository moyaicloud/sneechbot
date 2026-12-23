package web

import (
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/ports"
	"github.com/moyaicloud/sneechbot/internal/sources"
)

func (s *Server) funcs() template.FuncMap {
	return template.FuncMap{
		"flag":          flag,
		"country":       countryName,
		"catName":       abuseipdb.CategoryName,
		"comma":         commaAny,
		"portLabel":     s.portLabel,
		"eventPort":     s.eventPort,
		"allowReason":   allowReason,
		"loginVia":      loginVia,
		"ago":           func(t time.Time) string { return ago(t, s.d.Now()) },
		"after":         func(t time.Time) bool { return t.After(s.d.Now()) },
		"ts":            fmtTime,
		"short":         shortTime,
		"iso":           func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"zero":          func(t time.Time) bool { return t.IsZero() },
		"scoreLevel":    scoreLevel,
		"scoreLevelInt": func(v int) string { return scoreLevel(&v) },
		"deref1":        func(p *bool) bool { return p != nil && *p },
		"list":          func(v ...string) []string { return v },
		"deref":         func(p *int) int { return deref(p) },
		"join":          strings.Join,
		"add":           func(a, b int) int { return a + b },
		"sub":           func(a, b int) int { return a - b },
		"pct":           pctOf,
		"statusLevel":   statusLevel,
		"kindLabel":     kindLabel,
		"eventLabel":    eventLabel,
		"detailParts":   detailParts,
		"sourceSlot":    sourceSlot,
		"dict":          dict,
	}
}

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// flag returns the emoji flag for a two-letter country code.
func flag(cc string) string {
	if len(cc) != 2 {
		return ""
	}
	cc = strings.ToUpper(cc)
	if cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(cc[0]-'A'), 0x1F1E6 + rune(cc[1]-'A')})
}

func countryName(cc string) string {
	if n, ok := countryNames[strings.ToUpper(cc)]; ok {
		return n
	}
	return cc
}

// commaAny formats any integer type with thousands separators.
func commaAny(v any) string {
	switch n := v.(type) {
	case int:
		return comma(n)
	case int64:
		return comma(int(n))
	case uint64:
		return comma(int(n))
	case uint32:
		return comma(int(n))
	case int32:
		return comma(int(n))
	}
	return fmt.Sprint(v)
}

func comma(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("Jan 2 15:04")
}

// ago renders a relative time: "3m ago", "in 2h".
func ago(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	if d < 0 {
		return "in " + humanDuration(-d)
	}
	if d < 10*time.Second {
		return "just now"
	}
	return humanDuration(d) + " ago"
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

// windowText writes a detection window in words: "24 hours", "10 minutes".
func windowText(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return unit(int(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int(d/time.Minute), "minute")
	}
	return d.String()
}

// scoreLevel buckets an AbuseIPDB confidence score; the number is always
// printed next to the color, so the color never carries meaning alone.
func scoreLevel(p *int) string {
	if p == nil {
		return "none"
	}
	switch v := *p; {
	case v >= 75:
		return "critical"
	case v >= 25:
		return "warning"
	default:
		return "low"
	}
}

func statusLevel(status string) string {
	switch status {
	case "sent":
		return "good"
	case "dry_run", "pending":
		return "info"
	case "skipped", "cancelled":
		return "muted"
	default:
		return "critical"
	}
}

func kindLabel(kind string) string {
	switch kind {
	case "auth_fail":
		return "failed login"
	case "invalid_user":
		return "invalid user"
	case "scan":
		return "scan"
	case "ban":
		return "fail2ban ban"
	case "blocked":
		return "blocked by firewall"
	case "exploit":
		return "exploit attempt"
	case "suspicious":
		return "suspicious request"
	case "login_ok":
		return "logged in"
	case "connect":
		return "connected"
	case "probe":
		return "sent data"
	case "login_attempt":
		return "login attempt"
	}
	return kind
}

// eventLabel names an event for the events table, where the same kind can
// mean different things per source.
func eventLabel(source, kind string) string {
	if source == "web" && kind == "probe" {
		return "probed a sensitive path"
	}
	return kindLabel(kind)
}

// DetailParts is an event detail split for display.
type DetailParts struct{ Main, UA string }

// detailParts splits a web request detail, written as "<request line>\n
// User-Agent: <agent>" (the newline escaped as the two characters `\n`),
// so the agent can go on its own line. Anything else, such as a raw
// payload that happens to contain HTTP headers, is left whole.
func detailParts(d string) DetailParts {
	main, ua, ok := strings.Cut(d, `\nUser-Agent: `)
	if rest := main + ua; !ok || strings.Contains(rest, `\n`) || strings.Contains(rest, `\r`) {
		return DetailParts{Main: d}
	}
	return DetailParts{Main: main, UA: ua}
}

// sourceSlot is the fixed categorical slot of a source (1-based).
func sourceSlot(src string) int {
	for i, s := range SeriesOrder {
		if s == src {
			return i + 1
		}
	}
	return 0
}

func (s *Server) portLabel(port int) string {
	return sources.PortLabel(port, s.d.Cfg.Sources.Honeypot.Ports)
}

// allowReason describes why an address is on the allowlist.
func allowReason(reason string) string {
	switch reason {
	case "manual":
		return "ignored by you"
	case "login:ssh":
		return "SSH login"
	case "login:mail":
		return "mail login"
	}
	return reason
}

// loginVia says how an address logged in: "logged in over SSH".
func loginVia(source string) string {
	if source == event.SourceMail {
		return "to your mail server"
	}
	return "over SSH"
}

// eventPort labels an event's port: the decoy's name for the honeypot, the
// usual service otherwise ("3389/rdp").
func (s *Server) eventPort(source string, port int) string {
	if source == "honeypot" {
		return s.portLabel(port)
	}
	return ports.Label(port)
}

// dict builds a map for passing several values to a sub-template.
func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, fmt.Errorf("dict needs key/value pairs")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict key %v is not a string", kv[i])
		}
		m[k] = kv[i+1]
	}
	return m, nil
}
