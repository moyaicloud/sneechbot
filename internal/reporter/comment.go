package reporter

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moyaicloud/abusedbip-bot/internal/abuseipdb"
	"github.com/moyaicloud/abusedbip-bot/internal/event"
	"github.com/moyaicloud/abusedbip-bot/internal/store"
)

// CommentOptions controls comment generation.
type CommentOptions struct {
	// Redact lists strings (hostnames, own IPs, domains) that must never
	// appear in a public report; matches are replaced case-insensitively.
	Redact []string
	// Suffix is appended to every comment.
	Suffix string
	// PortLabel renders a honeypot port, e.g. "2323/telnet".
	PortLabel func(port int) string
	// MaxLen is the byte limit; defaults to abuseipdb.MaxCommentLen.
	MaxLen int
}

// BuildComment summarises the evidence for one address. It never includes
// raw log lines, our own addresses or names of real accounts.
func BuildComment(evs []store.EventRow, o CommentOptions) string {
	if o.PortLabel == nil {
		o.PortLabel = strconv.Itoa
	}
	// Redact each piece before anything is cut to width: a truncated
	// hostname would no longer match the redaction pattern.
	red := newRedactor(o.Redact)
	var (
		auth, scans           int
		authFirst, authLast   time.Time
		scanFirst, scanLast   time.Time
		users, scanWhy, jails orderedSet
		hpCount               int
		hpFirst, hpLast       time.Time
		hpPorts               = map[int]int{}
		hpPayload             = map[int]string{}
		hpLogin               = map[int]bool{}
		bans                  int
	)
	span := func(first, last *time.Time, t time.Time) {
		if first.IsZero() || t.Before(*first) {
			*first = t
		}
		if t.After(*last) {
			*last = t
		}
	}
	for _, e := range evs {
		switch e.Source {
		case event.SourceSSH:
			switch e.Kind {
			case event.KindScan:
				scans++
				span(&scanFirst, &scanLast, e.Time)
				scanWhy.add(red(e.Detail))
			default:
				auth++
				span(&authFirst, &authLast, e.Time)
				if e.Kind == event.KindInvalidUser && e.Username != "" {
					users.add(red(e.Username))
				}
			}
		case event.SourceFail2ban:
			bans++
			jails.add(red(e.Detail))
		case event.SourceHoneypot:
			hpCount++
			span(&hpFirst, &hpLast, e.Time)
			hpPorts[e.Port]++
			// Keep one payload per port, preferring a login attempt.
			login := e.Kind == event.KindLogin
			if _, ok := hpPayload[e.Port]; (!ok || login && !hpLogin[e.Port]) &&
				e.Detail != "" && !strings.HasPrefix(e.Detail, "connection dropped") {
				hpPayload[e.Port] = red(e.Detail)
				hpLogin[e.Port] = login
			}
		}
	}

	var parts []string
	if auth > 0 {
		s := fmt.Sprintf("SSH brute-force: %s %s", plural(auth, "failed login attempt"), timeRange(authFirst, authLast))
		if len(users.items) > 0 {
			s += "; non-existent usernames tried: " + users.join(10, 24)
		}
		parts = append(parts, s+".")
	}
	if scans > 0 {
		parts = append(parts, fmt.Sprintf("SSH scanning: %s without a valid handshake (%s) %s.",
			plural(scans, "connection"), scanWhy.join(3, 60), timeRange(scanFirst, scanLast)))
	}
	if hpCount > 0 {
		ports := make([]int, 0, len(hpPorts))
		for p := range hpPorts {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		labels := make([]string, len(ports))
		for i, p := range ports {
			labels[i] = o.PortLabel(p)
			if n := hpPorts[p]; n > 1 {
				labels[i] += fmt.Sprintf(" (x%d)", n)
			}
		}
		s := fmt.Sprintf("Honeypot: unsolicited %s to unused port %s %s",
			plural(hpCount, "connection"), strings.Join(labels, ", "), timeRange(hpFirst, hpLast))
		// Show up to two payloads, login attempts first.
		shown := 0
		for _, wantLogin := range []bool{true, false} {
			for _, p := range ports {
				if pl, ok := hpPayload[p]; ok && hpLogin[p] == wantLogin && shown < 2 {
					verb := "sent on"
					if wantLogin {
						verb = "login attempt on"
					}
					// Already escaped by sources.SanitizeText; %q would double it.
					s += fmt.Sprintf("; %s %s: \"%s\"", verb, o.PortLabel(p), cut(pl, 80))
					shown++
				}
			}
		}
		parts = append(parts, s+".")
	}
	if bans > 0 {
		parts = append(parts, fmt.Sprintf("Banned by fail2ban (jail: %s).", jails.join(5, 40)))
	}
	if o.Suffix != "" {
		parts = append(parts, o.Suffix)
	}
	return finish(red(strings.Join(parts, " ")), o)
}

// newRedactor returns a function replacing every redact term (case-insensitive).
func newRedactor(terms []string) func(string) string {
	var res []*regexp.Regexp
	for _, t := range terms {
		if t = strings.TrimSpace(t); len(t) >= 3 {
			res = append(res, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(t)))
		}
	}
	return func(s string) string {
		for _, re := range res {
			s = re.ReplaceAllString(s, "[redacted]")
		}
		return s
	}
}

func finish(s string, o CommentOptions) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	max := o.MaxLen
	if max <= 0 {
		max = abuseipdb.MaxCommentLen
	}
	return truncate(s, max)
}

// truncate cuts s to at most max bytes on a rune boundary, marking the cut.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const mark = "…"
	cutAt := max - len(mark)
	for cutAt > 0 && !utf8.RuneStart(s[cutAt]) {
		cutAt--
	}
	return s[:cutAt] + mark
}

func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func timeRange(first, last time.Time) string {
	const full = "2006-01-02 15:04:05"
	first, last = first.UTC(), last.UTC()
	switch {
	case first.IsZero():
		return ""
	case last.Sub(first) < time.Second:
		return "at " + first.Format(full) + " UTC"
	case first.Format("2006-01-02") == last.Format("2006-01-02"):
		return fmt.Sprintf("between %s and %s UTC", first.Format(full), last.Format("15:04:05"))
	default:
		return fmt.Sprintf("between %s and %s UTC", first.Format(full), last.Format(full))
	}
}

type orderedSet struct {
	items []string
	seen  map[string]bool
}

func (o *orderedSet) add(s string) {
	if s == "" {
		return
	}
	if o.seen == nil {
		o.seen = map[string]bool{}
	}
	if !o.seen[s] {
		o.seen[s] = true
		o.items = append(o.items, s)
	}
}

// join lists up to max items, each cut to width runes, noting how many more.
func (o *orderedSet) join(max, width int) string {
	n := len(o.items)
	shown := o.items
	if n > max {
		shown = shown[:max]
	}
	out := make([]string, len(shown))
	for i, s := range shown {
		out[i] = cut(s, width)
	}
	s := strings.Join(out, ", ")
	if n > max {
		s += fmt.Sprintf(" (+%d more)", n-max)
	}
	return s
}
