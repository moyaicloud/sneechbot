package reporter

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/store"
	"github.com/moyaicloud/sneechbot/internal/websig"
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

// maxUsernames bounds how many distinct usernames are counted one by one;
// any beyond that are only counted in total, so memory stays bounded.
const maxUsernames = 10000

// maxWebKeys bounds the different web requests that are told apart. No
// threshold is that high.
const maxWebKeys = 1000

// Evidence accumulates statistics about one address's events, one event at
// a time, and writes them up as a report comment. It never includes raw
// log lines, our own addresses or names of real accounts, nor anything
// AbuseIPDB does not accept (see Add).
type Evidence struct {
	o   CommentOptions
	red func(string) string

	total       int
	first, last time.Time
	perHour     map[int64]int // events per clock hour (unix hour)

	auth                int
	authFirst, authLast time.Time
	users               map[string]int
	userOrder           []string
	otherUsers          int // distinct usernames beyond maxUsernames

	scans   int
	scanWhy orderedSet

	hp         int
	hpPorts    map[int]int
	hpLogins   int
	hpPayload  map[int]string
	hpRank     map[int]int // what the kept payload is: rankLogin, rankExploit or 0
	hpExploits countedSet  // exploit attempts on HTTP decoys, by kind

	bans  int
	jails orderedSet

	mail                int        // failed mail logins
	mailFirst, mailLast time.Time  //
	mailProto           countedSet // per protocol

	web         int             // malicious requests in web server logs
	webProbes   countedSet      // sensitive paths probed
	webExploits countedSet      // exploit attempts, by kind
	webSuspects countedSet      // requests that look like an attack, by kind
	webExample  string          // one of those requests, an exploit attempt if there is one
	webCertain  bool            // there was an exploit attempt
	webKeys     map[string]bool // the different probes and suspicious requests
}

// NewEvidence returns an empty tally.
func NewEvidence(o CommentOptions) *Evidence {
	if o.PortLabel == nil {
		o.PortLabel = strconv.Itoa
	}
	redact := NewRedactor(o.Redact)
	return &Evidence{
		o: o,
		// Each piece goes through this before it is cut to width, or half of
		// a hostname would stay. clean comes first: a control character
		// inside a name would hide it.
		red:       func(s string) string { return redact(clean(s)) },
		perHour:   map[int64]int{},
		users:     map[string]int{},
		hpPorts:   map[int]int{},
		hpPayload: map[int]string{},
		hpRank:    map[int]int{},
		webKeys:   map[string]bool{},
	}
}

// Count is the number of events added.
func (e *Evidence) Count() int { return e.total }

// First and Last are the times of the oldest and newest events added.
func (e *Evidence) First() time.Time { return e.first }
func (e *Evidence) Last() time.Time  { return e.last }

// Add counts one event. Connections the firewall blocked are left out: they
// were never completed, and AbuseIPDB does not accept them as evidence. Web
// requests are judged again, because an older version may have counted
// harmless ones.
func (e *Evidence) Add(r store.EventRow) {
	var sig websig.Match
	switch r.Source {
	case event.SourceUFW:
		return
	case event.SourceWeb:
		if sig = websig.Reclassify(r.Detail, r.Kind); sig.Kind == websig.None {
			return
		}
	}
	e.total++
	span(&e.first, &e.last, r.Time)
	e.perHour[r.Time.Unix()/3600]++
	switch r.Source {
	case event.SourceSSH:
		switch r.Kind {
		case event.KindScan:
			e.scans++
			e.scanWhy.add(e.red(r.Detail))
		default:
			e.auth++
			span(&e.authFirst, &e.authLast, r.Time)
			if r.Kind == event.KindInvalidUser && r.Username != "" {
				e.addUser(e.red(r.Username))
			}
		}
	case event.SourceFail2ban:
		e.bans++
		e.jails.add(e.red(r.Detail))
	case event.SourceMail:
		e.mail++
		span(&e.mailFirst, &e.mailLast, r.Time)
		e.mailProto.add(mailProtocol(r.Detail))
	case event.SourceWeb:
		e.web++
		if sig.Kind == websig.Probe {
			e.webProbes.add(cut(e.red(sig.Path), 40))
		} else {
			found := &e.webSuspects
			if sig.Kind == websig.Exploit {
				found = &e.webExploits
			}
			for _, l := range sig.Labels {
				found.add(l)
			}
			if e.webExample == "" || sig.Kind == websig.Exploit && !e.webCertain {
				line, _, _ := strings.Cut(r.Detail, `\nUser-Agent: `)
				e.webExample = e.red(line)
			}
		}
		if sig.Kind == websig.Exploit {
			e.webCertain = true
		} else if len(e.webKeys) < maxWebKeys {
			e.webKeys[sig.Key] = true
		}
	case event.SourceHoneypot:
		e.hp++
		e.hpPorts[r.Port]++
		rank := 0
		switch r.Kind {
		case event.KindLogin:
			e.hpLogins++
			rank = rankLogin
		case event.KindExploit:
			rank = rankExploit
			for _, l := range websig.ClassifyDecoy(websig.SplitDetail(r.Detail)).Labels {
				e.hpExploits.add(l)
			}
		}
		// Keep one payload per port: a login attempt, else an exploit.
		if _, ok := e.hpPayload[r.Port]; (!ok || rank > e.hpRank[r.Port]) &&
			r.Detail != "" && !strings.HasPrefix(r.Detail, "connection dropped") {
			e.hpPayload[r.Port] = e.red(r.Detail)
			e.hpRank[r.Port] = rank
		}
	}
}

// WebEnough reports whether the web requests alone are worth a report: an
// exploit attempt, or at least min different probes and suspicious requests.
func (e *Evidence) WebEnough(min int) bool { return e.webCertain || len(e.webKeys) >= min }

func (e *Evidence) addUser(u string) {
	if _, ok := e.users[u]; ok {
		e.users[u]++
		return
	}
	if len(e.users) >= maxUsernames {
		e.otherUsers++ // approximate: repeats of an uncounted name count again
		return
	}
	e.users[u] = 1
	e.userOrder = append(e.userOrder, u)
}

// BuildComment summarises evs; see Evidence.
func BuildComment(evs []store.EventRow, o CommentOptions) string {
	e := NewEvidence(o)
	for _, r := range evs {
		e.Add(r)
	}
	return e.Comment()
}

// Comment writes the statistics up, within the comment length limit. The
// suffix is always kept; the body is cut if it has to be.
func (e *Evidence) Comment() string {
	var parts []string
	if e.total > 0 {
		parts = append(parts, e.summary())
	}
	if e.auth > 0 {
		s := "SSH brute-force: " + plural(e.auth, "failed login") + rate(e.auth, e.authFirst, e.authLast)
		if n := len(e.users) + e.otherUsers; n > 0 {
			s += fmt.Sprintf("; %s tried", plural(n, "non-existent username"))
			if n > 1 {
				s += ", most often"
			}
			s += ": " + e.topUsers(8, 24)
		}
		parts = append(parts, s+".")
	}
	if e.scans > 0 {
		parts = append(parts, fmt.Sprintf("SSH scanning: %s without a valid handshake (%s).",
			plural(e.scans, "connection"), e.scanWhy.join(3, 60)))
	}
	if e.hp > 0 {
		parts = append(parts, e.honeypot())
	}
	if e.mail > 0 {
		s := "Mail login brute-force: " + plural(e.mail, "failed login") + rate(e.mail, e.mailFirst, e.mailLast)
		if len(e.mailProto.items) > 0 {
			var by []string
			for _, p := range e.mailProto.items {
				by = append(by, fmt.Sprintf("%s %s", p, Commas(e.mailProto.n[p])))
			}
			s += "; " + strings.Join(by, ", ")
		}
		parts = append(parts, s+".")
	}
	if e.web > 0 {
		s := "Web: " + plural(e.web, "malicious request")
		if n := len(e.webProbes.items); n > 0 {
			s += fmt.Sprintf("; probes for %s: %s", plural(n, "sensitive path"), e.webProbes.join(5))
		}
		if len(e.webExploits.items) > 0 {
			s += "; exploit attempts: " + e.webExploits.join(4)
		}
		if len(e.webSuspects.items) > 0 {
			s += "; attack patterns: " + e.webSuspects.join(4)
		}
		if e.webExample != "" {
			// Already escaped by sources.SanitizeText; %q would double it.
			s += fmt.Sprintf("; e.g. \"%s\"", cut(e.webExample, 90))
		}
		parts = append(parts, s+".")
	}
	if e.bans > 0 {
		s := "Banned by fail2ban"
		if e.bans > 1 {
			s += fmt.Sprintf(" %d times", e.bans)
		}
		label := "jail"
		if len(e.jails.items) > 1 {
			label = "jails"
		}
		parts = append(parts, fmt.Sprintf("%s (%s: %s).", s, label, e.jails.join(5, 40)))
	}

	max := e.o.MaxLen
	if max <= 0 {
		max = abuseipdb.MaxCommentLen
	}
	body := e.red(strings.Join(parts, " "))
	suffix := clean(e.o.Suffix)
	if suffix == "" {
		return truncate(body, max)
	}
	if body == "" {
		return truncate(suffix, max)
	}
	if room := max - len(suffix) - 1; room >= 40 {
		return truncate(body, room) + " " + suffix
	}
	return truncate(body+" "+suffix, max)
}

// summary is the opening line: when, how much, and how steadily.
func (e *Evidence) summary() string {
	const full, short = "2006-01-02 15:04:05", "2006-01-02 15:04"
	first, last := e.first.UTC(), e.last.UTC()
	d := last.Sub(first)
	switch {
	case e.total == 1:
		return fmt.Sprintf("Seen once at %s UTC.", first.Format(full))
	case d < time.Second:
		return fmt.Sprintf("%s at %s UTC.", plural(e.total, "event"), first.Format(full))
	case d < time.Hour:
		end := last.Format("15:04:05")
		if first.Format("2006-01-02") != last.Format("2006-01-02") {
			end = last.Format(full)
		}
		return fmt.Sprintf("Activity %s to %s UTC (%s): %s.", first.Format(full), end, duration(d), plural(e.total, "event"))
	}
	hours := int(last.Unix()/3600-first.Unix()/3600) + 1
	peak := 0
	for _, n := range e.perHour {
		peak = max(peak, n)
	}
	end := last.Format(short)
	if first.Format("2006-01-02") == last.Format("2006-01-02") {
		end = last.Format("15:04")
	}
	return fmt.Sprintf("Activity %s to %s UTC (%s): %s, active in %d of %d hours, peak %s in one hour.",
		first.Format(short), end, duration(d), plural(e.total, "event"),
		len(e.perHour), hours, Commas(peak))
}

func (e *Evidence) honeypot() string {
	ports := make([]int, 0, len(e.hpPorts))
	for p := range e.hpPorts {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	labels := make([]string, len(ports))
	for i, p := range ports {
		labels[i] = e.o.PortLabel(p)
		if n := e.hpPorts[p]; n > 1 {
			labels[i] += " (x" + Commas(n) + ")"
		}
	}
	noun := "unused port"
	if len(ports) > 1 {
		noun = fmt.Sprintf("%d unused ports:", len(ports))
	}
	s := fmt.Sprintf("Honeypot: %s to %s %s", plural(e.hp, "connection"), noun, strings.Join(labels, ", "))
	if e.hpLogins > 0 {
		s += fmt.Sprintf(", including %s at a fake login prompt", plural(e.hpLogins, "login attempt"))
	}
	if len(e.hpExploits.items) > 0 {
		s += "; exploit attempts: " + e.hpExploits.join(4)
	}
	// Show up to two payloads: login attempts first, then exploits.
	shown := 0
	for _, want := range []int{rankLogin, rankExploit, 0} {
		for _, p := range ports {
			if pl, ok := e.hpPayload[p]; ok && e.hpRank[p] == want && shown < 2 {
				verb := map[int]string{rankLogin: "login attempt on", rankExploit: "exploit attempt on"}[want]
				if verb == "" {
					verb = "sent on"
				}
				// Already escaped by sources.SanitizeText; %q would double it.
				s += fmt.Sprintf("; %s %s: \"%s\"", verb, e.o.PortLabel(p), cut(pl, 80))
				shown++
			}
		}
	}
	return s + "."
}

// topUsers lists the most-tried usernames with their counts.
func (e *Evidence) topUsers(n, width int) string {
	order := slices.Clone(e.userOrder)
	slices.SortStableFunc(order, func(a, b string) int { return cmp.Compare(e.users[b], e.users[a]) })
	shown := order[:min(n, len(order))]
	out := make([]string, len(shown))
	for i, u := range shown {
		out[i] = cut(u, width)
		if c := e.users[u]; c > 1 {
			out[i] += " (x" + Commas(c) + ")"
		}
	}
	s := strings.Join(out, ", ")
	if more := len(order) - len(shown) + e.otherUsers; more > 0 {
		s += fmt.Sprintf(" (+%s more)", Commas(more))
	}
	return s
}

// rate describes how fast n events came between first and last.
func rate(n int, first, last time.Time) string {
	d := last.Sub(first)
	switch {
	case n < 2 || d < time.Second:
		return ""
	case d < time.Hour:
		return " in " + duration(d)
	}
	perHour := int(float64(n)/d.Hours() + 0.5)
	if perHour == 0 { // a slow attacker
		return " over " + duration(d)
	}
	return fmt.Sprintf(" over %s (about %s an hour)", duration(d), Commas(perHour))
}

func span(first, last *time.Time, t time.Time) {
	if first.IsZero() || t.Before(*first) {
		*first = t
	}
	if t.After(*last) {
		*last = t
	}
}

// duration writes d compactly: "45s", "4m 12s", "19h 39m", "2d 3h".
func duration(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}

// Commas writes n with thousands separators.
func Commas(n int) string {
	s := strconv.Itoa(n)
	sign := ""
	if n < 0 {
		sign, s = "-", s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return sign + s
}

// minTerm is the length of the shortest redact term. A shorter one would hit
// ordinary words.
const minTerm = 3

// NewRedactor returns a function that replaces every redact term, in upper or
// lower case. If a text was cut off ("…") in the middle of a term, the part
// that is left is replaced as well.
func NewRedactor(terms []string) func(string) string {
	var names []string
	for _, t := range terms {
		if t = strings.TrimSpace(t); len(t) >= minTerm {
			names = append(names, t)
		}
	}
	// The longest first, or shop.example.com would become shop.[redacted].
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	var res []*regexp.Regexp
	for _, t := range names {
		res = append(res, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(t)))
	}
	return func(s string) string {
		for _, re := range res {
			s = re.ReplaceAllString(s, "[redacted]")
		}
		head, wasCut := strings.CutSuffix(s, "…")
		if !wasCut {
			return s
		}
		left := 0 // length of the part that is left
		for _, t := range names {
			for n := min(len(t), len(head)); n >= minTerm && n > left; n-- {
				if strings.EqualFold(head[len(head)-n:], t[:n]) {
					left = n
				}
			}
		}
		if left == 0 {
			return s
		}
		return head[:len(head)-left] + "[redacted]…"
	}
}

// clean strips control characters and invalid UTF-8.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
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
	return Commas(n) + " " + noun + "s"
}

// mailProtocol names a mail protocol for a report.
func mailProtocol(p string) string {
	switch p {
	case "smtp":
		return "SMTP"
	case "submission":
		return "SMTP submission"
	case "managesieve":
		return "ManageSieve"
	}
	return strings.ToUpper(p)
}

// Ranks of a kept honeypot payload.
const (
	rankExploit = 1
	rankLogin   = 2
)

// countedSet counts strings in first-seen order.
type countedSet struct {
	items []string
	n     map[string]int
}

func (c *countedSet) add(s string) {
	if c.n == nil {
		c.n = map[string]int{}
	}
	if c.n[s] == 0 {
		c.items = append(c.items, s)
	}
	c.n[s]++
}

// join lists the most frequent first, up to max, with counts above one.
func (c *countedSet) join(max int) string {
	order := slices.Clone(c.items)
	slices.SortStableFunc(order, func(a, b string) int { return cmp.Compare(c.n[b], c.n[a]) })
	shown := order[:min(max, len(order))]
	out := make([]string, len(shown))
	for i, s := range shown {
		out[i] = s
		if c.n[s] > 1 {
			out[i] += " (x" + Commas(c.n[s]) + ")"
		}
	}
	s := strings.Join(out, ", ")
	if more := len(order) - len(shown); more > 0 {
		s += fmt.Sprintf(" (+%d more)", more)
	}
	return s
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
