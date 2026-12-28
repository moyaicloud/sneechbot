package sources

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
	"github.com/moyaicloud/sneechbot/internal/websig"
)

// accessLine matches the "combined" and "common" log formats, the defaults
// of nginx and Apache:
//
//	203.0.113.7 - - [05/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"
//
// The address is the first field, written by the server itself. Quoted
// fields may contain escaped quotes (nginx writes \x22, Apache \").
var accessLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[[^\]]*\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?`)

// accessTime reads the time of a request, the first value in brackets.
func accessTime(line string, _ time.Time) (time.Time, bool) {
	m := accessLineTime.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[1])
	return t, err == nil
}

// accessLineTime matches the same fields before the time as accessLine: a
// client chooses its username there, and must not be able to add a time.
var accessLineTime = regexp.MustCompile(`^\S+ \S+ \S+ \[([^\]]*)\]`)

// refused are statuses that mean the server did not serve the path, so a
// request for a sensitive path was a probe that missed. 401 is not one: the
// path exists, and its rightful user gets a 401 too before the browser asks
// for the password.
var refused = map[int]bool{400: true, 403: true, 404: true, 405: true, 410: true, 444: true}

// AccessAddr returns the client address in a line of an access log. It returns
// false if the log has a format that sneechbot can't read.
func AccessAddr(line string) (netip.Addr, bool) {
	m := accessLine.FindStringSubmatch(line)
	if m == nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(m[1])
	return ip.Unmap(), err == nil
}

// WebParse is the result of parsing one access log line.
type WebParse struct {
	Event      event.Event
	Cloudflare bool // the client address is Cloudflare's: the log lacks real visitor addresses
}

// ParseAccessLine turns one access log line into an event when the request
// was an exploit attempt, looked like one, or was a probe for a sensitive
// path that the server refused. Ordinary requests, including ordinary 404s,
// give nothing.
func ParseAccessLine(line string, cfg *config.Webserver) (WebParse, bool) {
	m := accessLine.FindStringSubmatch(line)
	if m == nil {
		return WebParse{}, false
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		return WebParse{}, false
	}
	request, agent := websig.Unescape(m[2]), websig.Unescape(m[4])
	sig := websig.Classify(request, agent)
	if status, _ := strconv.Atoi(m[3]); sig.IfRefused && !refused[status] {
		return WebParse{}, false // the server has that path
	}
	ev := event.Event{IP: ip.Unmap(), Source: event.SourceWeb}
	if !JudgeWeb(&ev, sig, cfg) {
		return WebParse{}, false
	}
	if agent != "" && agent != "-" {
		request += "\nUser-Agent: " + agent
	}
	ev.Detail = SanitizeText(request, 300)
	return WebParse{Event: ev, Cloudflare: websig.IsCloudflare(ip)}, true
}

// JudgeWeb fills in what a judged web request counts as. It returns false if
// the request does not count.
func JudgeWeb(ev *event.Event, sig websig.Match, cfg *config.Webserver) bool {
	for _, p := range cfg.IgnorePaths {
		if p != "" && strings.HasPrefix(sig.Path, strings.ToLower(p)) {
			return false
		}
	}
	ev.Rule, ev.Kind, ev.Key, ev.Categories = event.RuleWeb, sig.Kind, sig.Key, cfg.Categories
	if sig.Kind == websig.Probe {
		ev.Categories = cfg.ProbeCategories
	}
	return sig.Kind != websig.None
}

// Web follows web server access logs.
type Web struct {
	Cfg     *config.Webserver
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time

	rescan time.Duration // how often to look for new files, default 1 minute
	poll   time.Duration // how often to look for new lines, default 1 second

	mu        sync.Mutex
	state     map[string]string // per followed file: "" when OK, else the problem
	cfWarned  bool
	cfSkipped uint64
}

// Run follows every file matching the configured paths until ctx is
// cancelled. It keeps looking for new ones, such as the log of a site added
// later.
func (w *Web) Run(ctx context.Context) error {
	w.state = map[string]string{}
	var wg sync.WaitGroup
	defer wg.Wait()
	if w.rescan <= 0 {
		w.rescan = time.Minute
	}
	t := time.NewTicker(w.rescan)
	defer t.Stop()
	for last := (time.Time{}); ; {
		now := w.Now()
		for f, matched := range w.files() {
			if !w.follow(f) {
				continue
			}
			fl := &tail.Follower{Path: f, FromStart: w.Cfg.FromStart, Offsets: w.Offsets, Logger: w.Logger,
				Now: w.Now, Time: accessTime, StopWhenGone: matched, Poll: w.poll,
				OnState: func(ok bool, msg string) { w.fileState(f, ok, msg) }}
			if !last.IsZero() {
				// It is new, so all of it is. If somebody moved an old log here,
				// only what was written since the last look counts.
				fl.FromStart, fl.Since = true, last
			}
			wg.Go(func() {
				fl.Run(ctx, w.handle)
				w.unfollow(f)
			})
		}
		w.refreshHealth()
		last = now
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// files expands the configured paths, and says for each file whether a
// pattern matched it; others are followed even before they exist. A pattern
// such as access* also matches what logrotate made of a log. Those files are
// left out.
func (w *Web) files() map[string]bool {
	files := map[string]bool{}
	for _, p := range w.Cfg.Paths {
		if strings.ContainsAny(p, "*?[") {
			matches, _ := filepath.Glob(p)
			for _, f := range matches {
				files[f] = true
			}
		}
	}
	w.mu.Lock()
	for f := range files {
		from := tail.RotatedFrom(f)
		_, matched := files[from]
		_, followed := w.state[from] // in the middle of a rotation, only access.log.1 exists
		if matched || followed || tail.Compressed(f) {
			delete(files, f)
		}
	}
	w.mu.Unlock()
	for _, p := range w.Cfg.Paths {
		if !strings.ContainsAny(p, "*?[") {
			files[p] = false
		}
	}
	return files
}

// follow marks file as followed. It returns false if it already is.
func (w *Web) follow(file string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.state[file]; ok {
		return false
	}
	w.state[file] = "starting"
	return true
}

func (w *Web) unfollow(file string) {
	w.mu.Lock()
	delete(w.state, file)
	w.mu.Unlock()
	w.refreshHealth()
}

func (w *Web) handle(line string, at time.Time) {
	p, ok := ParseAccessLine(line, w.Cfg)
	if !ok {
		return
	}
	if p.Cloudflare {
		w.mu.Lock()
		w.cfSkipped++
		warn := !w.cfWarned
		w.cfWarned = true
		w.mu.Unlock()
		if warn {
			w.Logger.Warn("web: requests are logged with Cloudflare's addresses, not your visitors'; they are skipped. " +
				"Restore real addresses with nginx real_ip / Apache mod_remoteip.")
		}
		w.refreshHealth()
		return
	}
	p.Event.Time = at
	w.Out <- p.Event
	w.Health.Seen(event.SourceWeb, p.Event.Time, false)
}

func (w *Web) fileState(file string, ok bool, msg string) {
	w.mu.Lock()
	if ok {
		w.state[file] = ""
	} else {
		w.state[file] = msg
	}
	w.mu.Unlock()
	w.refreshHealth()
}

// refreshHealth sums up all files in one status.
func (w *Web) refreshHealth() {
	w.mu.Lock()
	defer w.mu.Unlock()
	var problems []string
	for _, f := range slices.Sorted(maps.Keys(w.state)) {
		msg := w.state[f]
		if msg != "" && !strings.Contains(msg, f) {
			msg = f + ": " + msg
		}
		if msg != "" {
			problems = append(problems, msg)
		}
	}
	switch {
	case len(w.state) == 0:
		w.Health.Set(event.SourceWeb, false, "no access log matches "+strings.Join(w.Cfg.Paths, ", "))
	case len(problems) > 0:
		w.Health.Set(event.SourceWeb, false, strings.Join(problems, "; "))
	case w.cfSkipped > 0:
		noun := "requests"
		if w.cfSkipped == 1 {
			noun = "request"
		}
		w.Health.Set(event.SourceWeb, false, fmt.Sprintf(
			"%d %s skipped: the log shows Cloudflare's addresses, not your visitors'. Set up nginx real_ip or Apache mod_remoteip.",
			w.cfSkipped, noun))
	default:
		w.Health.Set(event.SourceWeb, true, fmt.Sprintf("following %d access log(s)", len(w.state)))
	}
}
