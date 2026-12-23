package sources

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"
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

// refused are statuses that mean the server did not serve the path, so a
// request for a sensitive path was a probe that missed. 401 is not one: the
// path exists, and its rightful user gets a 401 too before the browser asks
// for the password.
var refused = map[int]bool{400: true, 403: true, 404: true, 405: true, 410: true, 444: true}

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

	mu        sync.Mutex
	state     map[string]string // per file: "" when OK, else the problem
	cfWarned  bool
	cfSkipped uint64
}

// Run follows every file matching the configured paths until ctx is
// cancelled. Globs are expanded once, at start.
func (w *Web) Run(ctx context.Context) error {
	var files []string
	for _, p := range w.Cfg.Paths {
		if strings.ContainsAny(p, "*?[") {
			matches, _ := filepath.Glob(p)
			files = append(files, matches...)
			continue
		}
		files = append(files, p) // followed even before it exists
	}
	if len(files) == 0 {
		w.Health.Set(event.SourceWeb, false, "no access log matches "+strings.Join(w.Cfg.Paths, ", "))
		<-ctx.Done()
		return nil
	}
	w.state = map[string]string{}
	var wg sync.WaitGroup
	for _, f := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fl := &tail.Follower{Path: f, FromStart: w.Cfg.FromStart, Offsets: w.Offsets, Logger: w.Logger,
				OnState: func(ok bool, msg string) { w.fileState(f, ok, msg) }}
			_ = fl.Run(ctx, func(line string) { w.handle(ctx, line) })
		}()
	}
	wg.Wait()
	return nil
}

func (w *Web) handle(ctx context.Context, line string) {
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
	p.Event.Time = w.Now()
	if event.Send(ctx, w.Out, p.Event) {
		w.Health.Seen(event.SourceWeb, p.Event.Time, false)
	}
}

func (w *Web) fileState(file string, ok bool, msg string) {
	w.mu.Lock()
	if ok {
		w.state[file] = ""
	} else {
		w.state[file] = file + ": " + msg
	}
	w.mu.Unlock()
	w.refreshHealth()
}

// refreshHealth sums up all files in one status.
func (w *Web) refreshHealth() {
	w.mu.Lock()
	defer w.mu.Unlock()
	var problems []string
	for _, msg := range w.state {
		if msg != "" {
			problems = append(problems, msg)
		}
	}
	switch {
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
