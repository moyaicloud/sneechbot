// Package app wires sources, detector, reporter, store and dashboard together.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/notify"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/sources"
	"github.com/moyaicloud/sneechbot/internal/store"
	"github.com/moyaicloud/sneechbot/internal/web"
	"github.com/moyaicloud/sneechbot/internal/websig"
)

// App is a running bot.
type App struct {
	Cfg      *config.Config
	Log      *slog.Logger
	Store    *store.Store
	Health   *event.Health
	Detector *detect.Detector
	Reporter *reporter.Reporter
	Events   chan event.Event
	Version  string
	Started  time.Time
	Now      func() time.Time

	processed atomic.Uint64
	ignored   atomic.Uint64
	tracked   atomic.Int64

	allow allowCache // addresses never reported: trusted logins, manual ignores

	notifier *notify.Notifier // nil without a chat service
	alerts   *alerts          // likewise

	dbDown bool // the pipeline can't write to the database
	gaveUp bool // and stopped trying, because sneechbot stops
}

// New opens the database and builds every component.
func New(cfg *config.Config, log *slog.Logger, version string) (*App, error) {
	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		return nil, err
	}
	a := &App{
		Cfg:     cfg,
		Log:     log,
		Store:   st,
		Health:  event.NewHealth(),
		Events:  make(chan event.Event, 4096),
		Version: version,
		Started: time.Now(),
		Now:     time.Now,
	}

	src := cfg.Sources
	rules := map[string]detect.Rule{
		event.RuleSSHAuth:  {Threshold: src.SSH.Threshold, Window: src.SSH.Window.D()},
		event.RuleSSHScan:  {Threshold: src.SSH.ScanThreshold, Window: src.SSH.Window.D()},
		event.RuleFail2ban: {Threshold: 1, Window: time.Hour},
		event.RuleHoneypot: HoneypotRule(&src.Honeypot),
		event.RuleMail:     {Threshold: src.Mail.Threshold, Window: src.Mail.Window.D()},
		// Web: an exploit counts on its own; probes from distinct refused paths.
		event.RuleWeb: {Window: src.Webserver.Window.D(), MinPorts: src.Webserver.ProbeThreshold, Noun: "different requests",
			InstantKinds: []string{event.KindExploit}},
	}
	if n := src.SSH.DailyThreshold; n > 0 {
		rules[event.RuleSSHDay] = detect.Rule{Threshold: n, Window: 24 * time.Hour}
	}
	if n := src.SSH.DailyUsernames; n > 0 {
		rules[event.RuleSSHNames] = detect.Rule{MinPorts: n, Noun: "usernames", Window: 24 * time.Hour}
	}
	a.Detector = detect.New(rules, cfg.IgnorePrefixes, cfg.Testing.AllowPrivateIPs)

	var api reporter.API
	if cfg.AbuseIPDB.APIKey != "" {
		c := abuseipdb.New(cfg.AbuseIPDB.APIKey, cfg.AbuseIPDB.BaseURL)
		c.OnQuota = func(endpoint string, q abuseipdb.Quota) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := st.SaveQuota(ctx, endpoint, q, time.Now()); err != nil {
				log.Warn("save quota", "err", err)
			}
		}
		api = c
	}

	redact := append([]string{}, cfg.AbuseIPDB.Redact...)
	if h, err := os.Hostname(); err == nil && h != "" && h != "localhost" {
		redact = append(redact, h)
	}
	redact = append(redact, OwnAddrs()...)
	a.Reporter = &reporter.Reporter{
		Store:  st,
		API:    api,
		Cfg:    &cfg.AbuseIPDB,
		Logger: log.With("component", "reporter"),
		Now:    func() time.Time { return a.Now() },
		Comment: reporter.CommentOptions{
			Redact:    redact,
			Suffix:    cfg.AbuseIPDB.CommentSuffix,
			PortLabel: func(p int) string { return sources.PortLabel(p, cfg.Sources.Honeypot.Ports) },
		},
		MinWebRequests: src.Webserver.ProbeThreshold,
	}
	a.Reporter.Init()
	if services := notify.Services(&cfg.Notify); len(services) > 0 {
		log := log.With("component", "alerts")
		now := func() time.Time { return a.Now() }
		a.notifier = notify.New(context.Background(), services, st, log, now)
		a.alerts = &alerts{cfg: &cfg.Notify, store: st, health: a.Health, abuse: a.Reporter.Status,
			send: a.notifier.Send, redact: reporter.NewRedactor(redact), log: log, now: now}
	}
	if err := a.loadAllowlist(context.Background()); err != nil {
		st.Close()
		return nil, err
	}
	return a, nil
}

// HoneypotRule turns the honeypot settings into a detector rule: within the
// window, min_connections connections, min_ports different ports, or a
// login attempt. A single connection to one port never fires it.
func HoneypotRule(h *config.Honeypot) detect.Rule {
	r := detect.Rule{Threshold: h.MinConnections, Window: h.Window.D(), MinPorts: h.MinPorts}
	// An exploit attempt on the HTTP decoy counts on its own.
	r.InstantKinds = []string{event.KindExploit}
	if h.ReportLoginAttempts {
		r.InstantKinds = append(r.InstantKinds, event.KindLogin)
	}
	return r
}

// OwnAddrs lists this machine's interface addresses (not loopback or
// link-local), so a honeypot payload that echoes them, such as an HTTP Host
// header, cannot publish them. Behind cloud NAT the public address is not on
// an interface; users add it to abuseipdb.redact.
func OwnAddrs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		if ip := p.Addr().Unmap(); ip.IsGlobalUnicast() {
			out = append(out, ip.String())
		}
	}
	return out
}

// Close releases the database.
func (a *App) Close() error { return a.Store.Close() }

// starting is the state of a source that has not opened its log yet.
const starting = "starting"

// Run starts everything and blocks until ctx is cancelled.
func (a *App) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var srcs, wg sync.WaitGroup // srcs: everything that sends events
	startIn := func(wg *sync.WaitGroup, name string, f func(context.Context) error) {
		wg.Go(func() {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				a.Log.Error("component stopped", "component", name, "err", err)
			}
		})
	}
	source := func(name string, f func(context.Context) error) { startIn(&srcs, name, f) }
	start := func(name string, f func(context.Context) error) { startIn(&wg, name, f) }
	// The pipeline stops last: a log's saved position says that everything
	// before it was read, so what the sources sent must be stored.
	srcsDone := make(chan struct{})
	stop := func() {
		cancel()
		srcs.Wait()
		close(srcsDone)
		wg.Wait()
	}

	now := func() time.Time { return a.Now() }
	src := a.Cfg.Sources
	// Before any source or the pipeline runs, so stored events are counted
	// before new ones.
	if err := a.Replay(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("restore detector state", "err", err)
	}
	if src.SSH.Enabled {
		a.Health.Set(event.SourceSSH, false, starting)
		s := &sources.SSH{Cfg: &src.SSH, Out: a.Events, Health: a.Health, Offsets: a.Store,
			Logger: a.Log.With("source", "ssh"), Now: now}
		source("ssh", s.Run)
	}
	if src.Fail2ban.Enabled {
		a.Health.Set(event.SourceFail2ban, false, starting)
		f := &sources.Fail2ban{Cfg: &src.Fail2ban, Out: a.Events, Health: a.Health, Offsets: a.Store,
			Logger: a.Log.With("source", "fail2ban"), Now: now}
		source("fail2ban", f.Run)
	}
	if src.UFW.Enabled {
		a.Health.Set(event.SourceUFW, false, starting)
		u := &sources.UFW{Cfg: &src.UFW, Out: a.Events, Health: a.Health, Offsets: a.Store,
			Logger: a.Log.With("source", "ufw"), Now: now}
		if src.Honeypot.Enabled {
			u.DecoyPorts = map[int]bool{}
			for _, p := range src.Honeypot.Ports {
				u.DecoyPorts[p.Port] = true
			}
		}
		source("ufw", u.Run)
	}
	if src.Mail.Enabled {
		a.Health.Set(event.SourceMail, false, starting)
		m := &sources.Mail{Cfg: &src.Mail, Out: a.Events, Health: a.Health, Offsets: a.Store,
			Logger: a.Log.With("source", "mail"), Now: now}
		source("mail", m.Run)
	}
	if src.Webserver.Enabled {
		a.Health.Set(event.SourceWeb, false, starting)
		w := &sources.Web{Cfg: &src.Webserver, Out: a.Events, Health: a.Health, Offsets: a.Store,
			Logger: a.Log.With("source", "web"), Now: now}
		source("web", w.Run)
	}
	if src.Honeypot.Enabled {
		a.Health.Set(event.SourceHoneypot, true, "")
		h := &sources.Honeypot{Cfg: &src.Honeypot, Out: a.Events, Health: a.Health,
			Logger: a.Log.With("source", "honeypot"), Now: now}
		source("honeypot", h.Run)
	}

	wg.Go(func() { a.pipeline(ctx, srcsDone) })
	start("reporter", func(ctx context.Context) error { a.Reporter.Run(ctx); return nil })
	start("enrichment", func(ctx context.Context) error { a.Reporter.RunEnrichment(ctx); return nil })
	start("maintenance", a.maintenance)
	var alertStatus func() []event.Status
	if a.alerts != nil {
		start("alerts", a.alerts.run)
		start("notifier", func(ctx context.Context) error { a.notifier.Run(ctx); return nil })
		alertStatus = a.notifier.Status
	}

	var webErr error
	if a.Cfg.Web.Enabled {
		srv, err := web.New(web.Deps{
			Cfg:       a.Cfg,
			Store:     a.Store,
			Health:    a.Health,
			Reporter:  a.Reporter.Status,
			Pipeline:  a.PipelineStats,
			SendTime:  a.Reporter.SendTime,
			Alerts:    alertStatus,
			Actions:   a,
			Version:   a.Version,
			StartedAt: a.Started,
			Logger:    a.Log.With("component", "web"),
			Now:       now,
		})
		if err != nil {
			stop()
			return err
		}
		wg.Go(func() {
			if err := srv.ListenAndServe(ctx, a.Cfg.Web.Listen); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.Log.Error("dashboard stopped", "err", err)
				webErr = err
				cancel()
			}
		})
	}

	a.logStartup()
	<-ctx.Done()
	a.Log.Info("shutting down")
	stop()
	return webErr
}

func (a *App) logStartup() {
	c := a.Cfg
	mode := "live"
	if c.AbuseIPDB.DryRun {
		mode = "dry run (nothing is sent to AbuseIPDB)"
	}
	a.Log.Info("sneechbot started", "version", a.Version, "mode", mode,
		"ssh", c.Sources.SSH.Enabled, "fail2ban", c.Sources.Fail2ban.Enabled, "ufw", c.Sources.UFW.Enabled,
		"web", c.Sources.Webserver.Enabled, "mail", c.Sources.Mail.Enabled,
		"honeypot_ports", len(c.Sources.Honeypot.Ports)*boolInt(c.Sources.Honeypot.Enabled),
		"db", c.Storage.Path)
	for _, n := range c.Notes() {
		a.Log.Warn("config: " + n)
	}
	if c.Testing.AllowPrivateIPs {
		a.Log.Warn("testing.allow_private_ips is on: private and reserved addresses are reported (dry run only)")
	}
}

// replayLimit caps how many stored events of one source are replayed at
// startup.
const replayLimit = 100_000

// Replay feeds the stored events of the rules with long windows (24 h by
// default) back into the detector, so a restart does not reset their counts:
// an address that hit some ports before the restart and more after is still
// reported. Events that were already reported, or whose report was
// cancelled, do not count again.
func (a *App) Replay(ctx context.Context) error {
	src := &a.Cfg.Sources
	if h := &src.Honeypot; h.Enabled {
		err := a.replay(ctx, event.SourceHoneypot, h.Window.D(), func(ev event.Event) []event.Event {
			p, ok := sources.HoneypotPortConfig(ev.Port, h.Ports)
			if !ok {
				return nil // the port is no longer a decoy
			}
			ev.Rule, ev.Categories = event.RuleHoneypot, sources.HoneypotCategories(p, ev.Kind)
			return []event.Event{ev}
		})
		if err != nil {
			return err
		}
	}
	if s := &src.SSH; s.Enabled && (s.DailyThreshold > 0 || s.DailyUsernames > 0) {
		err := a.replay(ctx, event.SourceSSH, 24*time.Hour, func(ev event.Event) []event.Event {
			ev.Key, ev.Categories = ev.Username, s.Categories
			return daily(ev)
		})
		if err != nil {
			return err
		}
	}
	if wb := &src.Webserver; wb.Enabled {
		return a.replay(ctx, event.SourceWeb, wb.Window.D(), func(ev event.Event) []event.Event {
			if !sources.JudgeWeb(&ev, websig.Reclassify(ev.Detail, ev.Kind), wb) {
				return nil
			}
			return []event.Event{ev}
		})
	}
	return nil
}

// daily returns a failed SSH login once for each of the daily rules it counts
// toward. A connection that gave up without trying a password is no failed
// login there, because a backup job of your own with a broken key looks the
// same. A made-up username always counts: on a server that accepts only
// keys, it is all an attacker leaves.
func daily(ev event.Event) []event.Event {
	if ev.Source != event.SourceSSH || (ev.Kind != event.KindAuthFail && ev.Kind != event.KindInvalidUser) {
		return nil
	}
	var out []event.Event
	if ev.Detail != event.DetailAbandoned {
		ev.Rule = event.RuleSSHDay
		out = append(out, ev)
	}
	if ev.Key != "" {
		ev.Rule = event.RuleSSHNames
		out = append(out, ev)
	}
	return out
}

// replay gives the detector the stored events of one source. build sets what
// is not stored: the rule, the categories and the key.
func (a *App) replay(ctx context.Context, source string, window time.Duration, build func(event.Event) []event.Event) error {
	since := a.Now().Add(-window)
	rows, err := a.Store.EventsBySource(ctx, source, since, replayLimit)
	if err != nil {
		return err
	}
	handled, err := a.Store.HandledUntil(ctx, since)
	if err != nil {
		return err
	}
	ips := map[string]bool{}
	queued := 0
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil || a.Detector.IsIgnored(ip) || a.allow.allowed(ip, a.Now()) || !r.Time.After(handled[r.IP]) {
			continue
		}
		for _, ev := range build(event.Event{Time: r.Time, IP: ip, Source: r.Source, Kind: r.Kind, Port: r.Port,
			Username: r.Username, Detail: r.Detail}) {
			ips[r.IP] = true
			if t := a.Detector.Observe(ev); t != nil {
				if err := a.Reporter.Trigger(ctx, t); err != nil {
					return err
				}
				queued++
			}
		}
	}
	a.tracked.Store(int64(a.Detector.Tracked()))
	if len(rows) > 0 {
		a.Log.Info("restored detector state", "source", source, "events", len(rows), "addresses", len(ips),
			"window", window.String(), "over_threshold", queued)
	}
	if len(rows) == replayLimit {
		a.Log.Warn("replay hit its limit; only the newest events were restored", "source", source, "limit", replayLimit)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// PipelineStats reports counters for the dashboard.
func (a *App) PipelineStats() web.PipelineStats {
	return web.PipelineStats{
		Processed: a.processed.Load(),
		Ignored:   a.ignored.Load(),
		Tracked:   int(a.tracked.Load()),
	}
}

// pipeline is the single goroutine that stores events and feeds the
// detector. It takes whatever is queued (up to a batch) and stores it in one
// transaction, which keeps up with large bursts such as a catch-up after a
// restart. After ctx is cancelled it goes on until the sources are done, and
// finishes what is still queued.
func (a *App) pipeline(ctx context.Context, done <-chan struct{}) {
	batch := make([]event.Event, 0, 256)
	for {
		select {
		case ev := <-a.Events:
			batch = append(batch[:0], ev)
		case <-done:
			if len(a.Events) == 0 {
				return
			}
			batch = batch[:0]
		}
	drain:
		for len(batch) < cap(batch) {
			select {
			case ev := <-a.Events:
				batch = append(batch, ev)
			default:
				break drain
			}
		}
		a.HandleBatch(ctx, batch)
	}
}

// Handle processes one event synchronously.
func (a *App) Handle(ctx context.Context, ev event.Event) { a.HandleBatch(ctx, []event.Event{ev}) }

// maxEventAge: older log lines are not used. sneechbot may have been stopped
// for weeks, and a report should be about something recent.
const maxEventAge = 7 * 24 * time.Hour

// database is the name of the database's state among the sources'. It only
// exists after something went wrong.
const database = "database"

// write runs f, which writes to the database, and reports whether that worked.
// If the database can't be used at the moment, for example because the disk is
// full, it tries again until that works or ctx is cancelled. Meanwhile the
// sources wait, and nothing in the logs gets lost.
func (a *App) write(ctx context.Context, what string, f func(context.Context) error) bool {
	for wait := time.Second; !a.gaveUp; wait = min(2*wait, 30*time.Second) {
		err := f(context.WithoutCancel(ctx)) // what is queued is stored while sneechbot stops
		if err == nil {
			if a.dbDown {
				a.dbDown = false
				a.Health.Set(database, true, "works again")
				a.Log.Info("the database works again")
			}
			return true
		}
		a.Log.Error(what, "err", err)
		if !store.Unavailable(err) {
			return false
		}
		a.dbDown = true
		a.Health.Set(database, false, err.Error())
		select {
		case <-ctx.Done():
			// The logs are read again at the next start: the database holds
			// the positions too, so those were not saved either.
			a.gaveUp = true
		case <-time.After(wait):
		}
	}
	return false
}

// HandleBatch filters, stores and counts a batch of events.
func (a *App) HandleBatch(ctx context.Context, evs []event.Event) {
	oldest := a.Now().Add(-maxEventAge)
	evs = slices.DeleteFunc(evs, func(ev event.Event) bool { return ev.Time.Before(oldest) })
	// Successful logins first: failures that arrive in the same batch as
	// the login (a log read in one go, or a fast typo-then-success) must be
	// dropped too, not counted after the trust.
	for i, ev := range evs {
		if ev.Kind == event.KindLoginOK {
			a.write(ctx, "handle login", func(ctx context.Context) error { return a.handleLogin(ctx, ev, evs[:i]) })
		}
	}
	keep := evs[:0:0]
	for _, ev := range evs {
		if ev.Kind == event.KindLoginOK {
			continue
		}
		if a.Detector.IsIgnored(ev.IP) || a.allow.allowed(ev.IP, ev.Time) {
			a.ignored.Add(1)
			continue
		}
		keep = append(keep, ev)
	}
	if len(keep) == 0 {
		return
	}
	if !a.write(ctx, "store events", func(ctx context.Context) error { return a.Store.InsertEvents(ctx, keep) }) && a.gaveUp {
		return
	}
	a.processed.Add(uint64(len(keep)))
	for _, ev := range keep {
		for _, ev := range append([]event.Event{ev}, daily(ev)...) {
			if t := a.Detector.Observe(ev); t != nil {
				a.write(ctx, "queue report", func(ctx context.Context) error { return a.Reporter.Trigger(ctx, t) })
			}
		}
	}
	a.tracked.Store(int64(a.Detector.Tracked()))
}

func (a *App) maintenance(ctx context.Context) error {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		now := a.Now()
		ev, rep, err := a.Store.Prune(ctx,
			now.AddDate(0, 0, -a.Cfg.Storage.RetentionDays),
			now.AddDate(0, 0, -a.Cfg.Storage.ReportRetentionDays))
		if err == nil {
			var n int64
			n, err = a.Store.PruneAllowlist(ctx, now)
			if n > 0 {
				a.Log.Info("trust expired", "addresses", n)
				err = a.loadAllowlist(ctx)
			}
		}
		if u := a.Cfg.Sources.UFW; err == nil && u.Enabled {
			var n int64
			n, err = a.Store.PruneSourceEvents(ctx, event.SourceUFW, now.AddDate(0, 0, -u.RetentionDays))
			ev += n
		}
		if err == nil {
			err = a.Store.PruneLogins(ctx, now.AddDate(0, 0, -a.Cfg.Storage.RetentionDays))
		}
		if err != nil {
			a.Log.Error("prune", "err", err)
		} else if ev+rep > 0 {
			a.Log.Info("pruned old data", "events", ev, "reports", rep)
		}
		t.Reset(6 * time.Hour)
	}
}
