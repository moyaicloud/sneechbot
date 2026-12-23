// Package web serves the dashboard and a read-only JSON API.
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/ports"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
	"github.com/moyaicloud/sneechbot/internal/websig"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// PipelineStats are counters from the event pipeline.
type PipelineStats struct {
	Processed uint64 `json:"processed"`
	Ignored   uint64 `json:"ignored"`
	Tracked   int    `json:"tracked_windows"`
}

// Deps is everything the dashboard reads.
type Deps struct {
	Cfg      *config.Config
	Store    *store.Store
	Health   *event.Health
	Reporter func() reporter.Status
	Pipeline func() PipelineStats
	// Actions lets the dashboard ignore addresses and send or cancel queued
	// reports. Optional: without it the dashboard is read-only.
	Actions Actions
	// SendTime says when a pending report will be sent, given the time of
	// the address's newest event. Optional.
	SendTime func(rep store.Report, lastEvent time.Time) time.Time
	// Alerts describes the chat services the owner gets messages on. Nil
	// means that none is set up.
	Alerts    func() []event.Status
	Version   string
	StartedAt time.Time
	Logger    *slog.Logger
	Now       func() time.Time
}

// Server is the dashboard HTTP handler.
type Server struct {
	d       Deps
	pages   map[string]*template.Template
	mux     *http.ServeMux
	csrfKey []byte // signs the token in action forms; new on every start
}

// New parses templates and builds the routes.
func New(d Deps) (*Server, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &Server{d: d, pages: map[string]*template.Template{}, mux: http.NewServeMux(), csrfKey: newCSRFKey()}
	funcs := s.funcs()
	for _, page := range []string{"overview", "ips", "ip", "allowlist", "error"} {
		t, err := template.New("layout.html").Funcs(funcs).
			ParseFS(templateFS, "templates/layout.html", "templates/"+page+".html")
		if err != nil {
			return nil, err
		}
		s.pages[page] = t
	}
	static, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /{$}", s.overview)
	s.mux.HandleFunc("GET /ips", s.ips)
	s.mux.HandleFunc("GET /ip/{ip}", s.ip)
	s.mux.HandleFunc("GET /api/stats.json", s.statsJSON)
	s.mux.HandleFunc("GET /api/reports.json", s.reportsJSON)
	s.routeActions()
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusNotFound, "Page not found.")
	})
	return s, nil
}

// ServeHTTP applies security headers and authentication.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if r.URL.Path != "/healthz" && !s.authorized(r) {
		h.Set("WWW-Authenticate", `Basic realm="sneechbot", charset="UTF-8"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) authorized(r *http.Request) bool {
	want := s.d.Cfg.Web.Password
	if want == "" {
		return true
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	// Compare digests so the comparison takes the same time for any length.
	u1, u2 := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(s.d.Cfg.Web.Username))
	p1, p2 := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(u1[:], u2[:])&subtle.ConstantTimeCompare(p1[:], p2[:]) == 1
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

// ListenAndServe runs the server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	// Listen first, so a taken or invalid port fails with a clear message
	// before anything is served.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("dashboard cannot listen on %s: %w (choose another port with web.listen or SNEECHBOT_WEB_PORT)", addr, err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	s.d.Logger.Info("dashboard listening", "addr", "http://"+ln.Addr().String())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

// ---- page data ----

// exposedWithoutLogin reports whether r reached the dashboard through
// Cloudflare (a tunnel or the proxy) while nothing asks for a login: no
// dashboard password, and no Cloudflare Access token on the request. The
// dashboard then warns, because a tunnel publishes 127.0.0.1 to the internet
// behind the bot's back. Headers can be forged, so this is only a warning
// for the owner, never a lock.
func (s *Server) exposedWithoutLogin(r *http.Request) bool {
	if s.d.Cfg.Web.Password != "" || r == nil {
		return false
	}
	viaCloudflare := r.Header.Get("Cf-Ray") != "" || r.Header.Get("Cf-Connecting-Ip") != ""
	return viaCloudflare && r.Header.Get("Cf-Access-Jwt-Assertion") == ""
}

type layout struct {
	CanAct   bool   // the action buttons may be shown
	CSRF     string // token for action forms
	Back     string // this page, for forms to return to
	Exposed  bool   // opened through Cloudflare with no login in front
	Title    string
	Nav      string
	Refresh  int
	DryRun   bool
	Version  string
	Uptime   string
	Now      time.Time
	Reporter reporter.Status
	BreakIns []store.BreakIn // unanswered warnings, shown on every page
}

func (s *Server) base(r *http.Request, title, nav string) layout {
	now := s.d.Now()
	canAct, _ := s.actionsAllowed(r)
	back := "/"
	if r != nil && r.Method == http.MethodGet {
		back = r.URL.RequestURI()
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	breakIns, err := s.d.Store.OpenBreakIns(ctx, 5)
	if err != nil && ctx.Err() == nil {
		s.d.Logger.Error("dashboard: read break-in warnings", "err", err)
	}
	return layout{
		BreakIns: breakIns,
		CanAct:   canAct,
		CSRF:     s.csrfToken(),
		Back:     back,
		Exposed:  s.exposedWithoutLogin(r),
		Title:    title,
		Nav:      nav,
		Refresh:  s.d.Cfg.Web.RefreshSeconds,
		DryRun:   s.d.Cfg.AbuseIPDB.DryRun,
		Version:  s.d.Version,
		Uptime:   humanDuration(now.Sub(s.d.StartedAt)),
		Now:      now,
		Reporter: s.d.Reporter(),
	}
}

type meter struct {
	Label     string
	Used      int
	Limit     int
	Remaining int
	Pct       int
	Level     string // ok | warning | critical
	Note      string
}

func newMeter(label string, used, limit int, note string) meter {
	m := meter{Label: label, Used: used, Limit: limit, Remaining: max(limit-used, 0), Note: note}
	if limit > 0 {
		m.Pct = min(100, used*100/limit)
	}
	switch {
	case m.Pct >= 95:
		m.Level = "critical"
	case m.Pct >= 80:
		m.Level = "warning"
	default:
		m.Level = "ok"
	}
	return m
}

type topList struct {
	Title string
	Rows  []topRow
	Empty string
}

type topRow struct {
	Label string
	Flag  string
	Link  string
	Count int
	Pct   int
}

func makeTop(title, empty string, items []store.NamedCount, label func(string) (string, string, string)) topList {
	t := topList{Title: title, Empty: empty}
	maxV := 0
	for _, it := range items {
		maxV = max(maxV, it.Count)
	}
	for _, it := range items {
		l, flag, link := label(it.Name)
		t.Rows = append(t.Rows, topRow{Label: l, Flag: flag, Link: link, Count: it.Count, Pct: pctOf(it.Count, maxV)})
	}
	return t
}

func pctOf(v, total int) int {
	if total <= 0 {
		return 0
	}
	return min(100, max(0, int(float64(v)*100/float64(total)+0.5)))
}

type overviewPage struct {
	layout
	O         *store.Overview
	Meters    []meter
	QuotaNote string
	Sources   []event.Status
	Alerts    []event.Status // the chat services
	Pipeline  PipelineStats
	Daily     []store.DayCount
	DailySVG  template.HTML
	Hourly    []store.HourBucket
	HourlySVG template.HTML
	Series    []string
	Tops      []topList
	Pending   []store.ReportView
	Recent    []store.ReportView
	NoAPIKey  bool
	// QuietText and MaxWaitText describe when queued reports are sent.
	QuietText, MaxWaitText string
	// Logins are recently trusted addresses (successful logins).
	TrustOn   bool
	TrustText string
	Logins    []store.AllowEntry
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.d.Now()
	p := overviewPage{layout: s.base(r, "Overview", "overview"), Series: SeriesOrder,
		NoAPIKey:    s.d.Cfg.AbuseIPDB.APIKey == "",
		QuietText:   windowText(s.d.Cfg.AbuseIPDB.QuietPeriod.D()),
		MaxWaitText: windowText(s.d.Cfg.AbuseIPDB.MaxWait.D()),
		TrustOn:     s.d.Cfg.Trust.SuccessfulLogins,
		TrustText:   windowText(s.d.Cfg.Trust.Duration.D())}
	since := now.Add(-30 * 24 * time.Hour)
	var err error
	if p.TrustOn {
		if p.Logins, err = s.d.Store.AllowlistList(ctx, now, store.AllowLogin, 8); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if p.O, err = s.d.Store.Overview(ctx, now); err == nil {
		if p.Daily, err = s.d.Store.DailyReports(ctx, now, 30); err == nil {
			if p.Hourly, err = s.d.Store.HourlyEvents(ctx, now, 24); err == nil {
				if p.Pending, err = s.d.Store.PendingReports(ctx, 10); err == nil {
					if err = s.fillPending(ctx, p.Pending); err == nil {
						p.Recent, err = s.d.Store.RecentReports(ctx, 25)
					}
				}
			}
		}
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.DailySVG = DailyColumns(p.Daily)
	p.HourlySVG = HourlyStacked(p.Hourly)
	p.Sources, p.Alerts = s.d.Health.Snapshot(), s.alerts()
	p.Pipeline = s.d.Pipeline()

	quotas, err := s.d.Store.Quotas(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sentToday, _ := s.d.Store.CountSentSince(ctx, dayStart(now))
	checksToday, _ := s.d.Store.CountChecksSince(ctx, dayStart(now))
	cfg := s.d.Cfg.AbuseIPDB
	p.Meters = append(p.Meters,
		newMeter("Reports sent today (bot budget)", sentToday, cfg.MaxReportsPerDay, "max_reports_per_day, resets 00:00 UTC"))
	for _, ep := range []string{abuseipdb.EndpointReport, abuseipdb.EndpointCheck} {
		if q, ok := quotas[ep]; ok && q.Limit > 0 {
			note := "as reported by AbuseIPDB " + ago(q.UpdatedAt, now)
			if !q.ResetAt.IsZero() {
				note += ", resets " + ago(q.ResetAt, now)
			}
			p.Meters = append(p.Meters, newMeter("AbuseIPDB "+ep+" quota", q.Limit-q.Remaining, q.Limit, note))
		}
	}
	if s.d.Reporter().Enrich {
		p.Meters = append(p.Meters,
			newMeter("Lookups today (bot budget)", checksToday, cfg.MaxChecksPerDay, "max_checks_per_day, for country/ISP/score"))
	}
	if len(quotas) == 0 {
		p.QuotaNote = "AbuseIPDB quota appears here after the first API call."
	}

	type spec struct {
		title, empty string
		load         func() ([]store.NamedCount, error)
		label        func(string) (string, string, string)
	}
	plain := func(v string) (string, string, string) { return v, "", "" }
	specs := []spec{
		{"Countries", "No enriched reports yet.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopInfo(ctx, "country_code", since, 8)
		}, func(cc string) (string, string, string) { return countryName(cc), flag(cc), "/ips?country=" + cc }},
		{"Networks (ISP)", "No enriched reports yet.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopInfo(ctx, "isp", since, 8)
		}, plain},
		{"Usage type", "No enriched reports yet.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopInfo(ctx, "usage_type", since, 8)
		}, plain},
		{"Usernames tried (non-existent)", "No invalid-user attempts recorded.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopUsernames(ctx, since, 8)
		}, plain},
		{"Honeypot ports hit", "No honeypot connections yet.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopHoneypotPorts(ctx, since, 8)
		}, func(port string) (string, string, string) {
			n, _ := strconv.Atoi(port)
			return s.portLabel(n), "", ""
		}},
		{"fail2ban jails", "No fail2ban bans recorded.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopJails(ctx, since, 8)
		}, plain},
		{"Web paths probed", "No web probes recorded.", func() ([]store.NamedCount, error) {
			return s.topWebPaths(ctx, since, 8)
		}, plain},
		{"Ports blocked by the firewall", "No blocked connection attempts logged by UFW.", func() ([]store.NamedCount, error) {
			return s.d.Store.TopPorts(ctx, event.SourceUFW, since, 8)
		}, func(port string) (string, string, string) {
			n, _ := strconv.Atoi(port)
			return ports.Label(n), "", ""
		}},
	}
	for _, sp := range specs {
		items, err := sp.load()
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		p.Tops = append(p.Tops, makeTop(sp.title, sp.empty, items, sp.label))
	}
	s.render(w, r, "overview", p)
}

type ipsPage struct {
	layout
	Rows       []store.IPRow
	Total      int
	Filter     store.IPFilter
	Page       int
	Pages      int
	Countries  []string
	Categories []catOption
	Statuses   []string
	Sources    []string
	Query      string // current filter as a query string, without page
}

type catOption struct {
	ID   int
	Name string
}

const ipsPerPage = 50

func (s *Server) ips(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.IPFilter{
		Query:   strings.TrimSpace(q.Get("q")),
		Source:  oneOf(q.Get("source"), SeriesOrder),
		Country: strings.ToUpper(strings.TrimSpace(q.Get("country"))),
		Status:  oneOf(q.Get("status"), allStatuses),
		Limit:   ipsPerPage,
	}
	if len(f.Country) != 2 {
		f.Country = ""
	}
	if len(f.Query) > 45 {
		f.Query = f.Query[:45]
	}
	f.Category, _ = strconv.Atoi(q.Get("category"))
	if _, ok := abuseipdb.Categories[f.Category]; !ok {
		f.Category = 0
	}
	f.MinScore, _ = strconv.Atoi(q.Get("min_score"))
	f.MinScore = min(100, max(0, f.MinScore))
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(1, page)
	f.Offset = (page - 1) * ipsPerPage

	rows, total, err := s.d.Store.ListIPs(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	countries, err := s.d.Store.Countries(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := ipsPage{layout: s.base(r, "Reported IPs", "ips"), Rows: rows, Total: total, Filter: f, Page: page,
		Pages: max(1, (total+ipsPerPage-1)/ipsPerPage), Countries: countries, Statuses: allStatuses, Sources: SeriesOrder}
	for id := 1; id <= 23; id++ {
		p.Categories = append(p.Categories, catOption{id, abuseipdb.CategoryName(id)})
	}
	qs := r.URL.Query()
	qs.Del("page")
	p.Query = qs.Encode()
	s.render(w, r, "ips", p)
}

var allStatuses = []string{store.StatusPending, store.StatusSent, store.StatusDryRun,
	store.StatusSkipped, store.StatusFailed, store.StatusExpired, store.StatusCancelled}

func oneOf(v string, allowed []string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return ""
}

// fillPending adds the newest event and the expected send time to pending
// reports.
func (s *Server) fillPending(ctx context.Context, views []store.ReportView) error {
	for i := range views {
		v := &views[i]
		last, err := s.d.Store.LastEventTime(ctx, v.IP)
		if err != nil {
			return err
		}
		v.LastEvent, v.SendAt = last, s.sendTime(v.Report, last)
		v.SendBy = v.FirstSeen.Add(s.d.Cfg.AbuseIPDB.MaxWait.D())
	}
	return nil
}

func (s *Server) sendTime(rep store.Report, last time.Time) time.Time {
	if s.d.SendTime == nil {
		return rep.DueAt
	}
	return s.d.SendTime(rep, last)
}

// waitInfo explains why a pending report has not been sent yet.
type waitInfo struct {
	LastEvent, SendAt, Deadline time.Time
	Quiet, MaxWait              string
}

type ipPage struct {
	layout
	IP      string
	Info    *store.IPInfo
	Reports []store.Report
	Events  []store.EventRow
	Wait    *waitInfo // set while a report is pending
	// Allowed is set when the address is never reported: it logged in
	// successfully, or the owner ignored it.
	Allowed *store.AllowEntry
	// Rules explains, for each source this address was seen on, what it
	// takes to be reported. Shown when it has not been reported.
	Rules []string
	// Blocked: the firewall blocked connections from this address. They are
	// listed but never reported.
	Blocked bool
	// BreakIn is set when the address logged in and it may not have been
	// the owner; FindLogin is a command that shows the account it used.
	BreakIn   *store.BreakIn
	FindLogin string
}

// findLogin is a shell command that lists ip's successful logins with the
// account names. Those are not stored: they are real accounts.
func findLogin(c *config.Config, ip, source string) string {
	if source == event.SourceMail {
		cmd := `sudo zgrep -h 'sasl_username=\|Login: ' ` + c.Sources.Mail.Path + "*"
		if c.Sources.Mail.Mode == "journald" {
			cmd = `sudo journalctl -u 'postfix*' -u 'dovecot*' | grep 'sasl_username=\|Login: '`
		}
		return cmd + " | grep -F '" + ip + "'"
	}
	if c.Sources.SSH.Mode == "journald" {
		return "sudo journalctl -t sshd -t sshd-session | grep 'Accepted .* from " + ip + " '"
	}
	return "sudo zgrep -h 'Accepted .* from " + ip + " ' " + c.Sources.SSH.Path + "*"
}

// reportRules describes the reporting thresholds of the enabled sources
// that appear in evs.
func reportRules(c *config.Config, evs []store.EventRow) []string {
	seen := map[string]bool{}
	for _, e := range evs {
		seen[e.Source] = true
	}
	src := c.Sources
	var out []string
	if seen[event.SourceSSH] && src.SSH.Enabled {
		out = append(out, fmt.Sprintf("SSH: %d failed logins, or %d scans, within %s.",
			src.SSH.Threshold, src.SSH.ScanThreshold, windowText(src.SSH.Window.D())))
		var day []string
		if n := src.SSH.DailyThreshold; n > 0 {
			day = append(day, fmt.Sprintf("%d failed logins with a password", n))
		}
		if n := src.SSH.DailyUsernames; n > 0 {
			day = append(day, fmt.Sprintf("%d different usernames that don't exist", n))
		}
		if len(day) > 0 {
			out = append(out, "SSH, slow attackers: "+strings.Join(day, ", or ")+", within 24 hours.")
		}
	}
	if seen[event.SourceFail2ban] && src.Fail2ban.Enabled {
		out = append(out, "fail2ban: every ban.")
	}
	if ml := src.Mail; seen[event.SourceMail] && ml.Enabled {
		out = append(out, fmt.Sprintf("Mail server: %d failed logins within %s.", ml.Threshold, windowText(ml.Window.D())))
	}
	if wb := src.Webserver; seen[event.SourceWeb] && wb.Enabled {
		out = append(out, fmt.Sprintf("Web server: one certain exploit attempt, or %d different requests that look like an attack or that your server refused for a sensitive path, within %s.",
			wb.ProbeThreshold, windowText(wb.Window.D())))
	}
	if h := src.Honeypot; seen[event.SourceHoneypot] && h.Enabled {
		var any []string
		if h.MinPorts > 0 {
			any = append(any, fmt.Sprintf("%d different ports", h.MinPorts))
		}
		any = append(any, fmt.Sprintf("%d connections", h.MinConnections))
		if h.ReportLoginAttempts {
			any = append(any, "a login attempt at a fake login prompt")
		}
		list := strings.Join(any[:len(any)-1], ", ") + " or " + any[len(any)-1]
		out = append(out, fmt.Sprintf("Honeypot: %s within %s. A single connection to one port is never reported.",
			list, windowText(h.Window.D())))
	}
	return out
}

func (s *Server) ip(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "That is not an IP address.")
		return
	}
	ip := addr.Unmap().String()
	ctx := r.Context()
	p := ipPage{layout: s.base(r, ip, "ips"), IP: ip}
	if p.Info, err = s.d.Store.GetIPInfo(ctx, ip); err != nil {
		s.serverError(w, r, err)
		return
	}
	if p.Reports, err = s.d.Store.ReportsForIP(ctx, ip); err != nil {
		s.serverError(w, r, err)
		return
	}
	if p.Events, err = s.d.Store.RecentEventsForIP(ctx, ip, 200); err != nil {
		s.serverError(w, r, err)
		return
	}
	if p.Allowed, err = s.d.Store.AllowlistGet(ctx, ip, s.d.Now()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if p.BreakIn, err = s.d.Store.LatestBreakIn(ctx, ip); err != nil {
		s.serverError(w, r, err)
		return
	}
	if p.BreakIn != nil && p.BreakIn.Answer == store.BreakInMe {
		p.BreakIn = nil
	}
	if p.BreakIn != nil {
		p.FindLogin = findLogin(s.d.Cfg, ip, p.BreakIn.Source)
	}
	if p.Info == nil && len(p.Reports) == 0 && len(p.Events) == 0 && p.Allowed == nil && p.BreakIn == nil {
		s.fail(w, r, http.StatusNotFound, "sneechbot has not seen "+ip+".")
		return
	}
	if len(p.Reports) == 0 && p.Allowed == nil {
		p.Rules = reportRules(s.d.Cfg, p.Events)
	}
	p.Blocked = slices.ContainsFunc(p.Events, func(e store.EventRow) bool { return e.Source == event.SourceUFW })
	for _, rep := range p.Reports {
		if rep.Status != store.StatusPending {
			continue
		}
		last, err := s.d.Store.LastEventTime(ctx, ip)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		a := s.d.Cfg.AbuseIPDB
		p.Wait = &waitInfo{LastEvent: last, SendAt: s.sendTime(rep, last), Deadline: rep.FirstSeen.Add(a.MaxWait.D()),
			Quiet: windowText(a.QuietPeriod.D()), MaxWait: windowText(a.MaxWait.D())}
	}
	s.render(w, r, "ip", p)
}

// topWebPaths counts the sensitive paths web scanners probed.
func (s *Server) topWebPaths(ctx context.Context, since time.Time, limit int) ([]store.NamedCount, error) {
	details, err := s.d.Store.Details(ctx, event.SourceWeb, event.KindProbe, since, 20000)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, d := range details {
		if p := websig.Reclassify(d, event.KindProbe).Path; p != "" {
			counts[p]++
		}
	}
	out := make([]store.NamedCount, 0, len(counts))
	for p, n := range counts {
		out = append(out, store.NamedCount{Name: p, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out[:min(limit, len(out))], nil
}

type allowlistPage struct {
	layout
	Entries   []store.AllowEntry
	TrustOn   bool
	TrustText string
}

func (s *Server) allowlist(w http.ResponseWriter, r *http.Request) {
	p := allowlistPage{layout: s.base(r, "Allowlist", "allowlist"), TrustOn: s.d.Cfg.Trust.SuccessfulLogins,
		TrustText: windowText(s.d.Cfg.Trust.Duration.D())}
	var err error
	if p.Entries, err = s.d.Store.AllowlistList(r.Context(), s.d.Now(), "", 1000); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, "allowlist", p)
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if _, _, err := s.d.Store.GetKV(ctx, "healthz"); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) statsJSON(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.d.Now()
	o, err := s.d.Store.Overview(ctx, now)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	quotas, err := s.d.Store.Quotas(ctx)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	daily, err := s.d.Store.DailyReports(ctx, now, 30)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	hourly, err := s.d.Store.HourlyEvents(ctx, now, 24)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	breakIns, err := s.d.Store.OpenBreakIns(ctx, 100)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	if breakIns == nil {
		breakIns = []store.BreakIn{}
	}
	writeJSON(w, map[string]any{
		"break_ins":  breakIns,
		"version":    s.d.Version,
		"started_at": s.d.StartedAt.UTC(),
		"now":        now.UTC(),
		"overview":   o,
		"quotas":     quotas,
		"reporter":   s.d.Reporter(),
		"sources":    s.d.Health.Snapshot(),
		"alerts":     s.alerts(),
		"pipeline":   s.d.Pipeline(),
		"daily":      daily,
		"hourly":     hourly,
	})
}

// alerts describes the chat services, if there are any.
func (s *Server) alerts() []event.Status {
	if s.d.Alerts == nil {
		return []event.Status{}
	}
	return s.d.Alerts()
}

func (s *Server) reportsJSON(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	reports, err := s.d.Store.RecentReports(r.Context(), limit)
	if err != nil {
		s.jsonError(w, err)
		return
	}
	if reports == nil {
		reports = []store.ReportView{}
	}
	writeJSON(w, map[string]any{"reports": reports})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (s *Server) jsonError(w http.ResponseWriter, err error) {
	s.d.Logger.Error("api", "err", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`{"error":"internal error"}` + "\n"))
}

type errorPage struct {
	layout
	Status  int
	Message string
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := errorPage{layout: s.base(r, http.StatusText(status), ""), Status: status, Message: msg}
	p.Refresh = 0
	s.renderStatus(w, "error", p, status)
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.d.Logger.Error("dashboard", "path", r.URL.Path, "err", err)
	s.fail(w, r, http.StatusInternalServerError, "Something went wrong reading the database. Check the bot's log.")
}

func (s *Server) render(w http.ResponseWriter, _ *http.Request, page string, data any) {
	s.renderStatus(w, page, data, http.StatusOK)
}

// renderStatus executes the template into a buffer first, so a template
// error never leaves a half-written page behind a 200.
func (s *Server) renderStatus(w http.ResponseWriter, page string, data any, status int) {
	var buf bytes.Buffer
	if err := s.pages[page].Execute(&buf, data); err != nil {
		s.d.Logger.Error("render", "page", page, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func dayStart(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}
