package web

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
)

var now = time.Date(2026, 12, 3, 14, 30, 0, 0, time.UTC)

func newServer(t *testing.T, password string) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Default()
	cfg.AbuseIPDB.DryRun = true
	cfg.Web.Password = password
	h := event.NewHealth()
	h.Set("ssh", true, "following /var/log/auth.log")
	h.Set("honeypot:2222", false, "listen tcp :2222: bind: address already in use")
	s, err := New(Deps{
		Cfg: cfg, Store: st, Health: h,
		Reporter: func() reporter.Status { return reporter.Status{DryRun: true} },
		Pipeline: func() PipelineStats { return PipelineStats{Processed: 1234} },
		Version:  "test", StartedAt: now.Add(-time.Hour),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, st
}

func seed(t *testing.T, st *store.Store) {
	ctx := context.Background()
	ip := netip.MustParseAddr("45.135.232.10")
	// Attacker-controlled strings must come out escaped.
	_ = st.InsertEvent(ctx, event.Event{Time: now.Add(-time.Minute), IP: ip, Source: "ssh", Kind: event.KindInvalidUser,
		Username: `<script>alert(1)</script>`})
	_ = st.InsertEvent(ctx, event.Event{Time: now.Add(-time.Minute), IP: ip, Source: "honeypot", Kind: event.KindConnect,
		Port: 2323, Detail: `"><img src=x onerror=alert(1)>`})
	_, _ = st.UpsertPending(ctx, ip.String(), []int{18, 22}, "ssh", now.Add(-time.Hour), now.Add(-time.Hour))
	due, _ := st.DuePending(ctx, now, 1)
	score := 88
	_ = st.FinishReport(ctx, due[0].ID, store.Finish{Status: store.StatusDryRun, Comment: "SSH brute-force: <b>x</b>",
		SentAt: now.Add(-30 * time.Minute), Score: &score})
	_ = st.SaveIPInfo(ctx, store.IPInfo{IP: ip.String(), Score: 88, CountryCode: "NL", ISP: "Example <Hosting>", CheckedAt: now})
	_, _ = st.UpsertPending(ctx, "45.135.232.11", []int{14}, "honeypot", now, now.Add(time.Minute))
}

func get(t *testing.T, s *Server, path string, auth ...string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if len(auth) == 2 {
		req.SetBasicAuth(auth[0], auth[1])
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec.Result(), rec.Body.String()
}

func TestPagesRenderAndEscape(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st)
	for _, path := range []string{"/", "/ips", "/ips?country=NL&min_score=50&category=22&source=ssh&status=dry_run&q=45.", "/ip/45.135.232.10", "/ip/::ffff:45.135.232.10"} {
		res, body := get(t, s, path)
		if res.StatusCode != 200 {
			t.Fatalf("%s: status %d\n%s", path, res.StatusCode, body)
		}
		if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'self'") {
			t.Fatalf("%s: missing CSP", path)
		}
		for _, bad := range []string{"<script>alert", "<img src=x", "<b>x</b>", "Example <Hosting>"} {
			if strings.Contains(body, bad) {
				t.Fatalf("%s: unescaped %q in output", path, bad)
			}
		}
		if strings.Contains(body, `style="`) {
			t.Fatalf("%s: inline style attribute would be blocked by the CSP", path)
		}
	}
	_, body := get(t, s, "/")
	for _, want := range []string{"Dry run.", "45.135.232.10", "Reports per day", "Events per hour", "Table view",
		"address already in use", "🇳🇱", "Queue"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview missing %q", want)
		}
	}
	_, body = get(t, s, "/ip/45.135.232.10")
	for _, want := range []string{"Netherlands", "SSH brute-force: &lt;b&gt;x&lt;/b&gt;", "2323/telnet", "invalid user"} {
		if !strings.Contains(body, want) {
			t.Errorf("ip page missing %q", want)
		}
	}
}

func TestUnreportedAddressExplainsThresholds(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st)
	ctx := context.Background()
	// One login-free honeypot hit: stored, shown, not reported.
	_ = st.InsertEvent(ctx, event.Event{Time: now.Add(-time.Minute), IP: netip.MustParseAddr("45.135.232.50"),
		Source: event.SourceHoneypot, Kind: event.KindProbe, Port: 2222, Detail: "SSH-2.0-Go"})
	res, body := get(t, s, "/ip/45.135.232.50")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{"has not reported the address", "sent data",
		"Honeypot: 2 different ports, 3 connections or a login attempt at a fake login prompt within 24 hours."} {
		if !strings.Contains(body, want) {
			t.Errorf("ip page missing %q", want)
		}
	}
	if strings.Contains(body, "SSH: 5 failed logins") {
		t.Error("rules listed for a source the address never touched")
	}
	// A reported address shows no rules.
	if _, body := get(t, s, "/ip/45.135.232.10"); strings.Contains(body, "Honeypot: 2 different ports") {
		t.Error("rules shown for a reported address")
	}
	// The overview counts it as seen but not reported.
	if _, body := get(t, s, "/"); !strings.Contains(body, "1 not reported") {
		t.Error("overview missing the not-reported count")
	}
}

func TestListenPortInUse(t *testing.T) {
	s, _ := newServer(t, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	err = s.ListenAndServe(context.Background(), ln.Addr().String())
	if err == nil || !strings.Contains(err.Error(), "SNEECHBOT_WEB_PORT") || !strings.Contains(err.Error(), ln.Addr().String()) {
		t.Fatalf("err = %v", err)
	}
}

func TestPendingReportExplainsWait(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st) // 45.135.232.11 has a pending report
	_ = st.InsertEvent(context.Background(), event.Event{Time: now.Add(-10 * time.Minute),
		IP: netip.MustParseAddr("45.135.232.11"), Source: event.SourceHoneypot, Kind: event.KindConnect, Port: 2222})
	s.d.SendTime = func(rep store.Report, last time.Time) time.Time { return last.Add(time.Hour) }

	_, body := get(t, s, "/")
	for _, want := range []string{"quiet for 6 hours (or active for 24 hours)", "Last activity", "10m ago", "in 50m",
		"at the latest in 24h"} {
		if !strings.Contains(body, want) {
			t.Errorf("queue missing %q", want)
		}
	}
	_, body = get(t, s, "/ip/45.135.232.11")
	for _, want := range []string{"Waiting for the attack to stop", "quiet for 6 hours: <span", "in 50m",
		"sent 24 hours after it began"} {
		if !strings.Contains(body, want) {
			t.Errorf("ip page missing %q", want)
		}
	}
	if strings.Contains(body, "0 events from") {
		t.Error("pending report shows an event count of 0")
	}
	// The events are counted when a report is written, so not for this one.
	if ok, err := st.CancelPending(context.Background(), "45.135.232.11", "cancelled on the dashboard", now); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, body = get(t, s, "/ip/45.135.232.11"); !strings.Contains(body, "cancelled on the dashboard") || strings.Contains(body, "0 events from") {
		t.Error("cancelled report shows an event count of 0")
	}
}

func TestFirewallOnDashboard(t *testing.T) {
	s, st := newServer(t, "")
	ctx := context.Background()
	ip := netip.MustParseAddr("45.135.232.60")
	for i, port := range []int{3389, 3389, 24521} {
		_ = st.InsertEvent(ctx, event.Event{Time: now.Add(-time.Duration(i+1) * time.Minute), IP: ip,
			Source: event.SourceUFW, Kind: event.KindBlocked, Port: port, Detail: "TCP"})
	}
	_, body := get(t, s, "/")
	for _, want := range []string{"Ports blocked by the firewall", "3389/rdp", `class="swatch s4"`} {
		if !strings.Contains(body, want) {
			t.Errorf("overview missing %q", want)
		}
	}
	_, body = get(t, s, "/ip/45.135.232.60")
	for _, want := range []string{"blocked by firewall", "3389/rdp", "This bot has not reported the address.",
		"blocked are listed here but never reported"} {
		if !strings.Contains(body, want) {
			t.Errorf("ip page missing %q", want)
		}
	}
	if strings.Contains(body, "one of these thresholds") {
		t.Error("ip page names a threshold for blocked connections; there is none")
	}
}

func TestCloudflareExposureBanner(t *testing.T) {
	const banner = "Open to the internet"
	request := func(s *Server, hdr map[string]string, auth ...string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if len(auth) == 2 {
			req.SetBasicAuth(auth[0], auth[1])
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	open, _ := newServer(t, "")
	if body := request(open, nil); strings.Contains(body, banner) {
		t.Error("banner shown for a direct request")
	}
	if body := request(open, map[string]string{"Cf-Ray": "8f1a2b3c4d5e6f70-VIE", "Cf-Connecting-Ip": "198.51.100.7"}); !strings.Contains(body, banner) {
		t.Error("no banner for an unprotected request through Cloudflare")
	}
	if body := request(open, map[string]string{"Cf-Ray": "8f1a2b3c4d5e6f70-VIE", "Cf-Access-Jwt-Assertion": "eyJ.x.y"}); strings.Contains(body, banner) {
		t.Error("banner shown behind Cloudflare Access")
	}
	locked, _ := newServer(t, "secret")
	if body := request(locked, map[string]string{"Cf-Ray": "8f1a2b3c4d5e6f70-VIE"}, "admin", "secret"); strings.Contains(body, banner) || !strings.Contains(body, "Reports today") {
		t.Error("banner shown, or page missing, with a dashboard password")
	}
}

func TestTrustedLoginsOnDashboard(t *testing.T) {
	s, st := newServer(t, "")
	ctx := context.Background()
	_ = st.AllowlistUpsert(ctx, store.AllowEntry{IP: "45.135.232.70", Reason: "login:ssh", UpdatedAt: now.Add(-time.Hour),
		ExpiresAt: now.Add(29 * 24 * time.Hour)})
	_ = st.AllowlistUpsert(ctx, store.AllowEntry{IP: "45.135.232.71", Reason: "manual", Note: "office VPN", UpdatedAt: now})
	_, body := get(t, s, "/")
	if !strings.Contains(body, "Recent successful logins") || !strings.Contains(body, "45.135.232.70") || strings.Contains(body, "45.135.232.71") {
		t.Error("overview login card wrong")
	}
	res, body := get(t, s, "/ip/45.135.232.70") // no events, only the trust
	if res.StatusCode != 200 || !strings.Contains(body, "It logged in successfully (SSH login)") {
		t.Errorf("trusted ip page: %d", res.StatusCode)
	}
	_, body = get(t, s, "/ip/45.135.232.71")
	if !strings.Contains(body, "You chose to ignore this address (office VPN)") {
		t.Error("manual ignore not shown")
	}
}

func TestWindowText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		24 * time.Hour: "24 hours", time.Hour: "1 hour", 10 * time.Minute: "10 minutes",
		7 * 24 * time.Hour: "7 days", 90 * time.Second: "1m30s",
	} {
		if got := windowText(d); got != want {
			t.Errorf("windowText(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestErrors(t *testing.T) {
	s, _ := newServer(t, "")
	if res, _ := get(t, s, "/ip/not-an-ip"); res.StatusCode != 400 {
		t.Fatalf("bad ip: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/ip/45.135.232.99"); res.StatusCode != 404 {
		t.Fatalf("unknown ip: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/nope"); res.StatusCode != 404 {
		t.Fatalf("unknown path: %d", res.StatusCode)
	}
}

func TestAuth(t *testing.T) {
	s, _ := newServer(t, "secret")
	if res, _ := get(t, s, "/"); res.StatusCode != 401 {
		t.Fatalf("no auth: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/", "admin", "wrong"); res.StatusCode != 401 {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/", "admin", "secret"); res.StatusCode != 200 {
		t.Fatalf("right password: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/healthz"); res.StatusCode != 200 {
		t.Fatalf("healthz must not need auth: %d", res.StatusCode)
	}
	if res, _ := get(t, s, "/static/style.css"); res.StatusCode != 401 {
		t.Fatalf("static without auth: %d", res.StatusCode)
	}
}

func TestJSON(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st)
	res, body := get(t, s, "/api/stats.json")
	if res.StatusCode != 200 || !strings.Contains(body, `"reports_total": 1`) || !strings.Contains(body, `"processed": 1234`) {
		t.Fatalf("stats: %d %s", res.StatusCode, body)
	}
	res, body = get(t, s, "/api/reports.json?limit=5")
	if res.StatusCode != 200 || !strings.Contains(body, `"ip": "45.135.232.10"`) {
		t.Fatalf("reports: %d %s", res.StatusCode, body)
	}
}

func TestNiceScale(t *testing.T) {
	for _, tt := range []struct{ max, top, step int }{
		{0, 4, 1}, {1, 4, 1}, {3, 4, 1}, {5, 5, 1}, {7, 8, 2}, {9, 10, 2}, {37, 40, 10}, {950, 1000, 200}, {12345, 12500, 2500},
	} {
		top, step := niceScale(tt.max)
		if top != tt.top || step != tt.step || top < tt.max {
			t.Errorf("niceScale(%d) = %d,%d want %d,%d", tt.max, top, step, tt.top, tt.step)
		}
	}
}

func TestAlertServicesOnDashboard(t *testing.T) {
	s, _ := newServer(t, "")
	if _, body := get(t, s, "/"); !strings.Contains(body, "how to turn alerts on") {
		t.Error("no hint while alerts are off")
	}
	s.d.Alerts = func() []event.Status {
		return []event.Status{{Name: "Discord", OK: true, Events: 1234, LastEvent: now.Add(-3 * time.Hour)},
			{Name: "ntfy", Message: `no route to <host> (2 waiting)`}}
	}
	_, body := get(t, s, "/")
	for _, want := range []string{"<td>Discord</td>", "1,234", "3h 0m ago", "<td>ntfy</td>", "no route to &lt;host&gt; (2 waiting)"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(body, "how to turn alerts on") {
		t.Error("the hint is still there")
	}
	if _, api := get(t, s, "/api/stats.json"); !strings.Contains(api, `"alerts":`) || !strings.Contains(api, `"name": "ntfy"`) {
		t.Errorf("not in the API: %s", api)
	}
}

func TestFlagAndTickLabel(t *testing.T) {
	if flag("nl") != "🇳🇱" || flag("N1") != "" || flag("") != "" {
		t.Fatal("flag")
	}
	if tickLabel(12500, 12500) != "12.5K" || tickLabel(2500, 2500) != "2,500" {
		t.Fatal("tickLabel")
	}
}

func TestDetailParts(t *testing.T) {
	for _, tc := range []struct{ in, main, ua string }{
		{`GET /.env HTTP/1.1\nUser-Agent: python-requests/2.31`, `GET /.env HTTP/1.1`, `python-requests/2.31`},
		{`GET /.env HTTP/1.1`, `GET /.env HTTP/1.1`, ``},
		// A raw payload with headers stays whole.
		{`GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n`, `GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n`, ``},
		{`root\r\nxc3511\r\n`, `root\r\nxc3511\r\n`, ``},
	} {
		if got := detailParts(tc.in); got.Main != tc.main || got.UA != tc.ua {
			t.Errorf("detailParts(%q) = %+v", tc.in, got)
		}
	}
}

// Each number in the table view of "Events per hour" is under its heading.
func TestHourlyTable(t *testing.T) {
	s, st := newServer(t, "")
	for i, src := range SeriesOrder {
		for range i + 1 { // 1 ssh, 2 fail2ban, ...
			if err := st.InsertEvent(context.Background(), event.Event{Time: now, Source: src,
				IP: netip.MustParseAddr("45.135.232.90"), Kind: event.KindProbe}); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, body := get(t, s, "/")
	_, table, _ := strings.Cut(body, `id="tv-hourly"`)
	table, _, _ = strings.Cut(table, "</table>")
	cells := func(html, tag string) (out []string) {
		for _, m := range regexp.MustCompile(`<`+tag+`\b[^>]*>([^<]*)`).FindAllStringSubmatch(html, -1) {
			out = append(out, m[1])
		}
		return out
	}
	heads := strings.Join(cells(table, "th"), " | ")
	last := strings.Join(cells(table[strings.LastIndex(table, "<tr"):], "td"), " | ")
	if heads != "Hour (UTC) | ssh | fail2ban | honeypot | ufw | web | mail | Total" ||
		last != "Dec 3 14:00 | 1 | 2 | 3 | 4 | 5 | 6 | 21" {
		t.Errorf("headings: %s\nlast row: %s", heads, last)
	}
}
