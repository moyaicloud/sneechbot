package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/store"
)

type fakeActions struct{ calls []string }

func (f *fakeActions) Ignore(_ context.Context, ip netip.Addr, note string) error {
	f.calls = append(f.calls, "ignore "+ip.String()+" "+note)
	return nil
}
func (f *fakeActions) Unignore(_ context.Context, ip netip.Addr) error {
	f.calls = append(f.calls, "unignore "+ip.String())
	return nil
}
func (f *fakeActions) SendNow(_ context.Context, id int64) (bool, error) {
	f.calls = append(f.calls, "send")
	return id == 1, nil
}
func (f *fakeActions) Cancel(_ context.Context, id int64) (bool, error) {
	f.calls = append(f.calls, "cancel")
	return id == 1, nil
}

func (f *fakeActions) ThatWasMe(_ context.Context, id int64) (bool, error) {
	f.calls = append(f.calls, "was-me")
	return id == 1, nil
}
func (f *fakeActions) NotMe(_ context.Context, id int64) (bool, error) {
	f.calls = append(f.calls, "not-me")
	return id == 1, nil
}

func post(s *Server, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func TestActions(t *testing.T) {
	s, _ := newServer(t, "")
	fa := &fakeActions{}
	s.d.Actions = fa
	tok := s.csrfToken()
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {tok}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	rec := post(s, "/actions/ignore", form("ip", "45.135.232.10", "note", "office", "back", "/ip/45.135.232.10"), nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ip/45.135.232.10" {
		t.Fatalf("ignore: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	post(s, "/actions/unignore", form("ip", "::ffff:45.135.232.10"), map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"})
	if rec := post(s, "/actions/send", form("id", "1"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("send: %d", rec.Code)
	}
	if rec := post(s, "/actions/cancel", form("id", "2"), nil); rec.Code != http.StatusConflict {
		t.Fatalf("cancel of a report no longer queued: %d", rec.Code)
	}
	if rec := post(s, "/actions/was-me", form("id", "1"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("that was me: %d", rec.Code)
	}
	if rec := post(s, "/actions/not-me", form("id", "2"), nil); rec.Code != http.StatusConflict {
		t.Fatalf("not me, answered already: %d", rec.Code)
	}
	want := []string{"ignore 45.135.232.10 office", "unignore 45.135.232.10", "send", "cancel", "was-me", "not-me"}
	if strings.Join(fa.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q", fa.calls)
	}

	// Everything that must be refused, without calling the action.
	fa.calls = nil
	for name, tc := range map[string]struct {
		form url.Values
		hdr  map[string]string
		code int
	}{
		"no token":        {url.Values{"ip": {"45.135.232.10"}}, nil, http.StatusForbidden},
		"forged token":    {url.Values{"ip": {"45.135.232.10"}, "csrf": {"x" + tok[1:]}}, nil, http.StatusForbidden},
		"other origin":    {form("ip", "45.135.232.10"), map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		"cross-site":      {form("ip", "45.135.232.10"), map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		"same-site":       {form("ip", "45.135.232.10"), map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		"open through CF": {form("ip", "45.135.232.10"), map[string]string{"Cf-Ray": "8f1a-VIE"}, http.StatusForbidden},
		"not an address":  {form("ip", "evil"), nil, http.StatusBadRequest},
	} {
		if rec := post(s, "/actions/ignore", tc.form, tc.hdr); rec.Code != tc.code {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tc.code)
		}
	}
	if len(fa.calls) != 0 {
		t.Fatalf("refused requests reached the action: %q", fa.calls)
	}
	// Through Cloudflare *with* an Access login it works.
	if rec := post(s, "/actions/ignore", form("ip", "45.135.232.10"), map[string]string{"Cf-Ray": "8f1a-VIE", "Cf-Access-Jwt-Assertion": "x.y.z"}); rec.Code != http.StatusSeeOther {
		t.Fatalf("behind Access: %d", rec.Code)
	}
	// Behind a reverse proxy that rewrites Host, the browser's own word counts,
	// and so does X-Forwarded-Host for older browsers.
	for name, hdr := range map[string]map[string]string{
		"sec-fetch-site":   {"Origin": "https://sneech.example.org", "Sec-Fetch-Site": "same-origin"},
		"x-forwarded-host": {"Origin": "https://sneech.example.org", "X-Forwarded-Host": "sneech.example.org"},
	} {
		if rec := post(s, "/actions/ignore", form("ip", "45.135.232.10"), hdr); rec.Code != http.StatusSeeOther {
			t.Errorf("proxy, %s: status %d", name, rec.Code)
		}
	}
	// Never redirect to another site.
	for _, back := range []string{"//evil.example/x", "https://evil.example", "\\\\evil", ""} {
		if loc := post(s, "/actions/unignore", form("ip", "45.135.232.10", "back", back), nil).Header().Get("Location"); loc != "/" {
			t.Errorf("back %q redirected to %q", back, loc)
		}
	}
	// GET is not an action.
	if res, _ := get(t, s, "/actions/ignore"); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /actions/ignore: %d", res.StatusCode)
	}
}

func TestActionButtons(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st)
	s.d.Actions = &fakeActions{}
	_, body := get(t, s, "/ip/45.135.232.10")
	if !strings.Contains(body, `action="/actions/ignore"`) || !strings.Contains(body, s.csrfToken()) {
		t.Error("ip page has no ignore form")
	}
	_, body = get(t, s, "/")
	if !strings.Contains(body, `action="/actions/send"`) || !strings.Contains(body, `action="/actions/cancel"`) {
		t.Error("queue has no send/cancel buttons")
	}
	_, body = get(t, s, "/allowlist")
	if !strings.Contains(body, "Add an address") {
		t.Error("allowlist page has no add form")
	}
	// Opened through Cloudflare without a login: no buttons at all.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Ray", "8f1a-VIE")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "/actions/") {
		t.Error("buttons shown on a dashboard open to the internet")
	}
}

// With a dashboard password, actions need it too.
func TestActionsNeedLogin(t *testing.T) {
	s, _ := newServer(t, "secret")
	s.d.Actions = &fakeActions{}
	rec := post(s, "/actions/ignore", url.Values{"ip": {"45.135.232.10"}, "csrf": {s.csrfToken()}}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rec.Code)
	}
}

// A possible break-in shows on every page, with two answers and, on the
// address page, what to do.
func TestBreakInBanner(t *testing.T) {
	s, st := newServer(t, "")
	seed(t, st)
	s.d.Actions = &fakeActions{}
	ctx := context.Background()
	if _, err := st.AddBreakIn(ctx, "45.135.232.99", "ssh", "after 34 failed logins within 24 hours", now.Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"/", "/ips", "/allowlist", "/ip/45.135.232.99", "/nonexistent"} {
		_, body := get(t, s, page)
		for _, want := range []string{"Possible break-in", "45.135.232.99", "logged in over SSH", "5m ago",
			"after 34 failed logins within 24 hours", `action="/actions/was-me"`, `action="/actions/not-me"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", page, want)
			}
		}
	}
	// The command follows where the SSH log is; the owner sees no account name here.
	_, body := get(t, s, "/ip/45.135.232.99")
	if want := "sudo zgrep -h &#39;Accepted .* from 45.135.232.99 &#39; /var/log/auth.log*"; !strings.Contains(body, want) {
		t.Errorf("address page has no command to find the account (%s)", want)
	}
	s.d.Cfg.Sources.SSH.Mode = "journald"
	if _, body = get(t, s, "/ip/45.135.232.99"); !strings.Contains(body, "sudo journalctl -t sshd -t sshd-session | grep") {
		t.Error("journald command missing")
	}

	// Open to the internet without a login: the warning, but no buttons.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Ray", "8f1a-VIE")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if b := rec.Body.String(); !strings.Contains(b, "Possible break-in") || strings.Contains(b, "/actions/") {
		t.Error("on an open dashboard: want the warning without buttons")
	}

	bs, _ := st.OpenBreakIns(ctx, 10)
	if _, err := st.AnswerBreakIn(ctx, bs[0].ID, store.BreakInNotMe, now); err != nil {
		t.Fatal(err)
	}
	if _, body = get(t, s, "/"); strings.Contains(body, "Possible break-in") {
		t.Error("the warning is still shown after the answer")
	}
	if _, body = get(t, s, "/ip/45.135.232.99"); !strings.Contains(body, "sudo passwd") {
		t.Error("the steps are gone after answering Not me")
	}
	if _, err := st.AddBreakIn(ctx, "45.135.232.98", "mail", "after 12 failed logins within 24 hours", now); err != nil {
		t.Fatal(err)
	}
	if _, body = get(t, s, "/ip/45.135.232.98"); !strings.Contains(body, "logged in to your mail server") || !strings.Contains(body, "mailbox") {
		t.Error("mail break-in is described as SSH")
	}
}
