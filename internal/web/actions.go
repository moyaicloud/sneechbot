package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Actions changes what the bot does; the app implements it. Every call is
// logged there.
type Actions interface {
	Ignore(ctx context.Context, ip netip.Addr, note string) error
	Unignore(ctx context.Context, ip netip.Addr) error
	SendNow(ctx context.Context, id int64) (bool, error)
	Cancel(ctx context.Context, id int64) (bool, error)
}

// csrfLabel is what the per-process key signs to make the form token.
const csrfLabel = "sneechbot dashboard action"

func newCSRFKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err) // crypto/rand never fails on supported systems
	}
	return k
}

// csrfToken is put in every action form. A page on another site cannot read
// it, so it cannot make your browser submit a working form.
func (s *Server) csrfToken() string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(csrfLabel))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// actionsAllowed says whether this request may change anything, and why not.
func (s *Server) actionsAllowed(r *http.Request) (bool, string) {
	if s.d.Actions == nil {
		return false, "Actions are not available."
	}
	if s.exposedWithoutLogin(r) {
		return false, "Actions are disabled: this dashboard is open to the internet without a login. Protect it with Cloudflare Access or SNEECHBOT_WEB_PASSWORD."
	}
	return true, ""
}

// sameSite says whether a request came from the dashboard's own pages.
// Browsers vouch for that in Sec-Fetch-Site, which a page cannot set. Only
// older browsers, which lack it, have their Origin compared with the host
// the request was made to: Host, or X-Forwarded-Host from a reverse proxy
// that rewrites Host. (A cross-site form cannot set either header.)
func sameSite(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return true // nothing to compare; the form token still has to match
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	return u.Host == r.Host || (u.Host != "" && u.Host == r.Header.Get("X-Forwarded-Host"))
}

// action wraps a POST handler with the checks every action needs: actions
// allowed, a same-site request, and a valid form token. The handler returns
// a message for the log-free error page, or "" on success; the browser is
// then sent back to the page it came from.
func (s *Server) action(fn func(r *http.Request) (status int, msg string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ok, why := s.actionsAllowed(r); !ok {
			s.fail(w, r, http.StatusForbidden, why)
			return
		}
		if !sameSite(r) {
			s.fail(w, r, http.StatusForbidden, "This request came from another site and was refused.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			s.fail(w, r, http.StatusBadRequest, "The form could not be read.")
			return
		}
		if !hmac.Equal([]byte(r.PostForm.Get("csrf")), []byte(s.csrfToken())) {
			s.fail(w, r, http.StatusForbidden, "The form has expired or did not come from this dashboard. Reload the page and try again.")
			return
		}
		if status, msg := fn(r); msg != "" {
			s.fail(w, r, status, msg)
			return
		}
		http.Redirect(w, r, backTo(r.PostForm.Get("back")), http.StatusSeeOther)
	}
}

// backTo returns a safe local path to return to: only this dashboard's own
// pages, never another site.
func backTo(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/"
	}
	return p
}

func formIP(r *http.Request) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.PostForm.Get("ip")))
	return ip.Unmap(), err == nil
}

func formID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) routeActions() {
	s.mux.HandleFunc("POST /actions/ignore", s.action(func(r *http.Request) (int, string) {
		ip, ok := formIP(r)
		if !ok {
			return http.StatusBadRequest, "That is not an IP address."
		}
		note := strings.TrimSpace(r.PostForm.Get("note"))
		if len([]rune(note)) > 120 {
			note = string([]rune(note)[:120])
		}
		if err := s.d.Actions.Ignore(r.Context(), ip, note); err != nil {
			return http.StatusInternalServerError, "Could not ignore the address: " + err.Error()
		}
		return 0, ""
	}))
	s.mux.HandleFunc("POST /actions/unignore", s.action(func(r *http.Request) (int, string) {
		ip, ok := formIP(r)
		if !ok {
			return http.StatusBadRequest, "That is not an IP address."
		}
		if err := s.d.Actions.Unignore(r.Context(), ip); err != nil {
			return http.StatusInternalServerError, "Could not update the allowlist: " + err.Error()
		}
		return 0, ""
	}))
	s.mux.HandleFunc("POST /actions/send", s.action(func(r *http.Request) (int, string) {
		id, ok := formID(r)
		if !ok {
			return http.StatusBadRequest, "Unknown report."
		}
		if done, err := s.d.Actions.SendNow(r.Context(), id); err != nil {
			return http.StatusInternalServerError, "Could not send the report: " + err.Error()
		} else if !done {
			return http.StatusConflict, "That report is no longer queued."
		}
		return 0, ""
	}))
	s.mux.HandleFunc("POST /actions/cancel", s.action(func(r *http.Request) (int, string) {
		id, ok := formID(r)
		if !ok {
			return http.StatusBadRequest, "Unknown report."
		}
		if done, err := s.d.Actions.Cancel(r.Context(), id); err != nil {
			return http.StatusInternalServerError, "Could not cancel the report: " + err.Error()
		} else if !done {
			return http.StatusConflict, "That report is no longer queued."
		}
		return 0, ""
	}))
	s.mux.HandleFunc("GET /allowlist", s.allowlist)
}
