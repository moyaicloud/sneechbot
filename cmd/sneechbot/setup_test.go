package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
)

func TestTestKey(t *testing.T) {
	duplicate := `{"errors":[{"detail":"You can only report the same IP address (` + "`127.0.0.2`" + `) once in 15 minutes.","status":429}]}`
	for name, tc := range map[string]struct {
		check, report int
		auth, ok      bool
	}{
		"good":            {check: 200, report: 429, ok: true},
		"wrong":           {check: 401, auth: true},
		"may not report":  {check: 200, report: 403, auth: true},
		"AbuseIPDB fails": {check: 200, report: 500},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				status, body := tc.check, `{"data":{"ipAddress":"127.0.0.1"}}`
				if strings.HasSuffix(r.URL.Path, "/report") {
					status, body = tc.report, duplicate
					if ip := r.Form.Get("ip"); ip != "127.0.0.2" {
						t.Errorf("reported %s", ip)
					}
				}
				w.WriteHeader(status)
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			err := testKey(t.Context(), config.AbuseIPDB{APIKey: "k", BaseURL: srv.URL + "/"})
			if (err == nil) != tc.ok || abuseipdb.IsAuth(err) != tc.auth {
				t.Errorf("error: %v", err)
			}
		})
	}
}
