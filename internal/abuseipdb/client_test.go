package abuseipdb

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestReportSuccess(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/report" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Key") != "k" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("missing headers: %v", r.Header)
		}
		b, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(b))
		w.Header().Set("X-RateLimit-Limit", "1000")
		w.Header().Set("X-RateLimit-Remaining", "998")
		_, _ = w.Write([]byte(`{"data":{"ipAddress":"45.135.232.10","abuseConfidenceScore":87}}`))
	}))
	defer srv.Close()

	c := New("k", srv.URL+"/")
	var quota Quota
	c.OnQuota = func(ep string, q Quota) {
		if ep != EndpointReport {
			t.Errorf("endpoint %s", ep)
		}
		quota = q
	}
	ts := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	res, err := c.Report(context.Background(), "45.135.232.10", []int{18, 22}, "hello", ts)
	if err != nil {
		t.Fatal(err)
	}
	if res.AbuseConfidenceScore != 87 {
		t.Fatalf("score %d", res.AbuseConfidenceScore)
	}
	if got.Get("ip") != "45.135.232.10" || got.Get("categories") != "18,22" || got.Get("comment") != "hello" ||
		got.Get("timestamp") != "2026-12-03T14:00:00Z" {
		t.Fatalf("form = %v", got)
	}
	if quota.Limit != 1000 || quota.Remaining != 998 {
		t.Fatalf("quota = %+v", quota)
	}
}

func errServer(status int, body string, headers map[string]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func TestErrors(t *testing.T) {
	reset := time.Now().Add(3 * time.Hour).Unix()
	tests := []struct {
		name                      string
		status                    int
		body                      string
		headers                   map[string]string
		dup, limited, auth, retry bool
	}{
		// Wording seen live from AbuseIPDB's test address 127.0.0.2.
		{"duplicate (live wording)", 429, `{"errors":[{"detail":"You can only report the same IP address once in 15 minutes.","status":429}]}`, nil, true, false, false, false},
		{"duplicate", 429, `{"errors":[{"detail":"You can only report the same IP address (` + "`1.2.3.4`" + `) once in 15 minutes.","status":429,"source":{"parameter":"ip"}}]}`, nil, true, false, false, false},
		{"daily limit", 429, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this endpoint. See headers for additional details.","status":429}]}`,
			map[string]string{"X-RateLimit-Reset": strconv.FormatInt(reset, 10), "Retry-After": "10800", "X-RateLimit-Remaining": "0", "X-RateLimit-Limit": "1000"}, false, true, false, false},
		{"auth", 401, `{"errors":[{"detail":"Authentication failed. Your API key is either missing, incorrect, or revoked.","status":401}]}`, nil, false, false, true, false},
		{"unprocessable", 422, `{"errors":[{"detail":"The ip address must be a valid IPv4 or IPv6 address (e.g. 8.8.8.8 or 2001:4860:4860::8888).","status":422}]}`, nil, false, false, false, false},
		{"server error", 503, `oops`, nil, false, false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := errServer(tt.status, tt.body, tt.headers)
			defer srv.Close()
			_, err := New("k", srv.URL+"/").Report(context.Background(), "1.2.3.4", []int{18}, "", time.Time{})
			if err == nil {
				t.Fatal("expected error")
			}
			if IsDuplicate(err) != tt.dup || IsRateLimited(err) != tt.limited || IsAuth(err) != tt.auth || IsRetryable(err) != tt.retry {
				t.Fatalf("dup=%v limited=%v auth=%v retry=%v for %v", IsDuplicate(err), IsRateLimited(err), IsAuth(err), IsRetryable(err), err)
			}
			if tt.limited {
				var ae *APIError
				if e, ok := err.(*APIError); ok {
					ae = e
				}
				if ae == nil || ae.ResetAt.Unix() != reset || ae.RetryAfter != 3*time.Hour {
					t.Fatalf("reset/retry not parsed: %+v", ae)
				}
			}
		})
	}
}

func TestCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" || r.URL.Query().Get("ipAddress") != "45.135.232.10" || r.URL.Query().Get("maxAgeInDays") != "90" {
			t.Errorf("unexpected request %s", r.URL)
		}
		if _, ok := r.URL.Query()["verbose"]; ok {
			t.Error("verbose must not be requested")
		}
		_, _ = w.Write([]byte(`{"data":{"ipAddress":"45.135.232.10","isPublic":true,"ipVersion":4,"isWhitelisted":false,
			"abuseConfidenceScore":100,"countryCode":"NL","usageType":"Data Center/Web Hosting/Transit","isp":"Example Hosting",
			"domain":"example.net","hostnames":["a.example.net"],"isTor":false,"totalReports":1234,"numDistinctUsers":321,
			"lastReportedAt":"2026-12-03T13:59:00+00:00"}}`))
	}))
	defer srv.Close()
	r, err := New("k", srv.URL+"/").Check(context.Background(), "45.135.232.10", 90)
	if err != nil {
		t.Fatal(err)
	}
	if r.AbuseConfidenceScore != 100 || r.CountryCode != "NL" || r.ISP != "Example Hosting" ||
		r.TotalReports != 1234 || len(r.Hostnames) != 1 || r.IsWhitelisted == nil || *r.IsWhitelisted {
		t.Fatalf("decoded %+v", r)
	}
	if r.LastReported().IsZero() {
		t.Fatal("lastReportedAt not parsed")
	}
}

func TestCategories(t *testing.T) {
	if JoinCategories(MergeCategories([]int{22, 18}, []int{18, 14})) != "14,18,22" {
		t.Fatal("merge/join")
	}
	if got := ParseCategories("14, 18,x,,22"); len(got) != 3 {
		t.Fatalf("parse %v", got)
	}
	if CategoryName(22) != "SSH" || CategoryName(99) != "Category 99" {
		t.Fatal("names")
	}
}
