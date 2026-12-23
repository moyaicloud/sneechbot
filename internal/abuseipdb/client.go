// Package abuseipdb is a small client for the AbuseIPDB v2 API.
package abuseipdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Endpoint names, as used for quota tracking.
const (
	EndpointReport = "report"
	EndpointCheck  = "check"
)

// MaxCommentLen is the longest comment the bot sends. AbuseIPDB truncates
// long comments; keeping it short also keeps reports readable.
const MaxCommentLen = 1024

// Quota is the rate-limit state reported in response headers.
type Quota struct {
	Limit      int
	Remaining  int
	ResetAt    time.Time // zero if unknown
	RetryAfter time.Duration
}

// Client talks to the AbuseIPDB API.
type Client struct {
	key     string
	baseURL string
	http    *http.Client
	// OnQuota, if set, is called with the quota headers of every response.
	OnQuota func(endpoint string, q Quota)
}

// New returns a client. baseURL must end in "/".
func New(key, baseURL string) *Client {
	return &Client{
		key:     key,
		baseURL: baseURL,
		http:    &http.Client{Timeout: 20 * time.Second},
	}
}

// APIError is a non-2xx answer from the API.
type APIError struct {
	Status     int
	Detail     string
	RetryAfter time.Duration
	ResetAt    time.Time
}

func (e *APIError) Error() string {
	return fmt.Sprintf("abuseipdb: HTTP %d: %s", e.Status, e.Detail)
}

// IsDuplicate reports whether err means the IP was already reported by this
// account in the last 15 minutes.
func IsDuplicate(err error) bool {
	var e *APIError
	if !errors.As(err, &e) || e.Status != http.StatusTooManyRequests {
		return false
	}
	d := strings.ToLower(e.Detail)
	return strings.Contains(d, "15 minutes") || strings.Contains(d, "same ip address")
}

// IsRateLimited reports whether err is a daily-limit 429.
func IsRateLimited(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusTooManyRequests && !IsDuplicate(err)
}

// IsAuth reports whether the API key was rejected.
func IsAuth(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden)
}

// IsRetryable reports whether a later retry might succeed: server errors and
// transport failures, but not 4xx answers.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var e *APIError
	if errors.As(err, &e) {
		return e.Status >= 500
	}
	return !errors.Is(err, context.Canceled)
}

// ReportResult is the answer to a report.
type ReportResult struct {
	IPAddress            string `json:"ipAddress"`
	AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
}

// Report files an abuse report for ip.
func (c *Client) Report(ctx context.Context, ip string, categories []int, comment string, ts time.Time) (*ReportResult, error) {
	form := url.Values{}
	form.Set("ip", ip)
	form.Set("categories", JoinCategories(categories))
	if comment != "" {
		form.Set("comment", comment)
	}
	if !ts.IsZero() {
		form.Set("timestamp", ts.UTC().Format(time.RFC3339))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"report", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		Data ReportResult `json:"data"`
	}
	if err := c.do(req, EndpointReport, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// CheckResult is the subset of /check data the bot uses.
type CheckResult struct {
	IPAddress            string   `json:"ipAddress"`
	IsPublic             bool     `json:"isPublic"`
	IPVersion            int      `json:"ipVersion"`
	IsWhitelisted        *bool    `json:"isWhitelisted"`
	AbuseConfidenceScore int      `json:"abuseConfidenceScore"`
	CountryCode          string   `json:"countryCode"`
	UsageType            string   `json:"usageType"`
	ISP                  string   `json:"isp"`
	Domain               string   `json:"domain"`
	Hostnames            []string `json:"hostnames"`
	IsTor                bool     `json:"isTor"`
	TotalReports         int      `json:"totalReports"`
	NumDistinctUsers     int      `json:"numDistinctUsers"`
	LastReportedAt       string   `json:"lastReportedAt"`
}

// LastReported parses LastReportedAt; zero if absent.
func (r *CheckResult) LastReported() time.Time {
	t, _ := time.Parse(time.RFC3339, r.LastReportedAt)
	return t
}

// Check looks ip up. verbose is deliberately not requested: it returns up to
// 10,000 individual reports, which the bot does not need.
func (c *Client) Check(ctx context.Context, ip string, maxAgeDays int) (*CheckResult, error) {
	q := url.Values{}
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", strconv.Itoa(maxAgeDays))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"check?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data CheckResult `json:"data"`
	}
	if err := c.do(req, EndpointCheck, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

func (c *Client) do(req *http.Request, endpoint string, out any) error {
	req.Header.Set("Key", c.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sneechbot/1")
	resp, err := c.http.Do(req)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err // the reason alone reads better on the dashboard
		}
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	q := parseQuota(resp.Header)
	if c.OnQuota != nil && (q.Limit > 0 || q.Remaining > 0 || !q.ResetAt.IsZero()) {
		c.OnQuota(endpoint, q)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{
			Status:     resp.StatusCode,
			Detail:     errorDetail(body, resp.Status),
			RetryAfter: q.RetryAfter,
			ResetAt:    q.ResetAt,
		}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("abuseipdb: decode %s response: %w", endpoint, err)
	}
	return nil
}

func parseQuota(h http.Header) Quota {
	var q Quota
	q.Limit, _ = strconv.Atoi(h.Get("X-RateLimit-Limit"))
	q.Remaining, _ = strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	if v, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && v > 0 {
		q.ResetAt = time.Unix(v, 0).UTC()
	}
	if v, err := strconv.Atoi(h.Get("Retry-After")); err == nil && v > 0 {
		q.RetryAfter = time.Duration(v) * time.Second
	}
	return q
}

func errorDetail(body []byte, status string) string {
	var e struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &e) == nil && len(e.Errors) > 0 {
		parts := make([]string, 0, len(e.Errors))
		for _, x := range e.Errors {
			parts = append(parts, x.Detail)
		}
		return strings.Join(parts, "; ")
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" {
		return status
	}
	return s
}
