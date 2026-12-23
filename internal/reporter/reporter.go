// Package reporter queues, sends and enriches AbuseIPDB reports.
package reporter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/store"
)

const (
	retryBase = 30 * time.Second
	retryMax  = time.Hour
	// backlogGrace: a report about something in the past, which was read
	// late, waits this long, so that the rest of the log is read first.
	backlogGrace = time.Minute
	// evidenceWindow: a report also counts the address's events from up to
	// this long before the activity that triggered it.
	evidenceWindow = 24 * time.Hour
	authPause      = time.Hour
	// sameWindow is the wait before the same request is sent again, when it
	// may have worked but that could not be recorded. AbuseIPDB takes one
	// report about an address in 15 minutes.
	sameWindow = 16 * time.Minute
)

// API is the part of the AbuseIPDB client the reporter uses.
type API interface {
	Report(ctx context.Context, ip string, categories []int, comment string, ts time.Time) (*abuseipdb.ReportResult, error)
	Check(ctx context.Context, ip string, maxAgeDays int) (*abuseipdb.CheckResult, error)
}

// Reporter turns triggers into pending reports and sends them.
type Reporter struct {
	Store   *store.Store
	API     API // nil when no API key is configured
	Cfg     *config.AbuseIPDB
	Comment CommentOptions
	// MinWebRequests: how many different probes or suspicious requests a
	// report about web requests needs, unless there was an exploit attempt.
	MinWebRequests int
	Logger         *slog.Logger
	Now            func() time.Time

	wake chan struct{}

	mu             sync.Mutex
	pausedUntil    time.Time
	pauseReason    string
	reports        endpoint // how /report answers
	checkPaused    time.Time
	checks         endpoint // how /check answers
	checkFailUntil map[string]time.Time
}

// endpoint follows how AbuseIPDB answers one kind of request.
type endpoint struct {
	// Failures in a row: no answer, or a server error.
	failures    int
	since, last time.Time // the first and the latest of them
	why         string    // the latest error

	answered time.Time // the latest answer, zero during an outage
	rejected time.Time // the API key has been rejected since
}

// note records how a request went. After a failure, it returns how long to
// wait before the next try.
func (r *Reporter) note(e *endpoint, err error) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	if abuseipdb.IsRetryable(err) {
		if e.failures == 0 {
			e.since = now
		}
		e.failures++
		e.last, e.why, e.answered = now, err.Error(), time.Time{}
		return backoff(e.failures)
	}
	if e.failures > 0 {
		r.Logger.Info("AbuseIPDB can be reached again", "after", now.Sub(e.since).Round(time.Second).String())
	}
	e.failures, e.answered = 0, now
	if !abuseipdb.IsAuth(err) {
		e.rejected = time.Time{}
	} else if e.rejected.IsZero() {
		e.rejected = now
	}
	return 0
}

// backoff is the wait after the nth failure in a row: 30 seconds, then twice
// as long each time, up to an hour.
func backoff(n int) time.Duration {
	if n > 7 {
		return retryMax
	}
	return min(retryBase<<max(n-1, 0), retryMax)
}

// Status describes the reporter for the dashboard.
type Status struct {
	DryRun      bool      `json:"dry_run"`
	Enrich      bool      `json:"enrich"`
	PausedUntil time.Time `json:"paused_until,omitzero"`
	PauseReason string    `json:"pause_reason,omitempty"`
	// How AbuseIPDB answers, to reports or in dry run to lookups. All empty
	// means that nobody knows, for example right after the start.
	AnsweredAt       time.Time `json:"answered_at,omitzero"` // the last answer, unless it can't be reached
	KeyRejectedSince time.Time `json:"key_rejected_since,omitzero"`
	UnreachableSince time.Time `json:"unreachable_since,omitzero"`
	UnreachableWhy   string    `json:"unreachable_why,omitempty"`
	ChecksPausedTill time.Time `json:"checks_paused_until,omitzero"`
	MaxReportsPerDay int       `json:"max_reports_per_day"`
	MaxChecksPerDay  int       `json:"max_checks_per_day"`
}

// Init must be called before use.
func (r *Reporter) Init() {
	r.wake = make(chan struct{}, 1)
	r.checkFailUntil = map[string]time.Time{}
	if r.Now == nil {
		r.Now = time.Now
	}
}

// Status returns the current state.
func (r *Reporter) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Status{
		DryRun:           r.Cfg.DryRun,
		Enrich:           r.enrichEnabled(),
		MaxReportsPerDay: r.Cfg.MaxReportsPerDay,
		MaxChecksPerDay:  r.Cfg.MaxChecksPerDay,
	}
	if now := r.Now(); r.pausedUntil.After(now) {
		s.PausedUntil, s.PauseReason = r.pausedUntil, r.pauseReason
	}
	e := r.reports
	if r.Cfg.DryRun {
		e = r.checks
	}
	s.AnsweredAt, s.KeyRejectedSince = e.answered, e.rejected
	// Tries are at most retryMax apart. Without a recent one, because the
	// report was cancelled for example, nobody knows.
	if e.failures > 0 && r.Now().Sub(e.last) < retryMax+10*time.Minute {
		s.UnreachableSince, s.UnreachableWhy = e.since, e.why
	}
	if r.checkPaused.After(r.Now()) {
		s.ChecksPausedTill = r.checkPaused
	}
	return s
}

func (r *Reporter) enrichEnabled() bool {
	return r.Cfg.Enrich && r.API != nil && r.Cfg.MaxChecksPerDay > 0
}

func (r *Reporter) pause(until time.Time, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if until.After(r.pausedUntil) {
		r.pausedUntil, r.pauseReason = until, reason
		r.Logger.Warn("reporting paused", "until", until.Format(time.RFC3339), "reason", reason)
	}
}

func (r *Reporter) pauseChecks(until time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checkPaused = until
}

func (r *Reporter) paused(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pausedUntil.After(now)
}

// Trigger queues a report for t.IP unless it was reported within the cooldown.
func (r *Reporter) Trigger(ctx context.Context, t *detect.Trigger) error {
	ip := t.IP.String()
	now := r.Now()
	last, err := r.Store.LastReported(ctx, ip)
	if err != nil {
		return err
	}
	if !last.IsZero() && now.Sub(last) < r.Cfg.ReportCooldown.D() {
		r.Logger.Debug("in cooldown, not reporting again", "ip", ip, "last", last)
		return nil
	}
	first, lastSeen := t.FirstSeen, t.Time
	if lastSeen.IsZero() {
		lastSeen = now
	}
	if first.IsZero() || first.After(lastSeen) {
		first = lastSeen
	}
	due := r.dueAt(first, lastSeen)
	if soon := now.Add(backlogGrace); now.Sub(lastSeen) > backlogGrace && due.Before(soon) {
		due = soon
	}
	created, err := r.Store.QueueReport(ctx, ip, t.Categories, t.Source, first, lastSeen, now, due)
	if err != nil {
		return err
	}
	if created {
		r.Logger.Info("report queued", "ip", ip, "rule", t.Rule, "reason", t.Reason, "count", t.Count,
			"categories", abuseipdb.JoinCategories(t.Categories),
			"sends_after_quiet", r.Cfg.QuietPeriod.D().String(),
			"sends_by", first.Add(r.Cfg.MaxWait.D()).UTC().Format(time.RFC3339))
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run sends due reports until ctx is cancelled.
func (r *Reporter) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if err := r.ProcessDue(ctx); err != nil && ctx.Err() == nil {
			r.Logger.Error("processing reports", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
			// A new report waits until its address is quiet, and the ticker
			// picks it up. This is for "Send now" on the dashboard.
		}
	}
}

func dayStart(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// ProcessDue sends every report that is due now.
func (r *Reporter) ProcessDue(ctx context.Context) error {
	now := r.Now()
	if r.paused(now) {
		return nil
	}
	due, err := r.Store.DuePending(ctx, now, 25)
	if err != nil {
		return err
	}
	for _, rep := range due {
		if ctx.Err() != nil {
			return nil
		}
		stop, err := r.send(ctx, rep)
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	return nil
}

// dueAt is when a report for activity from first to last is sent if
// nothing more happens: after the quiet period, but no later than max_wait
// after the activity began.
func (r *Reporter) dueAt(first, last time.Time) time.Time {
	quiet := last.Add(r.Cfg.QuietPeriod.D())
	if deadline := first.Add(r.Cfg.MaxWait.D()); deadline.Before(quiet) {
		return deadline
	}
	return quiet
}

// Wake makes the reporter look at the queue now, for example after "send
// now" on the dashboard.
func (r *Reporter) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// SendTime returns when a pending report will be sent, given the time of
// the address's newest event (for the dashboard).
func (r *Reporter) SendTime(rep store.Report, lastEvent time.Time) time.Time {
	last := rep.LastSeen
	if lastEvent.After(last) {
		last = lastEvent
	}
	if rep.SendNow {
		return rep.DueAt
	}
	t := r.dueAt(rep.FirstSeen, last)
	if rep.DueAt.After(t) { // held back by a retry or a pause
		t = rep.DueAt
	}
	return t
}

// holdBack reports whether rep must wait longer because the address is
// still active, and if so moves its due time. A report goes out once the
// address has been quiet for quiet_period, or max_wait after its activity
// began, whichever comes first.
func (r *Reporter) holdBack(ctx context.Context, rep store.Report, now time.Time) (bool, error) {
	if rep.SendNow {
		return false, nil // the owner asked for it on the dashboard
	}
	last, err := r.Store.LastEventTime(ctx, rep.IP)
	if err != nil {
		return false, err
	}
	if last.Before(rep.LastSeen) {
		last = rep.LastSeen
	}
	due := r.dueAt(rep.FirstSeen, last)
	if !due.After(now) {
		return false, nil
	}
	return true, r.Store.Postpone(ctx, rep.ID, due, last)
}

// send handles one pending report; stop means sending must pause.
func (r *Reporter) send(ctx context.Context, rep store.Report) (stop bool, err error) {
	now := r.Now()
	if now.Sub(rep.CreatedAt) > r.Cfg.MaxWait.D()+r.Cfg.PendingMaxAge.D() {
		r.Logger.Warn("report expired before it could be sent", "ip", rep.IP)
		return false, r.Store.FinishReport(ctx, rep.ID, store.Finish{
			Status: store.StatusExpired, Error: "not sent within max_wait + pending_max_age" + lastErr(rep),
		})
	}
	if wait, err := r.holdBack(ctx, rep, now); err != nil || wait {
		return false, err
	}

	// Gather every event in the episode, plus the day before it began,
	// but nothing already covered by an earlier report.
	since := rep.FirstSeen.Add(-evidenceWindow)
	if last, err := r.Store.LastReported(ctx, rep.IP); err != nil {
		return false, err
	} else if last.After(since) {
		since = last.Add(time.Second)
	}
	ev := NewEvidence(r.Comment)
	if err := r.Store.ForEachEventForIP(ctx, rep.IP, since, ev.Add); err != nil {
		return false, err
	}
	// A report must describe an attack. Older versions also queued addresses
	// for blocked connections alone, and for harmless web requests.
	unfit := ""
	switch {
	case !rep.SendNow && slices.Equal(rep.Sources, []string{event.SourceWeb}) && !ev.WebEnough(r.MinWebRequests):
		unfit = "Not sent: by the current rules, its web requests are not enough for a report."
	case ev.Count() == 0:
		unfit = "Not sent: no stored event is evidence AbuseIPDB accepts (blocked connections are not)."
	}
	if unfit != "" {
		r.Logger.Info("nothing to report", "ip", rep.IP, "sources", strings.Join(rep.Sources, ","))
		return false, r.Store.FinishReport(ctx, rep.ID, store.Finish{Status: store.StatusCancelled, Error: unfit})
	}
	comment, first := ev.Comment(), ev.First()
	fin := store.Finish{
		Comment:    comment,
		Categories: rep.Categories,
		FirstSeen:  first,
		LastSeen:   ev.Last(),
		EventCount: ev.Count(),
	}
	why := "quiet for " + r.Cfg.QuietPeriod.D().String()
	switch {
	case rep.SendNow:
		why = "sent from the dashboard"
	case !now.Before(rep.FirstSeen.Add(r.Cfg.MaxWait.D())):
		why = "active for " + r.Cfg.MaxWait.D().String()
	}

	if r.Cfg.DryRun {
		fin.Status, fin.SentAt = store.StatusDryRun, now
		r.Logger.Info("dry run: would report", "ip", rep.IP, "why", why, "events", ev.Count(),
			"categories", abuseipdb.JoinCategories(rep.Categories), "comment", comment)
		return false, r.Store.FinishReport(ctx, rep.ID, fin)
	}
	if r.API == nil {
		return true, errors.New("no AbuseIPDB client configured")
	}

	if stop, err := r.overBudget(ctx, now); err != nil || stop {
		return true, err
	}

	// Write something first. With a full disk, the report would go out but
	// could not be marked as sent, so it would go out again and again. The new
	// time also counts if sneechbot is killed before the answer arrives.
	if err := r.Store.Postpone(ctx, rep.ID, now.Add(sameWindow), rep.LastSeen); err != nil {
		return true, err
	}

	// AbuseIPDB defines the timestamp as "the datetime of the attack or
	// earliest observance of attack"; the comment gives the full span.
	res, apiErr := r.API.Report(ctx, rep.IP, rep.Categories, comment, first)
	if ctx.Err() != nil && apiErr != nil {
		return true, nil // stopping
	}
	wait := r.note(&r.reports, apiErr)
	var ae *abuseipdb.APIError
	switch {
	case apiErr == nil:
		fin.Status, fin.SentAt = store.StatusSent, r.Now()
		fin.Score = &res.AbuseConfidenceScore
		r.Logger.Info("reported", "ip", rep.IP, "why", why, "events", ev.Count(), "categories", abuseipdb.JoinCategories(rep.Categories),
			"abuse_confidence_score", res.AbuseConfidenceScore)
		return false, r.Store.FinishReport(ctx, rep.ID, fin)

	case abuseipdb.IsDuplicate(apiErr):
		fin.Status, fin.Error = store.StatusSkipped, apiErr.Error()
		r.Logger.Info("already reported in the last 15 minutes", "ip", rep.IP)
		return false, r.Store.FinishReport(ctx, rep.ID, fin)

	case abuseipdb.IsRateLimited(apiErr):
		errors.As(apiErr, &ae)
		until := ae.ResetAt
		if until.Before(now) {
			until = now.Add(ae.RetryAfter)
		}
		if !until.After(now) {
			until = now.Add(time.Hour)
		}
		r.pause(until, "AbuseIPDB daily report limit reached")
		return true, r.Store.Reschedule(ctx, rep.ID, rep.Retries, until, apiErr.Error())

	case abuseipdb.IsAuth(apiErr):
		r.pause(now.Add(authPause), "AbuseIPDB rejected the API key: "+apiErr.Error())
		return true, r.Store.Reschedule(ctx, rep.ID, rep.Retries, now.Add(authPause), apiErr.Error())

	case abuseipdb.IsRetryable(apiErr):
		// AbuseIPDB is down, or this server is offline. The others would
		// fail too, so everything waits. The report itself waits by its own
		// count, so that one that always fails cannot hold up the rest.
		r.pause(now.Add(wait), "AbuseIPDB can't be reached: "+apiErr.Error())
		retries := rep.Retries + 1
		return true, r.Store.Reschedule(ctx, rep.ID, retries, now.Add(max(wait, backoff(retries))), apiErr.Error())

	default:
		fin.Status, fin.Error = store.StatusFailed, apiErr.Error()
		r.Logger.Error("report rejected", "ip", rep.IP, "err", apiErr)
		return false, r.Store.FinishReport(ctx, rep.ID, fin)
	}
}

func lastErr(rep store.Report) string {
	if rep.Error == "" {
		return ""
	}
	return " (last error: " + rep.Error + ")"
}

// overBudget pauses sending when the configured daily budget or the quota
// AbuseIPDB last reported is used up.
func (r *Reporter) overBudget(ctx context.Context, now time.Time) (bool, error) {
	today := dayStart(now)
	n, err := r.Store.CountSentSince(ctx, today)
	if err != nil {
		return true, err
	}
	if n >= r.Cfg.MaxReportsPerDay {
		r.pause(today.Add(24*time.Hour), fmt.Sprintf("max_reports_per_day (%d) reached", r.Cfg.MaxReportsPerDay))
		return true, nil
	}
	q, err := r.Store.Quotas(ctx)
	if err != nil {
		return true, err
	}
	if rq, ok := q[abuseipdb.EndpointReport]; ok && rq.Limit > 0 && rq.Remaining <= 0 && rq.ResetAt.After(now) {
		r.pause(rq.ResetAt, "AbuseIPDB report quota used up")
		return true, nil
	}
	return false, nil
}

// RunEnrichment looks up reported addresses with /check so the dashboard can
// show country, ISP and confidence score.
func (r *Reporter) RunEnrichment(ctx context.Context) {
	if !r.enrichEnabled() {
		return
	}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		if err := r.EnrichOnce(ctx); err != nil && ctx.Err() == nil {
			r.Logger.Error("enrichment", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// EnrichOnce checks a small batch of addresses.
func (r *Reporter) EnrichOnce(ctx context.Context) error {
	now := r.Now()
	r.mu.Lock()
	paused := r.checkPaused.After(now)
	r.mu.Unlock()
	if paused {
		return nil
	}
	n, err := r.Store.CountChecksSince(ctx, dayStart(now))
	if err != nil {
		return err
	}
	budget := r.Cfg.MaxChecksPerDay - n
	if budget <= 0 {
		return nil
	}
	// AbuseIPDB's own count, from the last response's headers: other tools
	// using the same key spend it too.
	q, err := r.Store.Quotas(ctx)
	if err != nil {
		return err
	}
	if cq, ok := q[abuseipdb.EndpointCheck]; ok && cq.Limit > 0 && cq.ResetAt.After(now) {
		if cq.Remaining <= 0 {
			r.pauseChecks(cq.ResetAt)
			return nil
		}
		budget = min(budget, cq.Remaining)
	}
	ips, err := r.Store.IPsNeedingEnrichment(ctx, now.Add(-r.Cfg.EnrichTTL.D()), now.Add(-7*24*time.Hour), 20)
	if err != nil {
		return err
	}
	checked := 0
	for _, ip := range ips {
		if checked >= 5 || checked >= budget || ctx.Err() != nil {
			break
		}
		r.mu.Lock()
		skip := r.checkFailUntil[ip].After(now)
		r.mu.Unlock()
		if skip {
			continue
		}
		checked++
		res, err := r.API.Check(ctx, ip, r.Cfg.CheckMaxAgeDays)
		if ctx.Err() != nil && err != nil {
			return nil // stopping
		}
		wait := r.note(&r.checks, err)
		if err != nil {
			var ae *abuseipdb.APIError
			switch {
			case abuseipdb.IsRateLimited(err) && errors.As(err, &ae):
				until := ae.ResetAt
				if until.Before(now) {
					until = now.Add(time.Hour)
				}
				r.pauseChecks(until)
				r.Logger.Warn("check quota used up, enrichment paused", "until", until)
				return nil
			case abuseipdb.IsAuth(err):
				r.pauseChecks(now.Add(authPause))
				return err
			case abuseipdb.IsRetryable(err): // the others would fail too
				r.pauseChecks(now.Add(wait))
				r.Logger.Warn("check failed, will retry", "ip", ip, "in", wait.String(), "err", err)
				return nil
			default:
				r.mu.Lock()
				r.checkFailUntil[ip] = now.Add(time.Hour)
				r.mu.Unlock()
				r.Logger.Warn("check failed", "ip", ip, "err", err)
				continue
			}
		}
		if err := r.Store.SaveIPInfo(ctx, store.IPInfo{
			IP:               ip,
			Score:            res.AbuseConfidenceScore,
			CountryCode:      res.CountryCode,
			UsageType:        res.UsageType,
			ISP:              res.ISP,
			Domain:           res.Domain,
			Hostnames:        res.Hostnames,
			IsTor:            res.IsTor,
			IsWhitelisted:    res.IsWhitelisted,
			TotalReports:     res.TotalReports,
			NumDistinctUsers: res.NumDistinctUsers,
			LastReportedAt:   res.LastReported(),
			CheckedAt:        r.Now(),
		}); err != nil {
			r.pauseChecks(now.Add(sameWindow)) // or it would ask the same again and again
			return err
		}
	}
	r.mu.Lock()
	for ip, until := range r.checkFailUntil {
		if !until.After(now) {
			delete(r.checkFailUntil, ip)
		}
	}
	r.mu.Unlock()
	return nil
}
