package app

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/store"
)

// allowCache mirrors the allowlist table in memory, so the pipeline can
// check every event without a database query.
type allowCache struct {
	mu sync.RWMutex
	m  map[netip.Addr]time.Time // zero time: never expires
}

func (c *allowCache) load(entries []store.AllowEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = map[netip.Addr]time.Time{}
	for _, e := range entries {
		if ip, err := netip.ParseAddr(e.IP); err == nil {
			c.m[ip.Unmap()] = e.ExpiresAt
		}
	}
}

func (c *allowCache) allowed(ip netip.Addr, now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	until, ok := c.m[ip.Unmap()]
	return ok && (until.IsZero() || until.After(now))
}

// set records ip until the given time; a permanent entry stays permanent.
func (c *allowCache) set(ip netip.Addr, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ip = ip.Unmap()
	if old, ok := c.m[ip]; ok && !until.IsZero() {
		if old.IsZero() || old.After(until) {
			return // permanent stays permanent; the later expiry wins
		}
	}
	c.m[ip] = until
}

func (c *allowCache) remove(ip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, ip.Unmap())
}

// loadAllowlist fills the cache from the database at startup.
func (a *App) loadAllowlist(ctx context.Context) error {
	entries, err := a.Store.AllowlistList(ctx, a.Now(), "", 1_000_000)
	if err != nil {
		return err
	}
	a.allow.load(entries)
	return nil
}

// Limits for judging a password login, besides trust.max_failures. All look
// at the time before the login.
const (
	loginWindow    = 24 * time.Hour      // failed logins this recent count
	maxMadeUpUsers = 5                   // this many different non-existent usernames are guessing, not typos
	reportedWindow = 30 * 24 * time.Hour // so does a report this recent
)

// handleLogin handles a successful login. earlier holds the events that
// arrived before the login in the same batch and are not stored yet.
func (a *App) handleLogin(ctx context.Context, ev event.Event, earlier []event.Event) error {
	if a.Detector.IsIgnored(ev.IP) {
		return nil
	}
	ev.IP = ev.IP.Unmap()
	if err := a.judgeLogin(ctx, ev, earlier); err != nil {
		return err
	}
	// Last, so that the alerts already know whether it was a break-in.
	return a.Store.RecordLogin(ctx, ev.IP.String(), ev.Source, ev.ByPassword, ev.Time)
}

// judgeLogin decides what a successful login means. Usually it is the owner:
// the address is trusted, so a few mistyped passwords never get you reported.
// If it looks like a guessed password instead, the address earns no trust and
// the dashboard warns of a possible break-in.
func (a *App) judgeLogin(ctx context.Context, ev event.Event, earlier []event.Event) error {
	if !a.allow.allowed(ev.IP, ev.Time) {
		why, err := a.suspectLogin(ctx, ev, earlier)
		if err != nil {
			return err
		}
		if why != "" {
			created, err := a.Store.AddBreakIn(ctx, ev.IP.String(), ev.Source, why, ev.Time)
			if created {
				a.Log.Warn("possible break-in: an address that looks like an attacker logged in; see the dashboard",
					"ip", ev.IP, "source", ev.Source, "why", why)
			}
			return err
		}
	}
	if !a.Cfg.Trust.SuccessfulLogins {
		return nil
	}
	wasTrusted := a.allow.allowed(ev.IP, ev.Time)
	until, cancelled, err := a.trust(ctx, ev.IP, ev.Source, ev.Time, "cancelled: the address logged in successfully ("+ev.Source+")")
	if err != nil {
		return err
	}
	if !wasTrusted || cancelled {
		a.Log.Info("address logged in successfully: trusted, never reported", "ip", ev.IP, "source", ev.Source,
			"until", until.UTC().Format(time.RFC3339), "cancelled_report", cancelled)
	}
	return nil
}

// suspectLogin says why a login looks like an attacker's, or "" if it does
// not. A key cannot be guessed, so a login with one is only suspicious from
// an address that already broke in: attackers often leave a key behind.
func (a *App) suspectLogin(ctx context.Context, ev event.Event, earlier []event.Event) (string, error) {
	ip := ev.IP.Unmap().String()
	last, err := a.Store.LatestBreakIn(ctx, ip)
	if err != nil {
		return "", err
	}
	if last != nil && last.Answer != store.BreakInMe {
		return "from an address with an earlier possible break-in", nil
	}
	if !ev.ByPassword {
		return "", nil
	}
	since := ev.Time.Add(-loginWindow)
	failures, names, err := a.Store.FailedLogins(ctx, ip, since, ev.Time, maxMadeUpUsers)
	if err != nil {
		return "", err
	}
	users := map[string]bool{}
	for _, u := range names {
		users[u] = true
	}
	for _, e := range earlier {
		if e.IP.Unmap() != ev.IP.Unmap() || e.Time.Before(since) ||
			(e.Kind != event.KindAuthFail && e.Kind != event.KindInvalidUser) {
			continue
		}
		if e.Detail != event.DetailAbandoned {
			failures++
		}
		if e.Username != "" {
			users[e.Username] = true
		}
	}
	switch {
	case failures >= a.Cfg.Trust.MaxFailures:
		return fmt.Sprintf("after %d failed logins within 24 hours", failures), nil
	case len(users) >= maxMadeUpUsers:
		return "after trying several usernames that don't exist", nil
	}
	reported, err := a.Store.LastReported(ctx, ip)
	if err != nil {
		return "", err
	}
	if reported.After(ev.Time.Add(-reportedWindow)) {
		return "from an address that had just been reported", nil
	}
	return "", nil
}

// trust puts ip on the allowlist for trust.duration, cancels its queued
// report and forgets its counts.
func (a *App) trust(ctx context.Context, ip netip.Addr, source string, at time.Time, why string) (until time.Time, cancelled bool, err error) {
	until = at.Add(a.Cfg.Trust.Duration.D())
	if err := a.Store.AllowlistUpsert(ctx, store.AllowEntry{IP: ip.String(), Reason: store.AllowLogin + source,
		UpdatedAt: at, ExpiresAt: until}); err != nil {
		return until, false, err
	}
	a.allow.set(ip, until)
	a.Detector.Forget(ip)
	cancelled, err = a.Store.CancelPending(ctx, ip.String(), why, at)
	return until, cancelled, err
}

// ThatWasMe answers a break-in warning: the owner logged in. The address is
// trusted like after any other login, and its queued report is cancelled.
func (a *App) ThatWasMe(ctx context.Context, id int64) (bool, error) {
	now := a.Now()
	b, err := a.Store.AnswerBreakIn(ctx, id, store.BreakInMe, now)
	if err != nil || b == nil {
		return false, err
	}
	ip, err := netip.ParseAddr(b.IP)
	if err != nil {
		return false, err
	}
	_, cancelled, err := a.trust(ctx, ip, b.Source, now, "cancelled: you confirmed on the dashboard that the login was yours")
	if err != nil {
		return false, err
	}
	a.Log.Info("dashboard: the owner logged in, address trusted", "ip", ip, "cancelled_report", cancelled)
	return true, nil
}

// NotMe answers a break-in warning: someone else logged in. The warning
// goes, the address never earns trust, and it is reported if it isn't yet.
func (a *App) NotMe(ctx context.Context, id int64) (bool, error) {
	now := a.Now()
	b, err := a.Store.AnswerBreakIn(ctx, id, store.BreakInNotMe, now)
	if err != nil || b == nil {
		return false, err
	}
	ip, err := netip.ParseAddr(b.IP)
	if err != nil {
		return false, err
	}
	a.Log.Warn("dashboard: the login was not the owner's", "ip", ip, "source", b.Source)
	if now.Sub(b.FirstAt) > 59*24*time.Hour {
		return true, nil // AbuseIPDB takes no reports of attacks older than 60 days
	}
	cats := a.Cfg.Sources.SSH.Categories
	if b.Source == event.SourceMail {
		cats = a.Cfg.Sources.Mail.Categories
	}
	return true, a.Reporter.Trigger(ctx, &detect.Trigger{IP: ip, Source: b.Source, Categories: cats,
		Time: b.LastAt, FirstSeen: b.FirstAt, Reason: "break-in confirmed on the dashboard"})
}
