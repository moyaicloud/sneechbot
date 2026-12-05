package app

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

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

// trustLogin handles a successful login: the address is trusted for
// trust.duration, its queued report is cancelled and its counts are
// forgotten, so a few mistyped passwords never get you reported.
func (a *App) trustLogin(ctx context.Context, ev event.Event) {
	if !a.Cfg.Trust.SuccessfulLogins || a.Detector.IsIgnored(ev.IP) {
		return
	}
	ip := ev.IP.Unmap()
	until := ev.Time.Add(a.Cfg.Trust.Duration.D())
	wasTrusted := a.allow.allowed(ip, ev.Time)
	if err := a.Store.AllowlistUpsert(ctx, store.AllowEntry{IP: ip.String(), Reason: store.AllowLogin + ev.Source,
		UpdatedAt: ev.Time, ExpiresAt: until}); err != nil {
		a.Log.Error("trust address", "ip", ip, "err", err)
		return
	}
	a.allow.set(ip, until)
	a.Detector.Forget(ip)
	cancelled, err := a.Store.CancelPending(ctx, ip.String(), "cancelled: the address logged in successfully ("+ev.Source+")")
	if err != nil {
		a.Log.Error("cancel report of trusted address", "ip", ip, "err", err)
	}
	if !wasTrusted || cancelled {
		a.Log.Info("address logged in successfully: trusted, never reported", "ip", ip, "source", ev.Source,
			"until", until.UTC().Format(time.RFC3339), "cancelled_report", cancelled)
	}
}

// loginSource says how an allowlist entry was created, for the dashboard.
func loginSource(reason string) string {
	return strings.TrimPrefix(reason, store.AllowLogin)
}
