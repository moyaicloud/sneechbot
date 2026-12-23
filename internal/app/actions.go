package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/moyaicloud/sneechbot/internal/store"
)

// The dashboard's actions. Each one updates the database, the in-memory
// allowlist and the detector, and is written to the log.

// Ignore adds ip to the allowlist for good (until removed), cancels its
// queued report and forgets its counts.
func (a *App) Ignore(ctx context.Context, ip netip.Addr, note string) error {
	ip = ip.Unmap()
	now := a.Now()
	if err := a.Store.AllowlistUpsert(ctx, store.AllowEntry{IP: ip.String(), Reason: store.AllowManual,
		Note: note, UpdatedAt: now}); err != nil {
		return err
	}
	a.allow.set(ip, time.Time{})
	a.Detector.Forget(ip)
	cancelled, err := a.Store.CancelPending(ctx, ip.String(), "cancelled: ignored on the dashboard", now)
	if err != nil {
		return err
	}
	a.Log.Info("dashboard: address ignored", "ip", ip, "note", note, "cancelled_report", cancelled)
	return nil
}

// Unignore removes ip from the allowlist, whether it was ignored by hand or
// trusted after a login. Its next attacks count again.
func (a *App) Unignore(ctx context.Context, ip netip.Addr) error {
	ip = ip.Unmap()
	if err := a.Store.AllowlistRemove(ctx, ip.String()); err != nil {
		return err
	}
	a.allow.remove(ip)
	a.Log.Info("dashboard: address no longer ignored", "ip", ip)
	return nil
}

// SendNow sends a queued report without waiting for its address to go
// quiet. It reports whether the report was still queued.
func (a *App) SendNow(ctx context.Context, id int64) (bool, error) {
	ip, err := a.Store.SendNow(ctx, id, a.Now())
	if err != nil || ip == "" {
		return false, err
	}
	a.Reporter.Wake()
	a.Log.Info("dashboard: report to be sent now", "ip", ip, "report", id)
	return true, nil
}

// Cancel cancels a queued report and resets the address's counts, so it is
// reported again only if it attacks again.
func (a *App) Cancel(ctx context.Context, id int64) (bool, error) {
	ip, err := a.Store.CancelReport(ctx, id, "cancelled on the dashboard", a.Now())
	if err != nil || ip == "" {
		return false, err
	}
	if addr, perr := netip.ParseAddr(ip); perr == nil {
		a.Detector.Forget(addr)
	}
	a.Log.Info("dashboard: report cancelled", "ip", ip, "report", id)
	return true, nil
}
