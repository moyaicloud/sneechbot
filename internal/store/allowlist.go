package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Allowlist reasons.
const (
	AllowManual = "manual" // added on the dashboard; never expires
	AllowLogin  = "login:" // prefix: "login:ssh", "login:mail"
)

// AllowEntry is an address sneechbot never reports.
type AllowEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"` // "manual", "login:ssh", "login:mail"
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"` // zero: never
	// Filled for the dashboard.
	CountryCode string `json:"country_code,omitempty"`
}

// Manual reports whether the owner added the entry by hand.
func (e AllowEntry) Manual() bool { return e.Reason == AllowManual }

// AllowlistUpsert adds ip or refreshes its entry. A manual entry is never
// turned into an expiring one by a later login; the later expiry wins
// otherwise, and an empty note keeps the old one.
func (s *Store) AllowlistUpsert(ctx context.Context, e AllowEntry) error {
	var exp int64
	if !e.ExpiresAt.IsZero() {
		exp = unix(e.ExpiresAt)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO allowlist(ip, reason, note, created_at, updated_at, expires_at) VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET
		   updated_at = excluded.updated_at,
		   reason = CASE WHEN allowlist.reason = 'manual' THEN 'manual' ELSE excluded.reason END,
		   note = CASE WHEN excluded.note != '' THEN excluded.note ELSE allowlist.note END,
		   expires_at = CASE WHEN allowlist.reason = 'manual' OR excluded.expires_at = 0 THEN 0
		                     ELSE MAX(allowlist.expires_at, excluded.expires_at) END`,
		e.IP, e.Reason, e.Note, unix(e.UpdatedAt), unix(e.UpdatedAt), exp)
	return err
}

// AllowlistRemove deletes ip's entry.
func (s *Store) AllowlistRemove(ctx context.Context, ip string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM allowlist WHERE ip = ?`, ip)
	return err
}

// AllowlistGet returns ip's entry if it is still active.
func (s *Store) AllowlistGet(ctx context.Context, ip string, now time.Time) (*AllowEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT a.ip, a.reason, a.note, a.created_at, a.updated_at, a.expires_at, COALESCE(i.country_code, '')
		 FROM allowlist a LEFT JOIN ip_info i ON i.ip = a.ip
		 WHERE a.ip = ? AND (a.expires_at = 0 OR a.expires_at > ?)`, ip, unix(now))
	if err != nil {
		return nil, err
	}
	list, err := scanAllow(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// AllowlistList returns the active entries, most recently refreshed first.
// reasonPrefix filters by reason ("" for all, "login:" for logins).
func (s *Store) AllowlistList(ctx context.Context, now time.Time, reasonPrefix string, limit int) ([]AllowEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT a.ip, a.reason, a.note, a.created_at, a.updated_at, a.expires_at, COALESCE(i.country_code, '')
		 FROM allowlist a LEFT JOIN ip_info i ON i.ip = a.ip
		 WHERE (a.expires_at = 0 OR a.expires_at > ?) AND a.reason LIKE ? || '%'
		 ORDER BY a.updated_at DESC LIMIT ?`, unix(now), reasonPrefix, limit)
	if err != nil {
		return nil, err
	}
	return scanAllow(rows)
}

// PruneAllowlist deletes expired entries.
func (s *Store) PruneAllowlist(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM allowlist WHERE expires_at != 0 AND expires_at <= ?`, unix(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanAllow(rows *sql.Rows) ([]AllowEntry, error) {
	defer rows.Close()
	var out []AllowEntry
	for rows.Next() {
		var e AllowEntry
		var created, updated, exp int64
		if err := rows.Scan(&e.IP, &e.Reason, &e.Note, &created, &updated, &exp, &e.CountryCode); err != nil {
			return nil, err
		}
		e.CreatedAt, e.UpdatedAt, e.ExpiresAt = fromUnix(created), fromUnix(updated), fromUnix(exp)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CancelPending cancels ip's queued report, if any, noting why. It reports
// whether there was one.
func (s *Store) CancelPending(ctx context.Context, ip, why string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE reports SET status = 'cancelled', error = ?, cancelled_at = ? WHERE ip = ? AND status = 'pending'`,
		why, unix(now), ip)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CancelReport cancels one queued report and returns its address, or ""
// if it was no longer queued.
func (s *Store) CancelReport(ctx context.Context, id int64, why string, now time.Time) (string, error) {
	var ip string
	err := s.db.QueryRowContext(ctx,
		`UPDATE reports SET status = 'cancelled', error = ?, cancelled_at = ? WHERE id = ? AND status = 'pending' RETURNING ip`,
		why, unix(now), id).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ip, err
}

// SendNow marks a queued report to go out without waiting for the address
// to go quiet, and makes it due now. It returns the report's address.
func (s *Store) SendNow(ctx context.Context, id int64, now time.Time) (string, error) {
	var ip string
	err := s.db.QueryRowContext(ctx,
		`UPDATE reports SET send_now = 1, due_at = MIN(due_at, ?) WHERE id = ? AND status = 'pending' RETURNING ip`,
		unix(now), id).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ip, err
}
