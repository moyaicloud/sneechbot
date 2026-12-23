package store

import (
	"context"
	"time"
)

// Login is an address that logged in successfully.
type Login struct {
	ID       int64
	IP       string
	Source   string // "ssh" or "mail"
	Password bool   // the first login used a password, not a key
	FirstAt  time.Time
	BreakIn  bool // it looked like a break-in at some time
}

// RecordLogin remembers that ip logged in.
func (s *Store) RecordLogin(ctx context.Context, ip, source string, password bool, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO logins(ip, source, password, first_at, last_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET last_at = MAX(last_at, excluded.last_at)`,
		ip, source, password, unix(at), unix(at))
	return err
}

// NewLogins returns the addresses that logged in for the first time since the
// given time, oldest first. Only rows with an ID above after count.
func (s *Store) NewLogins(ctx context.Context, after int64, since time.Time) ([]Login, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ip, source, password, first_at, EXISTS (SELECT 1 FROM break_ins b WHERE b.ip = logins.ip)
		 FROM logins WHERE id > ? AND first_at >= ? ORDER BY id`, after, unix(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Login
	for rows.Next() {
		var l Login
		var first int64
		if err := rows.Scan(&l.ID, &l.IP, &l.Source, &l.Password, &first, &l.BreakIn); err != nil {
			return nil, err
		}
		l.FirstAt = fromUnix(first)
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneLogins forgets addresses that have not logged in since before.
func (s *Store) PruneLogins(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM logins WHERE last_at < ?`, unix(before))
	return err
}

// DaySummary is what happened within a period.
type DaySummary struct {
	Sent    int            // reports sent
	DryRun  int            // reports that dry run held back
	Failed  int            // refused by AbuseIPDB, or expired
	Pending int            // waiting now
	Events  map[string]int // by source
	IPs     int            // different addresses in those events
}

// Summary counts what happened since the given time. A report that failed has
// no time of its own, but it was due shortly before.
func (s *Store) Summary(ctx context.Context, since time.Time) (*DaySummary, error) {
	d := &DaySummary{Events: map[string]int{}}
	err := s.db.QueryRowContext(ctx, `SELECT
		  COALESCE(SUM(status = 'sent' AND sent_at >= ?1), 0),
		  COALESCE(SUM(status = 'dry_run' AND sent_at >= ?1), 0),
		  COALESCE(SUM(status IN ('failed', 'expired') AND due_at >= ?1), 0),
		  COALESCE(SUM(status = 'pending'), 0)
		FROM reports`, unix(since)).Scan(&d.Sent, &d.DryRun, &d.Failed, &d.Pending)
	if err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT ip) FROM events WHERE ts >= ?`, unix(since)).Scan(&d.IPs); err != nil {
		return nil, err
	}
	list, err := s.namedCounts(ctx, `SELECT source, COUNT(*) FROM events WHERE ts >= ? GROUP BY source`, unix(since))
	for _, c := range list {
		d.Events[c.Name] = c.Count
	}
	return d, err
}
