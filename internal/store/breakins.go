package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

// Answers to "was that you?".
const (
	BreakInOpen  = ""       // not answered yet: the dashboard shows a warning
	BreakInMe    = "me"     // the owner logged in; the address is trusted again
	BreakInNotMe = "not_me" // someone else did; the address never earns trust
)

// BreakIn is a successful login that looks like an attacker's: it came after
// many failed tries, or from an address that was just reported. One row
// covers every login from the address until the owner answers.
type BreakIn struct {
	ID       int64     `json:"id"`
	IP       string    `json:"ip"`
	Source   string    `json:"source"` // "ssh" or "mail"
	Reason   string    `json:"reason"` // "after 34 failed logins within 24 hours"
	Logins   int       `json:"logins"`
	FirstAt  time.Time `json:"first_at"`
	LastAt   time.Time `json:"last_at"`
	Answer   string    `json:"answer,omitempty"`
	ClosedAt time.Time `json:"closed_at,omitzero"`
}

// Open reports whether the owner has not answered yet.
func (b BreakIn) Open() bool { return b.Answer == BreakInOpen }

const breakInCols = `id, ip, source, reason, logins, first_at, last_at, answer, closed_at`

func scanBreakIn(sc scanner) (BreakIn, error) {
	var b BreakIn
	var first, last, closed int64
	err := sc.Scan(&b.ID, &b.IP, &b.Source, &b.Reason, &b.Logins, &first, &last, &b.Answer, &closed)
	b.FirstAt, b.LastAt, b.ClosedAt = fromUnix(first), fromUnix(last), fromUnix(closed)
	return b, err
}

// AddBreakIn records a suspicious login at the given time. While the
// address already has an open row, the login is added to it. created says
// whether the row is new.
func (s *Store) AddBreakIn(ctx context.Context, ip, source, reason string, at time.Time) (created bool, err error) {
	var logins int
	err = s.db.QueryRowContext(ctx,
		`INSERT INTO break_ins(ip, source, reason, first_at, last_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(ip) WHERE answer = '' DO UPDATE SET
		   logins = logins + 1, last_at = MAX(last_at, excluded.last_at)
		 RETURNING logins`, ip, source, reason, unix(at), unix(at)).Scan(&logins)
	return logins == 1, err
}

// OpenBreakIns returns the unanswered ones, newest login first.
func (s *Store) OpenBreakIns(ctx context.Context, limit int) ([]BreakIn, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+breakInCols+` FROM break_ins WHERE answer = '' ORDER BY last_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BreakIn
	for rows.Next() {
		b, err := scanBreakIn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// LatestBreakIn returns the newest row for ip, answered or not, or nil.
func (s *Store) LatestBreakIn(ctx context.Context, ip string) (*BreakIn, error) {
	b, err := scanBreakIn(s.db.QueryRowContext(ctx,
		`SELECT `+breakInCols+` FROM break_ins WHERE ip = ? ORDER BY id DESC LIMIT 1`, ip))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// AnswerBreakIn closes an open row and returns it, or nil if it was no
// longer open.
func (s *Store) AnswerBreakIn(ctx context.Context, id int64, answer string, now time.Time) (*BreakIn, error) {
	b, err := scanBreakIn(s.db.QueryRowContext(ctx,
		`UPDATE break_ins SET answer = ?, closed_at = ? WHERE id = ? AND answer = '' RETURNING `+breakInCols,
		answer, unix(now), id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// FailedLogins counts the logins ip failed from since to until (SSH and
// mail), and lists up to maxUsers different non-existent usernames it tried.
// Connections that gave up without trying a password are left out: a backup
// job of your own with a broken key looks the same.
func (s *Store) FailedLogins(ctx context.Context, ip string, since, until time.Time, maxUsers int) (n int, users []string, err error) {
	const where = ` FROM events WHERE ip = ? AND ts BETWEEN ? AND ? AND source IN ('ssh', 'mail')
		AND kind IN ('auth_fail', 'invalid_user') AND detail != '` + event.DetailAbandoned + `'`
	args := []any{ip, unix(since), unix(until)}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+where, args...).Scan(&n); err != nil || n == 0 {
		return n, nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT username`+where+` AND username != '' LIMIT ?`, append(args, maxUsers)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return 0, nil, err
		}
		users = append(users, u)
	}
	return n, users, rows.Err()
}
