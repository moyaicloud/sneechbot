// Package store persists events, reports, enrichment and quota state in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/event"

	"modernc.org/sqlite" // pure-Go SQLite driver
	sqlite3 "modernc.org/sqlite/lib"
)

// Report statuses.
const (
	StatusPending = "pending"
	StatusSent    = "sent"
	StatusDryRun  = "dry_run"
	StatusSkipped = "skipped"
	StatusFailed  = "failed"
	StatusExpired = "expired"
	// StatusCancelled: the address turned out to be trusted (it logged in),
	// or the owner cancelled the report on the dashboard.
	StatusCancelled = "cancelled"
)

var migrations = []string{
	`CREATE TABLE events (
		id       INTEGER PRIMARY KEY,
		ts       INTEGER NOT NULL,
		ip       TEXT    NOT NULL,
		source   TEXT    NOT NULL,
		kind     TEXT    NOT NULL,
		port     INTEGER NOT NULL DEFAULT 0,
		username TEXT    NOT NULL DEFAULT '',
		detail   TEXT    NOT NULL DEFAULT ''
	);
	CREATE INDEX events_ip_ts ON events(ip, ts);
	CREATE INDEX events_ts ON events(ts);

	CREATE TABLE reports (
		id          INTEGER PRIMARY KEY,
		ip          TEXT    NOT NULL,
		status      TEXT    NOT NULL,
		categories  TEXT    NOT NULL,
		sources     TEXT    NOT NULL,
		comment     TEXT    NOT NULL DEFAULT '',
		first_seen  INTEGER NOT NULL,
		last_seen   INTEGER NOT NULL,
		event_count INTEGER NOT NULL DEFAULT 0,
		due_at      INTEGER NOT NULL,
		retries     INTEGER NOT NULL DEFAULT 0,
		api_score   INTEGER,
		error       TEXT    NOT NULL DEFAULT '',
		created_at  INTEGER NOT NULL,
		sent_at     INTEGER
	);
	CREATE INDEX reports_status_due ON reports(status, due_at);
	CREATE INDEX reports_ip ON reports(ip, id);
	CREATE INDEX reports_sent_at ON reports(sent_at);
	CREATE UNIQUE INDEX reports_one_pending ON reports(ip) WHERE status = 'pending';

	CREATE TABLE ip_info (
		ip                 TEXT PRIMARY KEY,
		score              INTEGER NOT NULL,
		country_code       TEXT    NOT NULL DEFAULT '',
		usage_type         TEXT    NOT NULL DEFAULT '',
		isp                TEXT    NOT NULL DEFAULT '',
		domain             TEXT    NOT NULL DEFAULT '',
		hostnames          TEXT    NOT NULL DEFAULT '',
		is_tor             INTEGER NOT NULL DEFAULT 0,
		is_whitelisted     INTEGER,
		total_reports      INTEGER NOT NULL DEFAULT 0,
		num_distinct_users INTEGER NOT NULL DEFAULT 0,
		last_reported_at   INTEGER,
		checked_at         INTEGER NOT NULL
	);
	CREATE INDEX ip_info_checked ON ip_info(checked_at);

	CREATE TABLE api_quota (
		endpoint   TEXT PRIMARY KEY,
		lim        INTEGER NOT NULL,
		remaining  INTEGER NOT NULL,
		reset_at   INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);

	CREATE TABLE kv (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);`,

	// 2: addresses never to report (successful logins, manual ignores), and
	// "send now" for queued reports.
	`CREATE TABLE allowlist (
		ip         TEXT PRIMARY KEY,
		reason     TEXT    NOT NULL,
		note       TEXT    NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL DEFAULT 0
	);
	ALTER TABLE reports ADD COLUMN send_now INTEGER NOT NULL DEFAULT 0;`,

	// 3: connections the firewall blocked are no longer reported. Queued
	// reports based on them alone are cancelled; mixed ones lose the
	// firewall's part, including 14 (Port Scan) unless the honeypot also
	// claims it.
	`UPDATE reports SET status = 'cancelled',
		error = 'Not sent: blocked connections alone are no longer reported, because AbuseIPDB accepts only completed connections.'
	 WHERE status = 'pending' AND sources = 'ufw';
	UPDATE reports SET
		categories = CASE WHEN ',' || sources || ',' LIKE '%,honeypot,%' THEN categories
			ELSE COALESCE(NULLIF(trim(replace(',' || categories || ',', ',14,', ','), ','), ''), categories) END,
		sources = trim(replace(',' || sources || ',', ',ufw,', ','), ',')
	 WHERE status = 'pending' AND ',' || sources || ',' LIKE '%,ufw,%';`,

	// 4: possible break-ins. Older versions trusted every address that
	// logged in, even one that had just guessed the password; those are
	// looked at again here.
	`CREATE TABLE break_ins (
		id        INTEGER PRIMARY KEY,
		ip        TEXT    NOT NULL,
		source    TEXT    NOT NULL,
		reason    TEXT    NOT NULL,
		logins    INTEGER NOT NULL DEFAULT 1,
		first_at  INTEGER NOT NULL,
		last_at   INTEGER NOT NULL,
		answer    TEXT    NOT NULL DEFAULT '',
		closed_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE UNIQUE INDEX break_ins_one_open ON break_ins(ip) WHERE answer = '';
	CREATE INDEX break_ins_ip ON break_ins(ip, id);

	INSERT INTO break_ins(ip, source, reason, first_at, last_at)
		SELECT ip, substr(reason, 7),
			CASE WHEN failures >= 10 THEN 'after ' || failures || ' failed logins within 24 hours'
				ELSE 'from an address that had just been reported' END,
			created_at, updated_at
		FROM (SELECT a.*,
				(SELECT COUNT(*) FROM events e WHERE e.ip = a.ip AND e.ts BETWEEN a.created_at - 86400 AND a.created_at
					AND e.source IN ('ssh', 'mail') AND e.kind IN ('auth_fail', 'invalid_user')
					AND e.detail != 'authentication abandoned') AS failures,
				(SELECT COUNT(*) FROM reports r WHERE r.ip = a.ip AND r.status IN ('sent', 'dry_run')
					AND r.sent_at BETWEEN a.created_at - 2592000 AND a.created_at) AS reported
			FROM allowlist a WHERE a.reason LIKE 'login:%')
		WHERE failures >= 10 OR reported > 0;
	DELETE FROM allowlist WHERE ip IN (SELECT ip FROM break_ins);`,

	// 5: when a report was cancelled, so that a restart does not count the
	// events before it again.
	`ALTER TABLE reports ADD COLUMN cancelled_at INTEGER NOT NULL DEFAULT 0;`,

	// 6: every address that logged in, to notice new ones.
	`CREATE TABLE logins (
		id       INTEGER PRIMARY KEY,
		ip       TEXT    NOT NULL UNIQUE,
		source   TEXT    NOT NULL,
		password INTEGER NOT NULL DEFAULT 1,
		first_at INTEGER NOT NULL,
		last_at  INTEGER NOT NULL
	);
	INSERT OR IGNORE INTO logins(ip, source, first_at, last_at)
		SELECT ip, substr(reason, 7), created_at, updated_at FROM allowlist WHERE reason LIKE 'login:%'
		UNION ALL SELECT ip, source, MIN(first_at), MAX(last_at) FROM break_ins GROUP BY ip;`,

	// 7: small indexes for the dashboard's top lists (see topUsernames), so
	// that each one reads only the events it counts.
	`CREATE INDEX events_username ON events(ts, username) WHERE username != '';
	CREATE INDEX events_port ON events(source, ts, port) WHERE port > 0;
	CREATE INDEX events_jail ON events(ts, detail) WHERE source = 'fail2ban';
	CREATE INDEX events_probe ON events(ts) WHERE source = 'web' AND kind = 'probe';`,
}

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the database at path and migrates it.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}
	dsn := "file:" + path +
		"?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=cache_size(-2000)" + // ~2 MB page cache per connection
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)
	s := &Store{db: db}
	// SQLite sorts large amounts in temporary files. Next to the database it
	// can always write; the container's file system is read-only elsewhere.
	// This holds for all connections. If it fails, SQLite uses /tmp.
	_, _ = db.Exec(`PRAGMA temp_store_directory = '` + strings.ReplaceAll(filepath.Dir(path), "'", "''") + `'`)
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Unavailable reports whether err means that the database can't be used at the
// moment, for example because the disk is full: the same call may work later.
func Unavailable(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code() & 0xff {
	case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR,
		sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_CORRUPT:
		return true
	}
	return false
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	var v int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func unix(t time.Time) int64 { return t.UTC().Unix() }

func fromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}

func fromNull(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromUnix(v.Int64)
}

// ---- key/value ----

// GetKV returns the value for key and whether it exists.
func (s *Store) GetKV(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM kv WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetKV stores value under key.
func (s *Store) SetKV(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ---- events ----

// EventRow is a stored event.
type EventRow struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	IP       string    `json:"ip"`
	Source   string    `json:"source"`
	Kind     string    `json:"kind"`
	Port     int       `json:"port,omitempty"`
	Username string    `json:"username,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// InsertEvent stores ev.
func (s *Store) InsertEvent(ctx context.Context, ev event.Event) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO events(ts, ip, source, kind, port, username, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		unix(ev.Time), ev.IP.String(), ev.Source, ev.Kind, ev.Port, ev.Username, ev.Detail)
	return err
}

// InsertEvents stores a batch of events in one transaction.
func (s *Store) InsertEvents(ctx context.Context, evs []event.Event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events(ts, ip, source, kind, port, username, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, ev := range evs {
		if _, err := stmt.ExecContext(ctx, unix(ev.Time), ev.IP.String(), ev.Source, ev.Kind, ev.Port, ev.Username, ev.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EventsForIP returns events for ip at or after since, oldest first, up to limit.
func (s *Store) EventsForIP(ctx context.Context, ip string, since time.Time, limit int) ([]EventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ts, ip, source, kind, port, username, detail FROM events
		 WHERE ip = ? AND ts >= ? ORDER BY ts, id LIMIT ?`, ip, unix(since), limit)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

// LastEventTime returns the time of the newest stored event from ip that a
// report can use, or the zero time if there is none. Connections the
// firewall blocked don't count: they never go into a report, so they must
// not keep one waiting either.
func (s *Store) LastEventTime(ctx context.Context, ip string) (time.Time, error) {
	var ts int64
	err := s.db.QueryRowContext(ctx,
		`SELECT ts FROM events WHERE ip = ? AND source != 'ufw' ORDER BY ts DESC LIMIT 1`, ip).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return fromUnix(ts), err
}

// ForEachEventForIP calls fn for every event from ip at or after since,
// oldest first, without loading them all into memory: a day of brute
// force can be hundreds of thousands of rows.
func (s *Store) ForEachEventForIP(ctx context.Context, ip string, since time.Time, fn func(EventRow)) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ts, ip, source, kind, port, username, detail FROM events
		 WHERE ip = ? AND ts >= ? ORDER BY ts, id`, ip, unix(since))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e EventRow
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.IP, &e.Source, &e.Kind, &e.Port, &e.Username, &e.Detail); err != nil {
			return err
		}
		e.Time = fromUnix(ts)
		fn(e)
	}
	return rows.Err()
}

// EventsBySource returns the newest limit events from source at or after
// since, oldest first. Used to rebuild detector state after a restart.
func (s *Store) EventsBySource(ctx context.Context, source string, since time.Time, limit int) ([]EventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT * FROM (
		   SELECT id, ts, ip, source, kind, port, username, detail FROM events
		   WHERE ts >= ? AND source = ? ORDER BY ts DESC, id DESC LIMIT ?
		 ) ORDER BY ts, id`, unix(since), source, limit)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

// RecentEventsForIP returns the newest events for ip, newest first.
func (s *Store) RecentEventsForIP(ctx context.Context, ip string, limit int) ([]EventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ts, ip, source, kind, port, username, detail FROM events
		 WHERE ip = ? ORDER BY ts DESC, id DESC LIMIT ?`, ip, limit)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]EventRow, error) {
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var e EventRow
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.IP, &e.Source, &e.Kind, &e.Port, &e.Username, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = fromUnix(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- reports ----

// Report is a row of the reports table.
type Report struct {
	ID         int64     `json:"id"`
	IP         string    `json:"ip"`
	Status     string    `json:"status"`
	Categories []int     `json:"categories"`
	Sources    []string  `json:"sources"`
	Comment    string    `json:"comment"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	EventCount int       `json:"event_count"`
	DueAt      time.Time `json:"due_at"`
	Retries    int       `json:"retries"`
	APIScore   *int      `json:"api_score"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	SentAt     time.Time `json:"sent_at,omitzero"`
	// SendNow: the owner asked for it to be sent without waiting for quiet.
	SendNow bool `json:"send_now,omitempty"`
}

// When is the time the report was sent, or created if it was never sent.
func (r Report) When() time.Time {
	if !r.SentAt.IsZero() {
		return r.SentAt
	}
	return r.CreatedAt
}

const reportCols = `r.id, r.ip, r.status, r.categories, r.sources, r.comment, r.first_seen, r.last_seen,
	r.event_count, r.due_at, r.retries, r.api_score, r.error, r.created_at, r.sent_at, r.send_now`

type scanner interface{ Scan(...any) error }

func scanReport(sc scanner, extra ...any) (Report, error) {
	var r Report
	var cats, srcs string
	var first, last, due, created int64
	var score, sent sql.NullInt64
	var sendNow int
	dest := []any{&r.ID, &r.IP, &r.Status, &cats, &srcs, &r.Comment, &first, &last,
		&r.EventCount, &due, &r.Retries, &score, &r.Error, &created, &sent, &sendNow}
	if err := sc.Scan(append(dest, extra...)...); err != nil {
		return r, err
	}
	r.Categories = abuseipdb.ParseCategories(cats)
	r.Sources = splitList(srcs)
	r.FirstSeen, r.LastSeen, r.DueAt, r.CreatedAt = fromUnix(first), fromUnix(last), fromUnix(due), fromUnix(created)
	r.SentAt = fromNull(sent)
	r.SendNow = sendNow != 0
	if score.Valid {
		v := int(score.Int64)
		r.APIScore = &v
	}
	return r, nil
}

func splitList(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func mergeList(a []string, b ...string) string {
	return strings.Join(splitList(strings.Join(append(a, b...), ",")), ",")
}

// LastReported returns when ip was last reported (sent or dry-run); zero if never.
func (s *Store) LastReported(ctx context.Context, ip string) (time.Time, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT MAX(sent_at) FROM reports WHERE ip = ? AND status IN ('sent', 'dry_run')`, ip).Scan(&v)
	return fromNull(v), err
}

// HandledUntil returns, for each address with a report sent or cancelled
// after since, when that last happened. Its events up to then are dealt with.
func (s *Store) HandledUntil(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT ip, MAX(MAX(COALESCE(sent_at, 0), cancelled_at)) FROM reports
		 WHERE status IN ('sent', 'dry_run', 'cancelled') AND MAX(COALESCE(sent_at, 0), cancelled_at) >= ?
		 GROUP BY ip`, unix(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var ip string
		var at int64
		if err := rows.Scan(&ip, &at); err != nil {
			return nil, err
		}
		out[ip] = fromUnix(at)
	}
	return out, rows.Err()
}

// UpsertPending creates the pending report for ip, or merges categories and
// source into the existing one. The due time of an existing row is kept so a
// steady trickle of events cannot postpone a report forever.
func (s *Store) UpsertPending(ctx context.Context, ip string, cats []int, source string, now, due time.Time) (created bool, err error) {
	return s.QueueReport(ctx, ip, cats, source, now, now, now, due)
}

// QueueReport creates the pending report for ip, or merges into it: the
// categories and sources are joined, first_seen/last_seen widened, and
// due_at moved earlier if due is earlier. firstSeen and lastSeen are the
// times of the activity; now is when the report is queued.
func (s *Store) QueueReport(ctx context.Context, ip string, cats []int, source string, firstSeen, lastSeen, now, due time.Time) (created bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var id int64
	var oldCats, oldSrcs string
	err = tx.QueryRowContext(ctx,
		`SELECT id, categories, sources FROM reports WHERE ip = ? AND status = 'pending'`, ip).
		Scan(&id, &oldCats, &oldSrcs)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx,
			`INSERT INTO reports(ip, status, categories, sources, first_seen, last_seen, due_at, created_at)
			 VALUES(?, 'pending', ?, ?, ?, ?, ?, ?)`,
			ip, abuseipdb.JoinCategories(abuseipdb.MergeCategories(cats)), source,
			unix(firstSeen), unix(lastSeen), unix(due), unix(now))
		created = true
	case err == nil:
		merged := abuseipdb.MergeCategories(abuseipdb.ParseCategories(oldCats), cats)
		_, err = tx.ExecContext(ctx,
			`UPDATE reports SET categories = ?, sources = ?,
			   first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?), due_at = MIN(due_at, ?)
			 WHERE id = ?`,
			abuseipdb.JoinCategories(merged), mergeList(splitList(oldSrcs), source),
			unix(firstSeen), unix(lastSeen), unix(due), id)
	}
	if err != nil {
		return false, err
	}
	return created, tx.Commit()
}

// DuePending returns pending reports due at or before now, oldest first.
func (s *Store) DuePending(ctx context.Context, now time.Time, limit int) ([]Report, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+reportCols+` FROM reports r WHERE r.status = 'pending' AND r.due_at <= ?
		 ORDER BY r.due_at, r.id LIMIT ?`, unix(now), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Report
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Finish moves a pending report to a final status. Comment, evidence counts
// and score are recorded so the dashboard can show exactly what was sent.
type Finish struct {
	Status     string
	Comment    string
	Categories []int
	FirstSeen  time.Time
	LastSeen   time.Time
	EventCount int
	Score      *int
	Error      string
	SentAt     time.Time // zero for statuses that did not send
}

// FinishReport applies f to the pending report id.
func (s *Store) FinishReport(ctx context.Context, id int64, f Finish) error {
	var sent, score any
	if !f.SentAt.IsZero() {
		sent = unix(f.SentAt)
	}
	if f.Score != nil {
		score = *f.Score
	}
	var first, last any
	if !f.FirstSeen.IsZero() {
		first = unix(f.FirstSeen)
	}
	if !f.LastSeen.IsZero() {
		last = unix(f.LastSeen)
	}
	cats := any(nil)
	if len(f.Categories) > 0 {
		cats = abuseipdb.JoinCategories(f.Categories)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE reports SET status = ?, comment = ?, categories = COALESCE(?, categories),
		   first_seen = COALESCE(?, first_seen), last_seen = COALESCE(?, last_seen),
		   event_count = ?, api_score = ?, error = ?, sent_at = ?
		 WHERE id = ? AND status = 'pending'`,
		f.Status, f.Comment, cats, first, last, f.EventCount, score, f.Error, sent, id)
	return err
}

// Postpone moves a pending report's due time (the address is still
// active) and records when it was last seen. Retries are untouched.
func (s *Store) Postpone(ctx context.Context, id int64, due, lastSeen time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE reports SET due_at = ?, last_seen = MAX(last_seen, ?) WHERE id = ? AND status = 'pending'`,
		unix(due), unix(lastSeen), id)
	return err
}

// Reschedule records a failed attempt and moves the due time.
func (s *Store) Reschedule(ctx context.Context, id int64, retries int, due time.Time, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE reports SET retries = ?, due_at = ?, error = ? WHERE id = ? AND status = 'pending'`,
		retries, unix(due), errMsg, id)
	return err
}

// CountSentSince counts reports actually sent to AbuseIPDB since t.
func (s *Store) CountSentSince(ctx context.Context, t time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM reports WHERE status = 'sent' AND sent_at >= ?`, unix(t)).Scan(&n)
	return n, err
}

// ReportsForIP returns every report for ip, newest first.
func (s *Store) ReportsForIP(ctx context.Context, ip string) ([]Report, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+reportCols+` FROM reports r WHERE r.ip = ? ORDER BY r.id DESC LIMIT 500`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Report
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- enrichment ----

// IPInfo is cached /check data for an address.
type IPInfo struct {
	IP               string    `json:"ip"`
	Score            int       `json:"abuse_confidence_score"`
	CountryCode      string    `json:"country_code"`
	UsageType        string    `json:"usage_type"`
	ISP              string    `json:"isp"`
	Domain           string    `json:"domain"`
	Hostnames        []string  `json:"hostnames"`
	IsTor            bool      `json:"is_tor"`
	IsWhitelisted    *bool     `json:"is_whitelisted"`
	TotalReports     int       `json:"total_reports"`
	NumDistinctUsers int       `json:"num_distinct_users"`
	LastReportedAt   time.Time `json:"last_reported_at,omitzero"`
	CheckedAt        time.Time `json:"checked_at"`
}

// SaveIPInfo inserts or replaces the cached info for an address.
func (s *Store) SaveIPInfo(ctx context.Context, i IPInfo) error {
	var wl, last any
	if i.IsWhitelisted != nil {
		wl = boolInt(*i.IsWhitelisted)
	}
	if !i.LastReportedAt.IsZero() {
		last = unix(i.LastReportedAt)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ip_info(ip, score, country_code, usage_type, isp, domain, hostnames, is_tor,
		   is_whitelisted, total_reports, num_distinct_users, last_reported_at, checked_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET score = excluded.score, country_code = excluded.country_code,
		   usage_type = excluded.usage_type, isp = excluded.isp, domain = excluded.domain,
		   hostnames = excluded.hostnames, is_tor = excluded.is_tor, is_whitelisted = excluded.is_whitelisted,
		   total_reports = excluded.total_reports, num_distinct_users = excluded.num_distinct_users,
		   last_reported_at = excluded.last_reported_at, checked_at = excluded.checked_at`,
		i.IP, i.Score, i.CountryCode, i.UsageType, i.ISP, i.Domain, strings.Join(i.Hostnames, ","),
		boolInt(i.IsTor), wl, i.TotalReports, i.NumDistinctUsers, last, unix(i.CheckedAt))
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// GetIPInfo returns cached info for ip, or nil if there is none.
func (s *Store) GetIPInfo(ctx context.Context, ip string) (*IPInfo, error) {
	var i IPInfo
	var hosts string
	var tor int
	var wl, last sql.NullInt64
	var checked int64
	err := s.db.QueryRowContext(ctx,
		`SELECT ip, score, country_code, usage_type, isp, domain, hostnames, is_tor, is_whitelisted,
		   total_reports, num_distinct_users, last_reported_at, checked_at FROM ip_info WHERE ip = ?`, ip).
		Scan(&i.IP, &i.Score, &i.CountryCode, &i.UsageType, &i.ISP, &i.Domain, &hosts, &tor, &wl,
			&i.TotalReports, &i.NumDistinctUsers, &last, &checked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	i.Hostnames = splitList(hosts)
	i.IsTor = tor == 1
	if wl.Valid {
		b := wl.Int64 == 1
		i.IsWhitelisted = &b
	}
	i.LastReportedAt = fromNull(last)
	i.CheckedAt = fromUnix(checked)
	return &i, nil
}

// IPsNeedingEnrichment returns recently reported addresses whose cached info
// is missing or older than staleBefore, most recently reported first.
func (s *Store) IPsNeedingEnrichment(ctx context.Context, staleBefore, reportedSince time.Time, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT r.ip FROM reports r LEFT JOIN ip_info i ON i.ip = r.ip
		 WHERE r.status IN ('sent', 'dry_run') AND r.sent_at >= ?
		   AND (i.ip IS NULL OR i.checked_at < ?)
		 GROUP BY r.ip ORDER BY MAX(r.sent_at) DESC LIMIT ?`,
		unix(reportedSince), unix(staleBefore), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// CountChecksSince approximates how many /check calls were made since t.
func (s *Store) CountChecksSince(ctx context.Context, t time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_info WHERE checked_at >= ?`, unix(t)).Scan(&n)
	return n, err
}

// ---- quota ----

// QuotaRow is the last known rate-limit state of an endpoint.
type QuotaRow struct {
	Endpoint  string    `json:"endpoint"`
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	ResetAt   time.Time `json:"reset_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SaveQuota records rate-limit headers for endpoint.
func (s *Store) SaveQuota(ctx context.Context, endpoint string, q abuseipdb.Quota, now time.Time) error {
	var reset int64
	if !q.ResetAt.IsZero() {
		reset = unix(q.ResetAt)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_quota(endpoint, lim, remaining, reset_at, updated_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(endpoint) DO UPDATE SET lim = excluded.lim, remaining = excluded.remaining,
		   reset_at = excluded.reset_at, updated_at = excluded.updated_at`,
		endpoint, q.Limit, q.Remaining, reset, unix(now))
	return err
}

// Quotas returns the stored quota for each endpoint.
func (s *Store) Quotas(ctx context.Context) (map[string]QuotaRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT endpoint, lim, remaining, reset_at, updated_at FROM api_quota`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]QuotaRow{}
	for rows.Next() {
		var q QuotaRow
		var reset, upd int64
		if err := rows.Scan(&q.Endpoint, &q.Limit, &q.Remaining, &reset, &upd); err != nil {
			return nil, err
		}
		q.ResetAt, q.UpdatedAt = fromUnix(reset), fromUnix(upd)
		out[q.Endpoint] = q
	}
	return out, rows.Err()
}

// ---- maintenance ----

// PruneSourceEvents deletes events from source older than before. Used to
// keep high-volume sources (the firewall) for less time than the others.
func (s *Store) PruneSourceEvents(ctx context.Context, source string, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE ts < ? AND source = ?`, unix(before), source)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Prune deletes events older than eventsBefore, and finished reports and
// answered break-ins older than reportsBefore.
func (s *Store) Prune(ctx context.Context, eventsBefore, reportsBefore time.Time) (events, reports int64, err error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`, unix(eventsBefore))
	if err != nil {
		return 0, 0, err
	}
	events, _ = res.RowsAffected()
	res, err = s.db.ExecContext(ctx,
		`DELETE FROM reports WHERE status != 'pending' AND created_at < ?`, unix(reportsBefore))
	if err != nil {
		return events, 0, err
	}
	reports, _ = res.RowsAffected()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM break_ins WHERE answer != '' AND closed_at < ?`, unix(reportsBefore)); err != nil {
		return events, reports, err
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM ip_info WHERE ip NOT IN (SELECT DISTINCT ip FROM reports)`); err != nil {
		return events, reports, err
	}
	_, err = s.db.ExecContext(ctx, `PRAGMA optimize`)
	return events, reports, err
}
