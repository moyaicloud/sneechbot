package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
)

// Overview holds the headline numbers for the dashboard.
type Overview struct {
	ReportsToday int `json:"reports_today"`
	Reports7d    int `json:"reports_7d"`
	ReportsTotal int `json:"reports_total"`
	UniqueIPs    int `json:"unique_ips_reported"`
	Pending      int `json:"pending"`
	Failed24h    int `json:"failed_24h"`
	Skipped24h   int `json:"skipped_24h"`
	Events24h    int `json:"events_24h"`
	IPsSeen24h   int `json:"ips_seen_24h"`
	// UnreportedIPs24h counts addresses seen in the last 24 h that have no
	// queued or sent report: they stayed below every threshold.
	UnreportedIPs24h int     `json:"unreported_ips_24h"`
	AvgScore30d      float64 `json:"avg_score_30d"`
	EnrichedIPs30d   int     `json:"enriched_ips_30d"`
}

func dayStart(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Overview computes the headline numbers.
func (s *Store) Overview(ctx context.Context, now time.Time) (*Overview, error) {
	o := &Overview{}
	today := unix(dayStart(now))
	d1 := unix(now.Add(-24 * time.Hour))
	d7 := unix(now.Add(-7 * 24 * time.Hour))
	d30 := unix(now.Add(-30 * 24 * time.Hour))
	err := s.db.QueryRowContext(ctx, `SELECT
		  COALESCE(SUM(status IN ('sent','dry_run') AND sent_at >= ?), 0),
		  COALESCE(SUM(status IN ('sent','dry_run') AND sent_at >= ?), 0),
		  COALESCE(SUM(status IN ('sent','dry_run')), 0),
		  COUNT(DISTINCT CASE WHEN status IN ('sent','dry_run') THEN ip END),
		  COALESCE(SUM(status = 'pending'), 0),
		  COALESCE(SUM(status IN ('failed','expired') AND due_at >= ?), 0),
		  COALESCE(SUM(status = 'skipped' AND due_at >= ?), 0)
		FROM reports`, today, d7, d1, d1).
		Scan(&o.ReportsToday, &o.Reports7d, &o.ReportsTotal, &o.UniqueIPs, &o.Pending, &o.Failed24h, &o.Skipped24h)
	if err != nil {
		return nil, err
	}
	// Without the hint, SQLite goes through the addresses of all stored events
	// instead of reading only the last day's.
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(n), 0), COUNT(*), COALESCE(SUM(NOT EXISTS (
		  SELECT 1 FROM reports r WHERE r.ip = e.ip AND r.status IN ('pending','sent','dry_run'))), 0)
		FROM (SELECT ip, COUNT(*) AS n FROM events INDEXED BY events_ts WHERE ts >= ? GROUP BY ip) e`, d1).
		Scan(&o.Events24h, &o.IPsSeen24h, &o.UnreportedIPs24h); err != nil {
		return nil, err
	}
	var avg sql.NullFloat64
	if err := s.db.QueryRowContext(ctx,
		`SELECT AVG(i.score), COUNT(*) FROM ip_info i
		 WHERE i.ip IN (SELECT ip FROM reports WHERE status IN ('sent','dry_run') AND sent_at >= ?)`, d30).
		Scan(&avg, &o.EnrichedIPs30d); err != nil {
		return nil, err
	}
	o.AvgScore30d = avg.Float64
	return o, nil
}

// DayCount is a count for one UTC day.
type DayCount struct {
	Day   time.Time `json:"day"`
	Count int       `json:"count"`
}

// DailyReports returns reports sent per UTC day for the last days days,
// including empty days, oldest first.
func (s *Store) DailyReports(ctx context.Context, now time.Time, days int) ([]DayCount, error) {
	start := dayStart(now).AddDate(0, 0, -(days - 1))
	rows, err := s.db.QueryContext(ctx,
		`SELECT (sent_at - ?) / 86400 AS d, COUNT(*) FROM reports
		 WHERE status IN ('sent','dry_run') AND sent_at >= ? GROUP BY d`, unix(start), unix(start))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DayCount, days)
	for i := range out {
		out[i].Day = start.AddDate(0, 0, i)
	}
	for rows.Next() {
		var d int64
		var n int
		if err := rows.Scan(&d, &n); err != nil {
			return nil, err
		}
		if d >= 0 && int(d) < days {
			out[d].Count = n
		}
	}
	return out, rows.Err()
}

// HourBucket is the number of events per source in one hour.
type HourBucket struct {
	Hour     time.Time      `json:"hour"`
	BySource map[string]int `json:"by_source"`
	Total    int            `json:"total"`
}

// HourlyEvents returns events per hour and source for the last hours hours,
// oldest first.
func (s *Store) HourlyEvents(ctx context.Context, now time.Time, hours int) ([]HourBucket, error) {
	start := now.UTC().Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour)
	rows, err := s.db.QueryContext(ctx,
		`SELECT (ts - ?) / 3600 AS h, source, COUNT(*) FROM events WHERE ts >= ? GROUP BY h, source`,
		unix(start), unix(start))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HourBucket, hours)
	for i := range out {
		out[i] = HourBucket{Hour: start.Add(time.Duration(i) * time.Hour), BySource: map[string]int{}}
	}
	for rows.Next() {
		var h int64
		var src string
		var n int
		if err := rows.Scan(&h, &src, &n); err != nil {
			return nil, err
		}
		if h >= 0 && int(h) < hours {
			out[h].BySource[src] += n
			out[h].Total += n
		}
	}
	return out, rows.Err()
}

// NamedCount is a label with a count, for top-N lists.
type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func (s *Store) namedCounts(ctx context.Context, q string, args ...any) ([]NamedCount, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NamedCount
	for rows.Next() {
		var n NamedCount
		if err := rows.Scan(&n.Name, &n.Count); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TopInfo counts distinct reported IPs since t by an ip_info column
// ("country_code", "isp" or "usage_type").
func (s *Store) TopInfo(ctx context.Context, column string, since time.Time, limit int) ([]NamedCount, error) {
	switch column {
	case "country_code", "isp", "usage_type":
	default:
		return nil, nil
	}
	return s.namedCounts(ctx,
		`SELECT i.`+column+`, COUNT(*) AS n FROM ip_info i
		 WHERE i.`+column+` != '' AND i.ip IN
		   (SELECT ip FROM reports WHERE status IN ('sent','dry_run') AND sent_at >= ?)
		 GROUP BY i.`+column+` ORDER BY n DESC, i.`+column+` LIMIT ?`, unix(since), limit)
}

// The top lists. Each query has its own index (migration 7), which holds only
// the events with the same condition; without it, SQLite reads all events.
const (
	topUsernames = `SELECT username, COUNT(*) AS n FROM events WHERE username != '' AND ts >= ?
		GROUP BY username ORDER BY n DESC, username LIMIT ?`
	topPorts = `SELECT CAST(port AS TEXT), COUNT(*) AS n FROM events WHERE source = ? AND ts >= ? AND port > 0
		GROUP BY port ORDER BY n DESC LIMIT ?`
	topJails = `SELECT detail, COUNT(*) AS n FROM events WHERE source = 'fail2ban' AND ts >= ?
		GROUP BY detail ORDER BY n DESC LIMIT ?`
	webProbes = `SELECT detail FROM events WHERE source = 'web' AND kind = 'probe' AND ts >= ?
		ORDER BY ts DESC LIMIT ?`
)

// TopHoneypotPorts counts honeypot connections per port since t.
func (s *Store) TopHoneypotPorts(ctx context.Context, since time.Time, limit int) ([]NamedCount, error) {
	return s.TopPorts(ctx, "honeypot", since, limit)
}

// WebProbes returns the details of recent probes in the web server's logs,
// newest first. Their paths can't be counted by the database.
func (s *Store) WebProbes(ctx context.Context, since time.Time, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, webProbes, unix(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// TopPorts counts events from source per destination port.
func (s *Store) TopPorts(ctx context.Context, source string, since time.Time, limit int) ([]NamedCount, error) {
	return s.namedCounts(ctx, topPorts, source, unix(since), limit)
}

// TopJails counts fail2ban bans per jail since t.
func (s *Store) TopJails(ctx context.Context, since time.Time, limit int) ([]NamedCount, error) {
	return s.namedCounts(ctx, topJails, unix(since), limit)
}

// TopUsernames counts non-existent usernames tried over SSH since t.
func (s *Store) TopUsernames(ctx context.Context, since time.Time, limit int) ([]NamedCount, error) {
	return s.namedCounts(ctx, topUsernames, unix(since), limit)
}

// ReportView is a report joined with its cached enrichment.
type ReportView struct {
	Report
	Score       *int   `json:"abuse_confidence_score"`
	CountryCode string `json:"country_code"`
	ISP         string `json:"isp"`
	UsageType   string `json:"usage_type"`
	// For pending reports, filled in by the dashboard: the address's newest
	// event, and when the report will be sent if nothing more happens.
	LastEvent time.Time `json:"last_event,omitzero"`
	SendAt    time.Time `json:"send_at,omitzero"` // if nothing more happens
	SendBy    time.Time `json:"send_by,omitzero"` // at the latest (max_wait)
}

func (s *Store) reportViews(ctx context.Context, q string, args ...any) ([]ReportView, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportView
	for rows.Next() {
		var v ReportView
		var score sql.NullInt64
		var cc, isp, usage sql.NullString
		r, err := scanReport(rows, &score, &cc, &isp, &usage)
		if err != nil {
			return nil, err
		}
		v.Report = r
		if score.Valid {
			x := int(score.Int64)
			v.Score = &x
		}
		v.CountryCode, v.ISP, v.UsageType = cc.String, isp.String, usage.String
		out = append(out, v)
	}
	return out, rows.Err()
}

// RecentReports returns the newest finished reports.
func (s *Store) RecentReports(ctx context.Context, limit int) ([]ReportView, error) {
	return s.reportViews(ctx,
		`SELECT `+reportCols+`, i.score, i.country_code, i.isp, i.usage_type
		 FROM reports r LEFT JOIN ip_info i ON i.ip = r.ip
		 WHERE r.status != 'pending' ORDER BY COALESCE(r.sent_at, r.created_at) DESC, r.id DESC LIMIT ?`, limit)
}

// PendingReports returns queued reports, soonest first.
func (s *Store) PendingReports(ctx context.Context, limit int) ([]ReportView, error) {
	return s.reportViews(ctx,
		`SELECT `+reportCols+`, i.score, i.country_code, i.isp, i.usage_type
		 FROM reports r LEFT JOIN ip_info i ON i.ip = r.ip
		 WHERE r.status = 'pending' ORDER BY r.due_at, r.id LIMIT ?`, limit)
}

// IPFilter narrows the IP list.
type IPFilter struct {
	Query    string // IP prefix
	Source   string
	Category int
	Country  string
	MinScore int
	Status   string
	Limit    int
	Offset   int
}

// IPRow summarises everything known about one reported address.
type IPRow struct {
	IP          string    `json:"ip"`
	Reports     int       `json:"reports"`
	Events      int       `json:"events"`
	LastAt      time.Time `json:"last_at"`
	LastStatus  string    `json:"last_status"`
	Categories  []int     `json:"categories"`
	Sources     []string  `json:"sources"`
	Score       *int      `json:"abuse_confidence_score"`
	CountryCode string    `json:"country_code"`
	ISP         string    `json:"isp"`
	UsageType   string    `json:"usage_type"`
}

// ListIPs returns one row per reported address matching f, newest first,
// and the total number of matching addresses.
func (s *Store) ListIPs(ctx context.Context, f IPFilter) ([]IPRow, int, error) {
	var where []string
	var args []any
	if f.Query != "" {
		where = append(where, `r.ip LIKE ? ESCAPE '\'`)
		args = append(args, escapeLike(f.Query)+"%")
	}
	if f.Source != "" {
		where = append(where, `(',' || r.sources || ',') LIKE ? ESCAPE '\'`)
		args = append(args, "%,"+escapeLike(f.Source)+",%")
	}
	if f.Category > 0 {
		where = append(where, `(',' || r.categories || ',') LIKE ?`)
		args = append(args, "%,"+itoa(f.Category)+",%")
	}
	if f.Country != "" {
		where = append(where, `i.country_code = ?`)
		args = append(args, strings.ToUpper(f.Country))
	}
	if f.MinScore > 0 {
		where = append(where, `i.score >= ?`)
		args = append(args, f.MinScore)
	}
	if f.Status != "" {
		where = append(where, `r.status = ?`)
		args = append(args, f.Status)
	}
	cond := ""
	if len(where) > 0 {
		cond = "WHERE " + strings.Join(where, " AND ")
	}
	from := ` FROM reports r LEFT JOIN ip_info i ON i.ip = r.ip ` + cond

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.ip)`+from, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT r.ip, COUNT(*), MAX(COALESCE(r.sent_at, r.created_at)) AS last_at,
		   GROUP_CONCAT(r.categories, ','), GROUP_CONCAT(r.sources, ','),
		   (SELECT r2.status FROM reports r2 WHERE r2.ip = r.ip ORDER BY r2.id DESC LIMIT 1),
		   (SELECT COUNT(*) FROM events e WHERE e.ip = r.ip),
		   i.score, i.country_code, i.isp, i.usage_type`+from+
			` GROUP BY r.ip ORDER BY last_at DESC LIMIT ? OFFSET ?`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []IPRow
	for rows.Next() {
		var r IPRow
		var last int64
		var cats, srcs string
		var score sql.NullInt64
		var cc, isp, usage sql.NullString
		if err := rows.Scan(&r.IP, &r.Reports, &last, &cats, &srcs, &r.LastStatus, &r.Events,
			&score, &cc, &isp, &usage); err != nil {
			return nil, 0, err
		}
		r.LastAt = fromUnix(last)
		r.Categories = uniqueInts(cats)
		r.Sources = splitList(srcs)
		if score.Valid {
			x := int(score.Int64)
			r.Score = &x
		}
		r.CountryCode, r.ISP, r.UsageType = cc.String, isp.String, usage.String
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// Countries returns the country codes present in ip_info, for filter menus.
func (s *Store) Countries(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT country_code FROM ip_info WHERE country_code != '' ORDER BY country_code`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func itoa(i int) string { return strconv.Itoa(i) }

func uniqueInts(s string) []int { return abuseipdb.MergeCategories(abuseipdb.ParseCategories(s)) }
