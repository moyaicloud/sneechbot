package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/notify"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
)

const (
	alertEvery   = 10 * time.Second
	breakInGap   = time.Minute      // between two messages about break-ins
	loginGap     = 10 * time.Minute // between two messages about other logins
	problemAfter = 5 * time.Minute  // a problem that lasts this long is worth a message
	outageAfter  = time.Hour        // the same for AbuseIPDB: nothing gets lost, so there is no hurry
	problemGap   = time.Hour        // between two messages about the same problem
	worksAfter   = time.Minute      // working this long means fixed
	settleTime   = 2 * time.Minute  // after a start, before a summary says what works
	maxListed    = 10               // entries in one message
)

// alerts tells the owner on Discord, Telegram or ntfy what needs attention.
// Messages never contain passwords, account names or the server's address.
type alerts struct {
	cfg    *config.Notify
	store  *store.Store
	health *event.Health
	abuse  func() reporter.Status
	send   func(context.Context, notify.Message)
	redact func(string) string
	log    *slog.Logger
	now    func() time.Time

	started                time.Time
	lastBreakIn, lastLogin time.Time // the last messages about break-ins and other logins
	s                      alertState
	saved                  string // s as it is in the database
	saveErr                error
}

// alertState is what the owner was told. It is kept in the database, so a
// restart repeats nothing.
type alertState struct {
	BreakIn  int64               `json:"break_in"` // ID of the newest one
	Login    int64               `json:"login"`    // likewise
	Summary  time.Time           `json:"summary"`  // when the last one was due
	Problems map[string]*problem `json:"problems,omitempty"`
}

// problem follows one thing that stopped working.
type problem struct {
	Since time.Time `json:"since,omitzero"` // broken since; zero if it works
	Works time.Time `json:"works,omitzero"` // works again since, but not long enough to be sure
	Told  time.Time `json:"told,omitzero"`  // the last message about it
	Open  bool      `json:"open,omitempty"` // the owner waits for the message that it works again
}

func (a *alerts) run(ctx context.Context) error {
	a.started = a.now()
	t := time.NewTicker(alertEvery)
	defer t.Stop()
	last := ""
	for {
		said := ""
		if err := a.check(ctx); err != nil && ctx.Err() == nil {
			said = err.Error()
		}
		if said != "" && said != last { // not every 10 seconds
			a.log.Error("alerts", "err", said)
		}
		last = said
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// check sends what is due.
func (a *alerts) check(ctx context.Context) error {
	now := a.now()
	if a.saved == "" {
		if err := a.load(ctx, now); err != nil {
			return err
		}
	}
	problems := a.problems(ctx, now)
	err := errors.Join(a.breakIns(ctx, now), a.logins(ctx, now), a.summary(ctx, now, problems))
	if b, jsonErr := json.Marshal(a.s); jsonErr != nil {
		return errors.Join(err, jsonErr)
	} else if string(b) != a.saved {
		// Also while sneechbot stops, or it would tell the same again.
		if a.saveErr = a.store.SetKV(context.WithoutCancel(ctx), "alerts", string(b)); a.saveErr == nil {
			a.saved = string(b)
		}
		err = errors.Join(err, a.saveErr)
	}
	return err
}

func (a *alerts) load(ctx context.Context, now time.Time) error {
	v, ok, err := a.store.GetKV(ctx, "alerts")
	if err != nil {
		return err
	}
	if ok {
		if err := json.Unmarshal([]byte(v), &a.s); err != nil {
			a.log.Warn("unreadable state, starting afresh", "err", err)
			ok = false
		}
	}
	if !ok {
		a.s = alertState{Summary: a.summaryDue(now)} // the first summary comes when the next one is due
	}
	if a.s.Problems == nil {
		a.s.Problems = map[string]*problem{}
	}
	return nil
}

// ---- logins ----

func (a *alerts) breakIns(ctx context.Context, now time.Time) error {
	if now.Sub(a.lastBreakIn) < breakInGap {
		return nil
	}
	list, err := a.store.OpenBreakIns(ctx, 1000)
	list = slices.DeleteFunc(list, func(b store.BreakIn) bool { return b.ID <= a.s.BreakIn })
	if err != nil || len(list) == 0 {
		return err
	}
	var lines []string
	for _, b := range list {
		a.s.BreakIn = max(a.s.BreakIn, b.ID)
		lines = append(lines, fmt.Sprintf("%s logged in %s at %s, %s.", b.IP, event.LoginVia(b.Source), clock(b.LastAt, now), b.Reason))
	}
	if !a.cfg.BreakIn {
		return nil
	}
	a.lastBreakIn = now
	title, page := "Possible break-in", "/ip/"+list[0].IP+"#break-in"
	if len(list) > 1 {
		title, page = fmt.Sprintf("Possible break-ins from %d addresses", len(list)), "/"
	}
	a.send(ctx, notify.Message{Kind: notify.Alarm, Title: title, Text: listed(lines, "\n") +
		"\nWas that you? Answer on the dashboard. If it wasn't, the dashboard says what to do now."}.From(a.cfg, page))
	return nil
}

// logins tells about addresses that never logged in before.
func (a *alerts) logins(ctx context.Context, now time.Time) error {
	if !a.cfg.NewLogin || now.Sub(a.lastLogin) < loginGap {
		return nil
	}
	list, err := a.newLogins(ctx, a.s.Login, now.Add(-24*time.Hour))
	if err != nil || len(list) == 0 {
		return err
	}
	var lines []string
	for _, l := range list {
		a.s.Login = max(a.s.Login, l.ID)
		how := "with a key"
		if l.Password {
			how = "with a password"
		}
		lines = append(lines, fmt.Sprintf("%s logged in %s %s at %s.", l.IP, event.LoginVia(l.Source), how, clock(l.FirstAt, now)))
	}
	a.lastLogin = now
	title, page := "Login from a new address", "/ip/"+list[0].IP
	if len(list) > 1 {
		title, page = fmt.Sprintf("Logins from %d new addresses", len(list)), "/"
	}
	a.send(ctx, notify.Message{Kind: notify.Login, Title: title, Text: listed(lines, "\n")}.From(a.cfg, page))
	return nil
}

// newLogins leaves out possible break-ins, which have messages of their own.
func (a *alerts) newLogins(ctx context.Context, after int64, since time.Time) ([]store.Login, error) {
	list, err := a.store.NewLogins(ctx, after, since)
	return slices.DeleteFunc(list, func(l store.Login) bool { return l.BreakIn }), err
}

// ---- problems ----

// condition says whether one thing works at the moment.
type condition struct {
	name    string
	bad     string        // what is wrong, "" if nothing is
	unknown bool          // nobody can tell
	after   time.Duration // when it is worth a message
	since   time.Time     // when the trouble began, if that is known
}

func (a *alerts) conditions() map[string]condition {
	out := map[string]condition{database: {name: "database"}}
	if store.Unavailable(a.saveErr) {
		out[database] = condition{name: "database", bad: a.saveErr.Error(), after: problemAfter}
	}
	for _, st := range a.health.Snapshot() {
		c := condition{name: partName(st.Name), after: problemAfter}
		switch {
		case st.Message == starting:
			c.unknown = true
		case !st.OK:
			c.bad = a.redact(st.Message)
		case strings.HasPrefix(st.Name, decoyPrefix) && st.Events == 0:
			c.unknown = true // it listens, but does the firewall let anyone through?
		}
		out[st.Name] = c
	}
	if c := out[database]; c.bad != "" {
		c.bad = "sneechbot can't write to it: " + c.bad + ". Maybe the disk is full. Nothing is reported meanwhile; the logs are read later."
		out[database] = c
	}

	r := a.abuse()
	key := condition{name: "AbuseIPDB API key", unknown: r.AnsweredAt.IsZero()}
	if key.since = r.KeyRejectedSince; !key.since.IsZero() {
		key.bad = "AbuseIPDB doesn't accept it, so nothing is reported. Put a valid key into sneechbot.env and restart sneechbot."
		key.unknown = false
	}
	out["api-key"] = key
	api := condition{name: "AbuseIPDB", unknown: r.AnsweredAt.IsZero(), after: outageAfter}
	if api.since = r.UnreachableSince; !api.since.IsZero() {
		api.bad = "no connection: " + a.redact(r.UnreachableWhy) + ". Reports wait and go out later."
		api.unknown = false
	}
	out["abuseipdb"] = api
	return out
}

const decoyPrefix = "honeypot:"

// partName is what messages call a source.
func partName(name string) string {
	if port, ok := strings.CutPrefix(name, decoyPrefix); ok {
		return "decoy port " + port
	}
	if name == event.SourceHoneypot || name == database {
		return sourceName(name)
	}
	return sourceName(name) + " log"
}

func sourceName(source string) string {
	switch source {
	case event.SourceSSH:
		return "SSH"
	case event.SourceHoneypot:
		return "decoy ports"
	case event.SourceUFW:
		return "firewall"
	case event.SourceWeb:
		return "web server"
	}
	return source // fail2ban, mail
}

// problems tells about what stopped working and what works again. It returns
// a line about everything that doesn't work now.
func (a *alerts) problems(ctx context.Context, now time.Time) (current []string) {
	conds := a.conditions()
	var broken, fixed, brokenNames, fixedNames []string
	for _, key := range slices.Sorted(maps.Keys(conds)) {
		c, p := conds[key], a.s.Problems[key]
		if p == nil {
			if c.bad == "" {
				continue
			}
			p = &problem{}
			a.s.Problems[key] = p
		}
		switch {
		case c.unknown: // so nothing changes
		case c.bad != "":
			if p.Works = (time.Time{}); p.Since.IsZero() {
				p.Since = now
			}
			if !c.since.IsZero() {
				p.Since = c.since
			}
			if now.Sub(p.Since) < c.after {
				break
			}
			current = append(current, c.name+": "+c.bad)
			if a.cfg.Problems && !p.Open && now.Sub(p.Told) >= problemGap {
				p.Open, p.Told = true, now
				brokenNames = append(brokenNames, c.name)
				broken = append(broken, fmt.Sprintf("%s, since %s: %s", c.name, clock(p.Since, now), c.bad))
			}
		case !p.Since.IsZero() && p.Works.IsZero():
			p.Works = now
		case now.Sub(p.Works) >= worksAfter:
			if p.Open && a.cfg.Problems {
				fixedNames = append(fixedNames, c.name)
				fixed = append(fixed, fmt.Sprintf("%s didn't work from %s to %s.", c.name, clock(p.Since, now), clock(p.Works, now)))
			}
			p.Since, p.Works, p.Open = time.Time{}, time.Time{}, false
			if now.Sub(p.Told) >= problemGap {
				delete(a.s.Problems, key)
			}
		}
	}
	if now.Sub(a.started) >= settleTime { // by now, every source has a state
		// What was turned off in the settings is no problem any more.
		maps.DeleteFunc(a.s.Problems, func(key string, _ *problem) bool { _, ok := conds[key]; return !ok })
	}

	if len(broken) > 0 {
		a.send(ctx, notify.Message{Kind: notify.Problem, Title: "Problem: " + listed(brokenNames, ", "),
			Text: listed(broken, "\n") + "\nYou get another message once it works again."}.From(a.cfg, "/"))
	}
	if len(fixed) > 0 {
		a.send(ctx, notify.Message{Kind: notify.Fixed, Title: "Works again: " + listed(fixedNames, ", "),
			Text: listed(fixed, "\n")}.From(a.cfg, "/"))
	}
	return current
}

// ---- the daily summary ----

// summaryDue returns the last time a summary was due.
func (a *alerts) summaryDue(now time.Time) time.Time {
	at, _ := time.Parse("15:04", a.cfg.SummaryTime)
	y, m, d := now.Local().Date()
	due := time.Date(y, m, d, at.Hour(), at.Minute(), 0, 0, time.Local)
	if due.After(now) {
		due = time.Date(y, m, d-1, at.Hour(), at.Minute(), 0, 0, time.Local)
	}
	return due
}

func (a *alerts) summary(ctx context.Context, now time.Time, problems []string) error {
	due, last := a.summaryDue(now), a.s.Summary
	if !a.cfg.DailySummary || last.After(now) { // the clock was wrong
		a.s.Summary = due
		return nil
	}
	if !due.After(last) || now.Sub(a.started) < settleTime {
		return nil
	}
	n, err := a.store.Summary(ctx, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	open, err := a.store.OpenBreakIns(ctx, 1000)
	if err != nil {
		return err
	}
	logins, err := a.newLogins(ctx, 0, later(last, now.Add(-7*24*time.Hour)))
	if err != nil {
		return err
	}

	var lines []string
	if len(open) > 0 {
		var ips []string
		for _, b := range open {
			ips = append(ips, b.IP)
		}
		lines = append(lines, "Possible break-in, not answered yet: "+listed(ips, ", "))
	}
	for _, p := range problems {
		lines = append(lines, "Not working: "+p)
	}
	if len(lines) == 0 {
		lines = append(lines, "Everything works.")
	}
	sent := count(n.Sent, "report sent", "reports sent")
	if a.abuse().DryRun {
		sent = count(n.DryRun, "report held back by dry run", "reports held back by dry run")
	}
	if n.Pending > 0 {
		sent += ", " + reporter.Commas(n.Pending) + " waiting"
	}
	if n.Failed > 0 {
		sent += ", " + reporter.Commas(n.Failed) + " failed"
	}
	lines = append(lines, "In the last 24 hours: "+sent+".")
	total, bySource := 0, []string{}
	for _, src := range slices.SortedFunc(maps.Keys(n.Events), func(x, y string) int {
		return cmp.Or(cmp.Compare(n.Events[y], n.Events[x]), cmp.Compare(x, y))
	}) {
		total += n.Events[src]
		bySource = append(bySource, sourceName(src)+" "+reporter.Commas(n.Events[src]))
	}
	if total > 0 {
		lines = append(lines, fmt.Sprintf("%s from %s: %s.", count(total, "event", "events"),
			count(n.IPs, "address", "addresses"), strings.Join(bySource, ", ")))
	}
	if len(logins) > 0 {
		var who []string
		for _, l := range logins {
			who = append(who, l.IP+" ("+sourceName(l.Source)+")")
		}
		lines = append(lines, "Logins from new addresses: "+listed(who, ", "))
	}
	a.s.Summary = due
	a.send(ctx, notify.Message{Kind: notify.Summary, Title: "Daily summary", Text: strings.Join(lines, "\n")}.From(a.cfg, "/"))
	return nil
}

// ---- words ----

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// clock writes t in the server's time zone, with the date unless it is today.
func clock(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.Format(time.DateOnly) == now.Format(time.DateOnly) {
		return t.Format("15:04")
	}
	return t.Format("Jan 2, 15:04")
}

// count writes a number with its noun: "1 address", "1,234 addresses".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return reporter.Commas(n) + " " + many
}

// listed joins the items, but no more than fit into a message.
func listed(items []string, sep string) string {
	if more := len(items) - maxListed; more > 0 {
		items = append(slices.Clone(items[:maxListed]), fmt.Sprintf("and %d more", more))
	}
	return strings.Join(items, sep)
}
