// Package sources turns log lines and honeypot connections into events.
package sources

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/moyaicloud/abusedbip-bot/internal/config"
	"github.com/moyaicloud/abusedbip-bot/internal/event"
	"github.com/moyaicloud/abusedbip-bot/internal/tail"
)

// sshdTag finds the sshd process tag in a syslog line, e.g. "sshd[123]:" or,
// on OpenSSH 9.8+, "sshd-session[123]:".
var sshdTag = regexp.MustCompile(`\bsshd(?:-session|-auth)?\[\d+\]:\s`)

// Each OpenSSH message is mapped to an event kind. Lines that only repeat an
// attempt already counted (for example "Failed password for invalid user",
// which always follows "Invalid user") are deliberately not matched, so one
// attempt counts once. Usernames are chosen by the attacker, so every pattern
// that has one is anchored so the IP is taken from the text sshd appends
// after it, never from inside the username.
var sshRules = []struct {
	re   *regexp.Regexp
	kind string
	// user is the submatch index of the username, or 0.
	user int
	ip   int
	why  string
}{
	{regexp.MustCompile(`^Invalid user (.*?) from (\S+)(?: port \d+)?\s*$`), event.KindInvalidUser, 1, 2, "invalid user"},
	{regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam|none) for (\S+) from (\S+) port \d+ ssh2`), event.KindAuthFail, 0, 2, "failed login"},
	{regexp.MustCompile(`^(?:Connection closed by|Disconnected from) authenticating user \S* (\S+) port \d+ \[preauth\]`), event.KindAuthFail, 0, 1, "authentication abandoned"},
	// Greedy ".*" so an attacker-chosen username containing " from X port N"
	// cannot make us blame X: sshd's own " from IP port N" is always last.
	{regexp.MustCompile(`maximum authentication attempts exceeded for .* from (\S+) port \d+ ssh2`), event.KindAuthFail, 0, 1, "too many authentication attempts"},
	{regexp.MustCompile(`^Did not receive identification string from (\S+)`), event.KindScan, 0, 1, "no SSH identification string"},
	{regexp.MustCompile(`^banner exchange: Connection from (\S+) port \d+: invalid format`), event.KindScan, 0, 1, "invalid SSH banner"},
	{regexp.MustCompile(`^Bad protocol version identification .* from (\S+)`), event.KindScan, 0, 1, "bad protocol version"},
	{regexp.MustCompile(`^Unable to negotiate with (\S+) port \d+: no matching`), event.KindScan, 0, 1, "no matching key exchange (scanner)"},
}

// ParseSSHMessage parses one sshd message (without syslog prefix).
func ParseSSHMessage(msg string, cfg *config.SSH) (event.Event, bool) {
	msg = strings.TrimSpace(msg)
	// "Failed password for invalid user ..." repeats an "Invalid user" line.
	if strings.HasPrefix(msg, "Failed ") && strings.Contains(msg, " for invalid user ") {
		return event.Event{}, false
	}
	for _, r := range sshRules {
		m := r.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		ip, err := netip.ParseAddr(m[r.ip])
		if err != nil {
			return event.Event{}, false
		}
		ev := event.Event{
			IP:     ip.Unmap(),
			Source: event.SourceSSH,
			Kind:   r.kind,
			Detail: r.why,
		}
		switch r.kind {
		case event.KindScan:
			ev.Rule, ev.Categories = event.RuleSSHScan, cfg.ScanCategories
		default:
			ev.Rule, ev.Categories = event.RuleSSHAuth, cfg.Categories
		}
		if r.user > 0 && cfg.IncludeUsernames == "invalid_only" {
			ev.Username = SanitizeText(m[r.user], 32)
		}
		return ev, true
	}
	return event.Event{}, false
}

// ParseSSHLine parses a syslog-format line (auth.log / secure).
func ParseSSHLine(line string, cfg *config.SSH) (event.Event, bool) {
	loc := sshdTag.FindStringIndex(line)
	if loc == nil {
		return event.Event{}, false
	}
	return ParseSSHMessage(line[loc[1]:], cfg)
}

// SSH watches sshd logs.
type SSH struct {
	Cfg     *config.SSH
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time
}

func (s *SSH) emit(ctx context.Context, ev event.Event) {
	ev.Time = s.Now()
	if event.Send(ctx, s.Out, ev) {
		s.Health.Seen(event.SourceSSH, ev.Time, false)
	}
}

// Run blocks until ctx is cancelled.
func (s *SSH) Run(ctx context.Context) error {
	if s.Cfg.Mode == "journald" {
		return s.runJournald(ctx)
	}
	f := &tail.Follower{
		Path:      s.Cfg.Path,
		FromStart: s.Cfg.FromStart,
		Offsets:   s.Offsets,
		Logger:    s.Logger,
		OnState:   func(ok bool, msg string) { s.Health.Set(event.SourceSSH, ok, msg) },
	}
	return f.Run(ctx, func(line string) {
		if ev, ok := ParseSSHLine(line, s.Cfg); ok {
			s.emit(ctx, ev)
		}
	})
}

// runJournald reads sshd messages from `journalctl -f`, restarting it if it
// exits.
func (s *SSH) runJournald(ctx context.Context) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := s.journalOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		msg := "journalctl exited"
		if err != nil {
			msg += ": " + err.Error()
		}
		s.Logger.Warn(msg)
		s.Health.Set(event.SourceSSH, false, msg)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
	return nil
}

func (s *SSH) journalOnce(ctx context.Context) error {
	// Matches on the same field are ORed by journalctl.
	cmd := exec.CommandContext(ctx, s.Cfg.Journalctl, "--follow", "--lines=0", "--output=cat", "--no-pager",
		"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 2048}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.Health.Set(event.SourceSSH, true, "following journald (sshd)")
	s.Logger.Info("following journald for sshd messages")
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 4096), tail.MaxLine)
	for sc.Scan() {
		if ev, ok := ParseSSHMessage(sc.Text(), s.Cfg); ok {
			s.emit(ctx, ev)
		}
	}
	err = cmd.Wait()
	if e := strings.TrimSpace(stderr.String()); e != "" && err != nil {
		return &journalError{err: err, stderr: e}
	}
	return err
}

type journalError struct {
	err    error
	stderr string
}

func (e *journalError) Error() string { return e.err.Error() + ": " + e.stderr }

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	q := p
	if len(q) > l.n {
		q = q[:l.n]
	}
	l.n -= len(q)
	_, _ = l.w.Write(q)
	return len(p), nil
}
