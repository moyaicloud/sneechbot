package sources

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"github.com/moyaicloud/abusedbip-bot/internal/event"
	"github.com/moyaicloud/abusedbip-bot/internal/tail"
)

// journal follows `journalctl --follow` output line by line, restarting
// journalctl with backoff if it exits.
type journal struct {
	Bin    string   // journalctl binary
	Args   []string // filter arguments, after --follow --lines=0 --output=cat
	What   string   // what is followed, for messages, e.g. "sshd"
	Name   string   // health registry name
	Health *event.Health
	Logger *slog.Logger
}

// Run blocks until ctx is cancelled.
func (j *journal) Run(ctx context.Context, fn func(line string)) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := j.once(ctx, fn)
		if ctx.Err() != nil {
			return nil
		}
		msg := "journalctl exited"
		if err != nil {
			msg += ": " + err.Error()
		}
		j.Logger.Warn(msg)
		j.Health.Set(j.Name, false, msg)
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

func (j *journal) once(ctx context.Context, fn func(string)) error {
	args := append([]string{"--follow", "--lines=0", "--output=cat", "--no-pager"}, j.Args...)
	cmd := exec.CommandContext(ctx, j.Bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 2048}
	if err := cmd.Start(); err != nil {
		return err
	}
	j.Health.Set(j.Name, true, "following journald ("+j.What+")")
	j.Logger.Info("following journald for " + j.What + " messages")
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 4096), tail.MaxLine)
	for sc.Scan() {
		fn(sc.Text())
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
