package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
)

// journal follows the systemd journal through journalctl, which it restarts
// with growing waits if it exits. It saves the cursor of the last entry, so
// what is logged while sneechbot is stopped is read at the next start.
type journal struct {
	Bin     string   // journalctl binary
	Args    []string // which entries, e.g. "SYSLOG_IDENTIFIER=sshd"
	What    string   // what is followed, for messages, e.g. "sshd"
	Name    string   // health registry name
	Health  *event.Health
	Offsets tail.OffsetStore // optional
	Logger  *slog.Logger
	Now     func() time.Time

	cursor, savedCursor string
	lastSave            time.Time
}

// journalEntry is one entry as journalctl --output=json prints it.
type journalEntry struct {
	Cursor  string       `json:"__CURSOR"`
	Boot    string       `json:"_BOOT_ID"`
	Time    string       `json:"__REALTIME_TIMESTAMP"` // microseconds since 1970
	Program journalField `json:"SYSLOG_IDENTIFIER"`
	Message journalField `json:"MESSAGE"`
}

// journalField is the text of a field. journalctl prints a field that is not
// valid UTF-8 as a list of bytes. One over 4 KB is null, and stays empty.
type journalField string

func (f *journalField) UnmarshalJSON(b []byte) error {
	var s string
	var raw []int
	if json.Unmarshal(b, &s) != nil && json.Unmarshal(b, &raw) == nil {
		text := make([]byte, len(raw))
		for i, c := range raw {
			text[i] = byte(c)
		}
		s = string(text)
	}
	*f = journalField(s)
	return nil
}

// maxJournalEntry bounds the size of one entry as JSON; larger ones are
// skipped. sshd's take about 1 KB.
const maxJournalEntry = 1 << 20

// Run blocks until ctx is cancelled. fn gets the program that wrote the
// message, the message, and when that was.
func (j *journal) Run(ctx context.Context, fn func(program, msg string, at time.Time)) error {
	key := "journal:" + j.Name
	if j.Offsets != nil {
		if v, ok, err := j.Offsets.GetKV(ctx, key); err == nil && ok {
			j.cursor, j.savedCursor = v, v
		}
	}
	defer j.save(key)
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := j.once(ctx, func(e journalEntry) {
			at := j.Now()
			if us, err := strconv.ParseInt(e.Time, 10, 64); err == nil && time.UnixMicro(us).Before(at) {
				at = time.UnixMicro(us)
			}
			fn(string(e.Program), string(e.Message), at)
			j.cursor = e.Cursor
			if time.Since(j.lastSave) > 5*time.Second {
				j.save(key)
			}
		})
		if ctx.Err() != nil {
			return nil
		}
		msg := "journalctl exited"
		if err != nil {
			msg += ": " + err.Error()
			if j.cursor != "" && strings.Contains(err.Error(), "cursor") {
				j.cursor = "" // unusable: go on with new entries only
			}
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

func (j *journal) save(key string) {
	if j.Offsets == nil || j.cursor == j.savedCursor {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := j.Offsets.SetKV(ctx, key, j.cursor); err != nil {
		j.Logger.Warn("save journal position", "err", err)
		return
	}
	j.savedCursor, j.lastSave = j.cursor, time.Now()
}

// once reads what was logged since the last entry and then follows the
// journal, until journalctl exits.
func (j *journal) once(ctx context.Context, fn func(journalEntry)) error {
	// If something is wrong, journalctl exits at once.
	up := make(chan struct{})
	timer := time.AfterFunc(time.Second, func() {
		defer close(up)
		j.Health.Set(j.Name, true, "following journald ("+j.What+")")
		j.Logger.Info("following journald for " + j.What + " messages")
	})
	defer func() {
		if !timer.Stop() {
			<-up
		}
	}()
	// --follow shows only one boot. Unless it is told which, it takes the
	// current one, and in a container it can get that wrong: the service's
	// sandbox sees the boot ID of the host. Then it would never show anything.
	var newest journalEntry
	if err := j.read(ctx, func(e journalEntry) { newest = e }, "--lines=1"); err != nil {
		return err
	}
	if newest.Boot == "" {
		return errors.New("there is nothing in the journal that sneechbot may read")
	}
	if j.cursor != "" { // here because of what was logged before a reboot
		if err := j.read(ctx, fn, append([]string{"--after-cursor=" + j.cursor}, j.Args...)...); err != nil {
			return err
		}
	}
	from := "--after-cursor=" + j.cursor
	if !strings.Contains(j.cursor, newest.Boot) { // no such entry since the boot
		from = "--cursor=" + newest.Cursor
	}
	return j.read(ctx, fn, append([]string{"--follow", "--no-tail", "--boot=" + newest.Boot, from}, j.Args...)...)
}

// read runs journalctl and calls fn for every entry that it prints.
func (j *journal) read(ctx context.Context, fn func(journalEntry), args ...string) error {
	cmd := exec.CommandContext(ctx, j.Bin, append([]string{"--no-pager", "--output=json"}, args...)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 2048}
	if err := cmd.Start(); err != nil {
		return err
	}
	r := bufio.NewReader(stdout)
	for {
		line, err := readLine(r, maxJournalEntry)
		var e journalEntry
		if err == nil && json.Unmarshal(line, &e) == nil && e.Cursor != "" {
			fn(e)
		}
		if err != nil && !errors.Is(err, errLineTooLong) {
			break
		}
	}
	err = cmd.Wait()
	if e := strings.TrimSpace(stderr.String()); e != "" && err != nil {
		return &journalError{err: err, stderr: e}
	}
	return err
}

var errLineTooLong = errors.New("line too long")

// readLine reads up to the next newline. It skips a line longer than limit
// and returns errLineTooLong.
func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for tooLong := false; ; {
		part, err := r.ReadSlice('\n')
		if tooLong = tooLong || len(line)+len(part) > limit; tooLong {
			line = nil
		} else {
			line = append(line, part...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err == nil && tooLong:
			return nil, errLineTooLong
		default:
			return line, err
		}
	}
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
