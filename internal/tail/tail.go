// Package tail follows a growing log file the way `tail -F` does: it survives
// rotation (rename + new file), truncation (copytruncate) and the file not
// existing yet. It saves its position, so lines written while the program was
// stopped are read at the next start, also when the file was rotated in the
// meantime. It polls instead of using inotify, which is cheap at a 1s
// interval and works the same inside containers and on bind mounts.
package tail

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"
)

const (
	// MaxLine is the longest line passed on; longer lines are cut.
	MaxLine = 16 * 1024
	// saveEvery is how often the position is saved, at most.
	saveEvery = 5 * time.Second
	// lingerPolls: after a rotation the old file is read for this many more
	// polls. The program that writes the log goes on writing to it until
	// logrotate tells it to switch.
	lingerPolls = 10
)

// Follower follows one file.
type Follower struct {
	Path      string
	FromStart bool      // on first run, read the existing content instead of starting at the end
	Since     time.Time // with FromStart: skip lines that say they were written before this
	// StopWhenGone: end when the file is deleted, instead of waiting for a
	// new one. One with a name like access.log.1 is also gone when another
	// file gets that name.
	StopWhenGone bool
	Poll         time.Duration // default 1s
	Offsets      OffsetStore   // optional
	Logger       *slog.Logger
	Now          func() time.Time // default time.Now
	// Time reads from a line when it was written. It is asked only about
	// lines that were already there when the follower started; all others
	// were written just now. Without it, those count as written now too.
	Time func(line string, now time.Time) (time.Time, bool)
	// OnState is called when the follower starts or stops being able to read.
	OnState func(ok bool, msg string)
}

// Run follows the file until ctx is cancelled, calling emit for every
// complete line (without the trailing newline) and the time it was written.
func (f *Follower) Run(ctx context.Context, emit func(line string, at time.Time)) {
	r := &reader{Follower: *f, emit: emit, buf: make([]byte, 32*1024)}
	if r.Poll <= 0 {
		r.Poll = time.Second
	}
	if r.Logger == nil {
		r.Logger = slog.Default()
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	for {
		err := r.follow(ctx)
		r.save(true)
		r.close()
		if ctx.Err() != nil || errors.Is(err, errGone) {
			return
		}
		r.Logger.Warn("read log file", "path", r.Path, "err", err)
		r.state(false, err.Error())
		if !r.sleep(ctx) {
			return
		}
	}
}

// errGone: the file does not exist, and StopWhenGone is set.
var errGone = errors.New("the file is gone")

// reader is one run of a Follower.
type reader struct {
	Follower
	emit func(line string, at time.Time)
	buf  []byte

	queue      []part // still to be read, oldest first; the last one is the current file
	file       *os.File
	id         fileID
	offset     int64  // read so far
	partial    []byte // the start of a line whose end is not written yet
	discarding bool   // skipping the rest of a line that is too long
	rotated    int    // polls since the path stopped leading to file

	late  bool      // reading lines that were there before the start
	since time.Time // skip late lines from before this
	upTo  time.Time // everything written until then was read

	saved      position
	lastSave   time.Time
	saveFailed bool
}

// part is a file to read from offset on.
type part struct {
	file   *os.File
	offset int64
}

// follow reads the file until ctx is cancelled or something fails.
func (r *reader) follow(ctx context.Context) error {
	file, missing, err := r.open(ctx)
	if err != nil {
		return err
	}
	r.late = true
	r.queue = r.resume(ctx, file, missing)
	for ctx.Err() == nil {
		if r.file == nil {
			if err := r.next(); err != nil {
				return err
			}
		}
		n, err := r.file.Read(r.buf)
		if n > 0 {
			r.offset += int64(n)
			r.lines(r.buf[:n])
			r.save(false)
			continue
		}
		if err != nil && err != io.EOF {
			return err
		}
		if len(r.queue) > 0 { // the end of a rotated file
			r.finish()
			continue
		}
		r.late, r.upTo = false, r.Now()
		r.save(false)
		if !r.sleep(ctx) {
			break
		}
		if r.replaced() {
			r.finish()
			if r.StopWhenGone && RotatedFrom(r.Path) != "" {
				return errGone
			}
			file, _, err := r.open(ctx)
			if err != nil {
				return err
			}
			r.queue = []part{{file, 0}}
		}
	}
	return ctx.Err()
}

// open opens the file at Path, waiting until that works. missing says that
// it did not exist at first.
func (r *reader) open(ctx context.Context) (file *os.File, missing bool, err error) {
	for last := ""; ; {
		file, err := os.Open(r.Path)
		if err == nil {
			return file, missing, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			if missing = true; r.StopWhenGone {
				return nil, missing, errGone
			}
		}
		if msg := err.Error(); msg != last {
			r.Logger.Warn("cannot open log file, will retry", "path", r.Path, "err", err)
			r.state(false, msg)
			last = msg
		}
		if !r.sleep(ctx) {
			return nil, missing, ctx.Err()
		}
	}
}

// next starts with the next file of the queue.
func (r *reader) next() error {
	p := r.queue[0]
	r.queue = r.queue[1:]
	r.file, r.offset, r.partial, r.discarding, r.rotated = p.file, p.offset, r.partial[:0], false, 0
	fi, err := p.file.Stat()
	if err != nil {
		return err
	}
	r.id = idOf(fi)
	if _, err := p.file.Seek(p.offset, io.SeekStart); err != nil {
		return err
	}
	// Never start in the middle of a line: the rest of one can look like a
	// line of its own, with an address that the sender chose.
	if b, err := before(p.file, p.offset); err == nil && len(b) > 0 && b[len(b)-1] != '\n' {
		r.discarding = true
	}
	if r.late && fi.Size() > p.offset {
		r.Logger.Info("reading earlier log lines", "file", p.file.Name(), "bytes", fi.Size()-p.offset)
	}
	if len(r.queue) == 0 {
		r.Logger.Info("following log file", "path", r.Path, "offset", p.offset)
		r.state(true, "following "+r.Path)
	}
	return nil
}

// finish closes a file that was read to its end.
func (r *reader) finish() {
	if len(r.partial) > 0 && !r.discarding { // nobody will complete this line
		r.line(r.partial)
		r.partial = r.partial[:0]
	}
	r.save(true)
	r.file.Close()
	r.file = nil
}

// replaced reports whether Path leads to another file by now, or to none.
// After a rotation it takes a few polls to say so.
func (r *reader) replaced() bool {
	fi, err := os.Stat(r.Path)
	if err != nil || idOf(fi) != r.id {
		if r.rotated++; r.rotated == 1 {
			r.Logger.Info("log file rotated", "path", r.Path)
		}
		return r.rotated > lingerPolls
	}
	r.rotated = 0
	if fi.Size() < r.offset {
		r.Logger.Info("log file truncated", "path", r.Path)
		_, _ = r.file.Seek(0, io.SeekStart)
		r.offset, r.partial, r.discarding = 0, r.partial[:0], false
	}
	return false
}

// lines splits what was read into lines.
func (r *reader) lines(b []byte) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if !r.discarding {
				r.partial = append(r.partial, b...)
				if len(r.partial) > MaxLine {
					r.line(r.partial)
					r.partial, r.discarding = r.partial[:0], true
				}
			}
			return
		}
		if r.discarding {
			r.discarding = false
		} else {
			r.line(append(r.partial, b[:i]...))
		}
		r.partial = r.partial[:0]
		b = b[i+1:]
	}
}

func (r *reader) line(b []byte) {
	text := string(bytes.TrimRight(b[:min(len(b), MaxLine)], "\r"))
	at := r.Now()
	if r.late && r.Time != nil {
		if t, ok := r.Time(text, at); ok && t.Before(at) {
			if t.Before(r.since.Truncate(time.Second)) { // many logs give only seconds
				return
			}
			at = t
		}
	}
	if at.After(r.upTo) {
		r.upTo = at
	}
	r.emit(text, at)
}

func (r *reader) state(ok bool, msg string) {
	if r.OnState != nil {
		r.OnState(ok, msg)
	}
}

func (r *reader) sleep(ctx context.Context) bool {
	t := time.NewTimer(r.Poll)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (r *reader) close() {
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
	for _, p := range r.queue {
		p.file.Close()
	}
	r.queue = nil
}
