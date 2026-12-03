// Package tail follows a growing log file the way `tail -F` does: it survives
// rotation (rename + new file), truncation (copytruncate) and the file not
// existing yet. It polls instead of using inotify, which is cheap at a 1s
// interval and works the same inside containers and on bind mounts.
package tail

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"
)

// MaxLine is the longest line passed on; longer lines are cut.
const MaxLine = 16 * 1024

// OffsetStore persists the read position so a restart resumes where it left
// off instead of re-reading (and re-reporting) or skipping lines.
type OffsetStore interface {
	GetKV(ctx context.Context, key string) (string, bool, error)
	SetKV(ctx context.Context, key, value string) error
}

// Follower follows one file.
type Follower struct {
	Path      string
	FromStart bool          // on first run, read the existing content instead of starting at the end
	Poll      time.Duration // default 1s
	Offsets   OffsetStore   // optional
	Logger    *slog.Logger
	// OnState is called when the follower starts or stops being able to read.
	OnState func(ok bool, msg string)
}

type position struct {
	id     fileID
	offset int64
}

// Run follows the file until ctx is cancelled, calling emit for every
// complete line (without the trailing newline).
func (f *Follower) Run(ctx context.Context, emit func(line string)) error {
	poll := f.Poll
	if poll <= 0 {
		poll = time.Second
	}
	log := f.Logger
	if log == nil {
		log = slog.Default()
	}
	state := func(ok bool, msg string) {
		if f.OnState != nil {
			f.OnState(ok, msg)
		}
	}
	key := "tail:" + f.Path

	var (
		file       *os.File
		pos        position
		saved      = position{offset: -1}
		lastSave   time.Time
		partial    []byte
		discarding bool
		firstOpen  = true
		lastErr    string
		buf        = make([]byte, 32*1024)
	)

	save := func(force bool) {
		if f.Offsets == nil || file == nil || pos == saved {
			return
		}
		if !force && time.Since(lastSave) < 5*time.Second {
			return
		}
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := f.Offsets.SetKV(sctx, key, fmt.Sprintf("%d:%d:%d", pos.id.dev, pos.id.ino, pos.offset)); err != nil {
			log.Warn("save tail offset", "path", f.Path, "err", err)
			return
		}
		saved, lastSave = pos, time.Now()
	}

	process := func(b []byte) {
		for len(b) > 0 {
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				if !discarding {
					partial = append(partial, b...)
					if len(partial) > MaxLine {
						emit(string(bytes.TrimRight(partial[:MaxLine], "\r")))
						partial, discarding = partial[:0], true
					}
				}
				return
			}
			if discarding {
				discarding = false
			} else {
				line := append(partial, b[:i]...)
				if len(line) > MaxLine {
					line = line[:MaxLine]
				}
				emit(string(bytes.TrimRight(line, "\r")))
			}
			partial = partial[:0]
			b = b[i+1:]
		}
	}

	drain := func() {
		for {
			n, err := file.Read(buf)
			if n > 0 {
				pos.offset += int64(n)
				process(buf[:n])
			}
			if err != nil || n == 0 {
				return
			}
		}
	}

	sleep := func() bool {
		t := time.NewTimer(poll)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	defer func() {
		save(true)
		if file != nil {
			file.Close()
		}
	}()

	for {
		if ctx.Err() != nil {
			return nil
		}
		if file == nil {
			fh, err := os.Open(f.Path)
			if err != nil {
				if msg := err.Error(); msg != lastErr {
					log.Warn("cannot open log file, will retry", "path", f.Path, "err", err)
					state(false, msg)
					lastErr = msg
				}
				// A file that appears later is entirely new content.
				firstOpen = false
				if !sleep() {
					return nil
				}
				continue
			}
			fi, err := fh.Stat()
			if err != nil {
				fh.Close()
				if !sleep() {
					return nil
				}
				continue
			}
			pos = position{id: idOf(fi)}
			if firstOpen {
				firstOpen = false
				switch prev, ok := f.loadOffset(ctx, key); {
				case ok && prev.id == pos.id && prev.offset <= fi.Size():
					pos.offset = prev.offset
				case !f.FromStart:
					pos.offset = fi.Size()
				}
			}
			if _, err := fh.Seek(pos.offset, io.SeekStart); err != nil {
				fh.Close()
				return err
			}
			file, partial, discarding, lastErr = fh, partial[:0], false, ""
			log.Info("following log file", "path", f.Path, "offset", pos.offset)
			state(true, "following "+f.Path)
		}

		n, err := file.Read(buf)
		if n > 0 {
			pos.offset += int64(n)
			process(buf[:n])
			continue
		}
		if err != nil && err != io.EOF {
			log.Warn("read log file", "path", f.Path, "err", err)
			state(false, err.Error())
			file.Close()
			file = nil
			if !sleep() {
				return nil
			}
			continue
		}

		save(false)
		if !sleep() {
			return nil
		}

		fi, err := os.Stat(f.Path)
		if err != nil {
			// Rotated away and the new file is not there yet: keep the old
			// handle and look again next tick.
			continue
		}
		if id := idOf(fi); id != pos.id {
			drain()
			if len(partial) > 0 && !discarding {
				emit(string(partial))
			}
			file.Close()
			file = nil
			log.Info("log file rotated", "path", f.Path)
			continue
		}
		if fi.Size() < pos.offset {
			log.Info("log file truncated", "path", f.Path)
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				return err
			}
			pos.offset, partial, discarding = 0, partial[:0], false
		}
	}
}

func (f *Follower) loadOffset(ctx context.Context, key string) (position, bool) {
	if f.Offsets == nil {
		return position{}, false
	}
	v, ok, err := f.Offsets.GetKV(ctx, key)
	if err != nil || !ok {
		return position{}, false
	}
	var p position
	if _, err := fmt.Sscanf(v, "%d:%d:%d", &p.id.dev, &p.id.ino, &p.offset); err != nil {
		return position{}, false
	}
	return p, true
}
