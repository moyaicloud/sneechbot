package tail

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memKV struct {
	mu sync.Mutex
	m  map[string]string
}

func (k *memKV) GetKV(_ context.Context, key string) (string, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.m[key]
	return v, ok, nil
}

func (k *memKV) SetKV(_ context.Context, key, value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.m[key] = value
	return nil
}

type collector struct {
	mu    sync.Mutex
	lines []string
	times []time.Time
}

func (c *collector) add(l string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines, c.times = append(c.lines, l), append(c.times, at)
}

func (c *collector) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		if len(c.lines) >= n {
			out := append([]string(nil), c.lines...)
			c.mu.Unlock()
			return out
		}
		c.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t.Fatalf("timed out: got %d lines %q, want %d", len(c.lines), c.lines, n)
	return nil
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func start(t *testing.T, f *Follower) (*collector, func()) {
	t.Helper()
	f.Poll = 20 * time.Millisecond
	f.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	c := &collector{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx, c.add); close(done) }()
	return c, func() { cancel(); <-done }
}

func TestStartsAtEndAndFollows(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "old line\n")
	c, stop := start(t, &Follower{Path: path})
	defer stop()
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "new 1\nnew ")
	appendTo(t, path, "2\r\n")
	got := c.waitFor(t, 2)
	if strings.Join(got, "|") != "new 1|new 2" {
		t.Fatalf("got %q", got)
	}
}

// The program that writes the log goes on writing to the old file for a
// moment after the new one exists.
func TestRotationLosesNothing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "a\n")
	c, stop := start(t, &Follower{Path: path, FromStart: true})
	defer stop()
	c.waitFor(t, 1)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, path+".1", "b\n")
	appendTo(t, path, "")
	time.Sleep(60 * time.Millisecond) // the follower has seen the new file by now
	appendTo(t, path+".1", "c\n")
	appendTo(t, path, "d\n")
	got := c.waitFor(t, 4)
	if strings.Join(got, "|") != "a|b|c|d" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "")
	c, stop := start(t, &Follower{Path: path})
	defer stop()
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "first line that is long\n")
	c.waitFor(t, 1)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "x\n")
	got := c.waitFor(t, 2)
	if got[1] != "x" {
		t.Fatalf("got %q", got)
	}
}

func TestMissingFileAppearsLater(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "fail2ban.log")
	var states []bool
	var mu sync.Mutex
	c, stop := start(t, &Follower{Path: path, OnState: func(ok bool, _ string) {
		mu.Lock()
		states = append(states, ok)
		mu.Unlock()
	}})
	defer stop()
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "hello\n")
	got := c.waitFor(t, 1)
	if got[0] != "hello" {
		t.Fatalf("got %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) < 2 || states[0] || !states[len(states)-1] {
		t.Fatalf("states = %v", states)
	}
}

// clockTime reads test lines like "10:00:05 text".
func clockTime(line string, now time.Time) (time.Time, bool) {
	at, err := time.Parse(time.TimeOnly, line[:min(len(line), 8)])
	y, m, d := now.Date()
	return time.Date(y, m, d, at.Hour(), at.Minute(), at.Second(), 0, now.Location()), err == nil
}

// Whatever happens to the file while the program is stopped: every line is
// read once, in order.
func TestNothingLostWhileStopped(t *testing.T) {
	t.Parallel()
	rename := func(t *testing.T, from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	noon := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, path string)
		want   string
	}{
		{"nothing written", func(t *testing.T, path string) {}, ""},
		{"more lines", func(t *testing.T, path string) { appendTo(t, path, "12:00:01 c\n12:00:02 d\n") }, "c|d"},
		{"rotated", func(t *testing.T, path string) {
			appendTo(t, path, "12:00:01 c\n")
			rename(t, path, path+".1")
			appendTo(t, path, "12:00:02 d\n")
		}, "c|d"},
		{"rotated with a date in the name", func(t *testing.T, path string) {
			appendTo(t, path, "12:00:01 c\n")
			rename(t, path, path+"-20261203")
			appendTo(t, path, "12:00:02 d\n")
		}, "c|d"},
		{"rotated twice", func(t *testing.T, path string) {
			appendTo(t, path+".3", "09:00:00 older\n")
			appendTo(t, path, "12:00:01 c\n")
			rename(t, path, path+".2")
			appendTo(t, path+".1", "12:00:02 d\n")
			appendTo(t, path, "12:00:03 e\n")
		}, "c|d|e"},
		{"rotated, nothing written before it", func(t *testing.T, path string) {
			rename(t, path, path+".1")
			appendTo(t, path, "12:00:02 d\n")
		}, "d"},
		{"copied and truncated", func(t *testing.T, path string) {
			appendTo(t, path, "12:00:01 c\n")
			b, _ := os.ReadFile(path)
			appendTo(t, path+".1", string(b))
			_ = os.Truncate(path, 0)
			appendTo(t, path, "12:00:02 d, and more than the old file had, so that the size says nothing\n")
		}, "c|d, and more than the old file had, so that the size says nothing"},
		{"rotated twice and compressed", func(t *testing.T, path string) {
			rename(t, path, path+".2.gz")
			appendTo(t, path+".1", "12:00:02 d\n")
			appendTo(t, path, "12:00:03 e\n")
		}, "d|e"},
		// An editor writes a new file, with lines that were read before.
		{"replaced by an edited copy", func(t *testing.T, path string) {
			_ = os.Remove(path)
			appendTo(t, path, "11:59:59 b\n12:00:01 c\n")
		}, "c"},
		{"not a rotated version of this log", func(t *testing.T, path string) {
			appendTo(t, path+".example.com", "12:00:01 other\n")
			appendTo(t, path, "12:00:02 c\n")
		}, "c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "auth.log")
			kv := &memKV{m: map[string]string{}}
			now := noon
			follower := func() *Follower {
				return &Follower{Path: path, Offsets: kv, Time: clockTime, Now: func() time.Time { return now }}
			}
			appendTo(t, path, "11:00:00 before the first start\n")
			c, stop := start(t, follower())
			time.Sleep(60 * time.Millisecond)
			appendTo(t, path, "11:59:59 b\n")
			c.waitFor(t, 1)
			time.Sleep(60 * time.Millisecond)
			stop()

			tc.change(t, path)
			now = noon.Add(time.Hour)
			for i, want := range []string{tc.want, ""} { // a further start has nothing left to read
				c, stop = start(t, follower())
				time.Sleep(150 * time.Millisecond)
				stop()
				var got []string
				for j, l := range c.lines {
					at, text, _ := strings.Cut(l, " ")
					if c.times[j].Format(time.TimeOnly) != at {
						t.Errorf("%q is given the time %s", l, c.times[j])
					}
					got = append(got, text)
				}
				if strings.Join(got, "|") != want {
					t.Fatalf("start %d read %q, want %q", i+2, got, want)
				}
			}
		})
	}
}

// Lines that are there at the start have their own time; later ones were
// written just now, whatever they say. A time in the future is not believed.
func TestLineTimes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	noon := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	appendTo(t, path, "09:00:00 old\nno time\n13:00:00 future\n")
	c, stop := start(t, &Follower{Path: path, FromStart: true, Time: clockTime, Now: func() time.Time { return noon }})
	defer stop()
	c.waitFor(t, 3)
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "09:00:00 new\n")
	c.waitFor(t, 4)
	for i, want := range []string{"09:00:00", "12:00:00", "12:00:00", "12:00:00"} {
		if got := c.times[i].Format(time.TimeOnly); got != want {
			t.Errorf("%q has time %s, want %s", c.lines[i], got, want)
		}
	}
}

// A line that is only half written when the program stops is read whole
// later. One that was half written at the first start is left out: its rest
// could look like a line of its own.
func TestHalfLines(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	kv := &memKV{m: map[string]string{}}
	appendTo(t, path, "user name ")
	c, stop := start(t, &Follower{Path: path, Offsets: kv})
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "fake line\nreal ")
	time.Sleep(60 * time.Millisecond)
	stop()
	if len(c.lines) != 0 {
		t.Fatalf("got %q", c.lines)
	}
	appendTo(t, path, "line\n")
	c, stop = start(t, &Follower{Path: path, Offsets: kv})
	defer stop()
	if got := c.waitFor(t, 1); got[0] != "real line" {
		t.Fatalf("got %q", got)
	}
}

// Positions saved by older versions are "dev:inode:offset".
func TestOldPositionFormat(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "one\ntwo\n")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id := idOf(fi)
	for _, tc := range []struct {
		inode uint64
		want  string
	}{{id.ino, "two"}, {id.ino + 1, ""}} {
		kv := &memKV{m: map[string]string{"tail:" + path: fmt.Sprintf("%d:%d:4", id.dev+1, tc.inode)}}
		c, stop := start(t, &Follower{Path: path, Offsets: kv})
		time.Sleep(100 * time.Millisecond)
		stop()
		if got := strings.Join(c.lines, "|"); got != tc.want {
			t.Errorf("inode %d: read %q, want %q", tc.inode, got, tc.want)
		}
	}
}

// A file that can't be read yet is not a new one: its old lines are skipped.
func TestUnreadableAtFirst(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "log")
	path := filepath.Join(dir, "auth.log")
	appendTo(t, dir, "") // a file where the folder should be
	c, stop := start(t, &Follower{Path: path})
	defer stop()
	time.Sleep(60 * time.Millisecond)
	if err := os.Mkdir(dir+".new", 0o755); err != nil {
		t.Fatal(err)
	}
	appendTo(t, filepath.Join(dir+".new", "auth.log"), "old\n")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".new", dir); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	appendTo(t, path, "new\n")
	if got := c.waitFor(t, 1); got[0] != "new" {
		t.Fatalf("got %q", got)
	}
}

// A deleted log is let go, so that its disk space is freed.
func TestDeletedFile(t *testing.T) {
	t.Parallel()
	for _, stops := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "access.log")
		appendTo(t, path, "a\n")
		kv := &memKV{m: map[string]string{}}
		f := &Follower{Path: path, FromStart: true, Offsets: kv, StopWhenGone: stops, Poll: 20 * time.Millisecond}
		c := &collector{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { f.Run(ctx, c.add); close(done) }()
		c.waitFor(t, 1)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * f.Poll)
		fds, _ := filepath.Glob("/proc/self/fd/*")
		for _, fd := range fds {
			if to, _ := os.Readlink(fd); strings.HasPrefix(to, path) {
				t.Errorf("still open: %s", to)
			}
		}
		select {
		case <-done:
			if !stops {
				t.Error("stopped, but should wait for a new file")
			}
		default:
			if stops {
				t.Error("did not stop")
			}
			appendTo(t, path, "b\n")
			c.waitFor(t, 2)
		}
		cancel()
		<-done
	}
}

// A pattern can match access.log.1 when there is no access.log. The next
// rotation gives the name to another file, whose lines were read before.
func TestRotatedNameIsReused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "access.log.1")
	appendTo(t, path, "a\n")
	f := &Follower{Path: path, FromStart: true, StopWhenGone: true, Poll: 10 * time.Millisecond}
	c := &collector{}
	done := make(chan struct{})
	go func() { f.Run(t.Context(), c.add); close(done) }()
	c.waitFor(t, 1)
	appendTo(t, path+".new", "read before\n")
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("still following")
	}
	if len(c.lines) != 1 {
		t.Fatalf("got %q", c.lines)
	}
}

func TestRotatedFrom(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/var/log/auth.log.1":                     "/var/log/auth.log",
		"/var/log/auth.log-20261220":              "/var/log/auth.log",
		"/var/log/auth.log-20261220-1703080801":   "/var/log/auth.log",
		"/var/log/nginx/site-1.example.com.log.2": "/var/log/nginx/site-1.example.com.log",
		"/var/log/httpd/access_log.1703289600":    "/var/log/httpd/access_log",
		"/var/log/auth.log":                       "",
		"/var/log/nginx/site-1.example.com.log":   "",
		"/var/log/nginx/access.log.example.com":   "",
		"/var/log/apache2.4/access.log":           "",
		"/var/log/nginx/access.log.2.gz":          "", // see Compressed
	} {
		if got := RotatedFrom(path); got != want {
			t.Errorf("RotatedFrom(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestLongLineCut(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "")
	c, stop := start(t, &Follower{Path: path})
	defer stop()
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, strings.Repeat("z", MaxLine*3)+"\nafter\n")
	got := c.waitFor(t, 2)
	if len(got[0]) != MaxLine || got[1] != "after" {
		t.Fatalf("len=%d next=%q", len(got[0]), got[1])
	}
}
