package tail

import (
	"context"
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
}

func (c *collector) add(l string) { c.mu.Lock(); c.lines = append(c.lines, l); c.mu.Unlock() }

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
	go func() { _ = f.Run(ctx, c.add); close(done) }()
	return c, func() { cancel(); <-done }
}

func TestStartsAtEndAndFollows(t *testing.T) {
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

func TestFromStartAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	appendTo(t, path, "a\n")
	c, stop := start(t, &Follower{Path: path, FromStart: true})
	defer stop()
	c.waitFor(t, 1)
	// Rotate: rename, write the tail of the old file, create a new one.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, path+".1", "b\n")
	appendTo(t, path, "c\n")
	got := c.waitFor(t, 3)
	if strings.Join(got, "|") != "a|b|c" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncation(t *testing.T) {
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

func TestResumeFromSavedOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	kv := &memKV{m: map[string]string{}}
	appendTo(t, path, "")
	c, stop := start(t, &Follower{Path: path, Offsets: kv})
	time.Sleep(60 * time.Millisecond)
	appendTo(t, path, "one\n")
	c.waitFor(t, 1)
	stop() // saves the offset

	appendTo(t, path, "two\n") // written while the bot was down
	c2, stop2 := start(t, &Follower{Path: path, Offsets: kv})
	defer stop2()
	got := c2.waitFor(t, 1)
	if got[0] != "two" {
		t.Fatalf("resumed with %q", got)
	}
}

func TestLongLineCut(t *testing.T) {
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
