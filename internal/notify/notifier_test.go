package notify

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func init() { time.Local = time.UTC } // messages contain local times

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

func (k *memKV) SetKV(ctx context.Context, key, value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = map[string]string{}
	}
	k.m[key] = value
	return ctx.Err()
}

// chat is a service that writes down what arrived when.
type chat struct {
	Service
	down atomic.Bool
	log  []string // "12s: title"
}

func newChat(name string, answer func(title string) error) *chat {
	c, start := &chat{}, time.Now()
	c.Service = Service{Name: name, send: func(_ context.Context, m Message) error {
		err := answer(m.Title)
		if c.down.Load() {
			err = &Error{Msg: "no route to host"}
		}
		if err != nil {
			c.log = append(c.log, fmt.Sprintf("%v: failed", time.Since(start)))
			return err
		}
		c.log = append(c.log, fmt.Sprintf("%v: %s", time.Since(start), strings.Join(strings.Fields(m.Title+" "+m.Text), " ")))
		return nil
	}}
	return c
}

func works(string) error { return nil }

// deliver runs a notifier while do sends messages, and stops it afterwards.
func deliver(t *testing.T, kv KV, do func(n *Notifier), chats ...*chat) *Notifier {
	t.Helper()
	var services []*Service
	for _, c := range chats {
		services = append(services, &c.Service)
	}
	n := New(t.Context(), services, kv, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()
	synctest.Wait()
	do(n)
	cancel()
	<-done
	return n
}

func queueUp(t *testing.T, n *Notifier, kind Kind, titles ...string) {
	t.Helper()
	for _, title := range titles {
		n.Send(t.Context(), Message{Kind: kind, Title: title})
	}
	synctest.Wait()
}

func (c *chat) check(t *testing.T, want ...string) {
	t.Helper()
	if got := strings.Join(c.log, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("%s got:\n%s\nwant:\n%s", c.Name, got, strings.Join(want, "\n"))
	}
}

// One service that is down does not hold up the other, and gets everything
// once it works again.
func TestServiceDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newChat("a", works), newChat("b", works)
		b.down.Store(true)
		n := deliver(t, &memKV{}, func(n *Notifier) {
			queueUp(t, n, Problem, "one", "two")
			time.Sleep(5 * time.Minute)
			if st := n.Status(); !st[0].OK || st[0].Events != 2 || st[1].OK || st[1].Message != "no route to host (2 waiting)" {
				t.Errorf("status = %+v", st)
			}
			queueUp(t, n, Alarm, "three") // tried at once, in case it works by now
			b.down.Store(false)
			time.Sleep(40 * time.Minute)
		}, a, b)
		a.check(t, "0s: one", "1s: two", "5m0s: three")
		b.check(t, "0s: failed", "0s: failed", "1m0s: failed", "3m0s: failed", "5m0s: failed",
			"13m0s: one", "13m1s: two", "13m2s: three")
		if st := n.Status(); !st[1].OK || st[1].Message != "" || st[1].Events != 3 {
			t.Errorf("status = %+v", st)
		}
	})
}

func TestRestartKeepsMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kv := &memKV{}
		c := newChat("a", works)
		c.down.Store(true)
		deliver(t, kv, func(n *Notifier) {
			queueUp(t, n, Alarm, "break-in")
			queueUp(t, n, Summary, "summary")
			time.Sleep(time.Minute)
		}, c)
		time.Sleep(24 * time.Hour) // a new summary is due by now
		c = newChat("a", works)
		deliver(t, kv, func(*Notifier) { time.Sleep(time.Minute) }, c)
		c.check(t, "0s: break-in (From Jan 1, 00:00. It couldn't be delivered earlier.)")
		c = newChat("a", works)
		deliver(t, kv, func(*Notifier) { time.Sleep(time.Minute) }, c)
		c.check(t) // delivered once
	})
}

// Stopping waits a moment for a delivery that is going on, but not for a
// service that hangs.
func TestStopWhileSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for took, want := range map[time.Duration]int{2 * time.Second: 0, time.Minute: 1} {
			kv := &memKV{}
			c := &chat{Service: Service{Name: "a", send: func(ctx context.Context, _ Message) error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(took):
					return nil
				}
			}}}
			start := time.Now()
			n := deliver(t, kv, func(n *Notifier) { queueUp(t, n, Alarm, "break-in") }, c)
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("stopping took %v", d)
			}
			if left := len(New(t.Context(), []*Service{&c.Service}, kv, n.log, time.Now).queues[0].s.Waiting); left != want {
				t.Errorf("the service needs %v: %d messages left, want %d", took, left, want)
			}
		}
	})
}

func TestAnswersDecide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refuses := newChat("refuses", func(title string) error {
			if title == "one" {
				return &Error{Msg: "bad message", Refused: true}
			}
			return nil
		})
		tries := 0
		busy := newChat("busy", func(string) error {
			if tries++; tries == 1 {
				return &Error{Msg: "too many messages", Wait: 2 * time.Minute}
			}
			return nil
		})
		gone := newChat("gone", func(string) error { return &Error{Msg: "webhook deleted", Off: true} })
		n := deliver(t, &memKV{}, func(n *Notifier) {
			queueUp(t, n, Problem, "one", "two")
			time.Sleep(time.Minute)
			queueUp(t, n, Problem, "three")
			time.Sleep(time.Hour)
		}, refuses, busy, gone)
		refuses.check(t, "0s: failed", "1s: two", "1m0s: three")
		busy.check(t, "0s: failed", "2m0s: one", "2m1s: two", "2m2s: three")
		gone.check(t, "0s: failed")
		if st := n.Status(); st[2].OK || st[2].Message != "webhook deleted" {
			t.Errorf("status = %+v", st)
		}
	})
}

func TestTooManyWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newChat("a", works)
		c.down.Store(true)
		deliver(t, &memKV{}, func(n *Notifier) {
			queueUp(t, n, Alarm, "break-in")
			for i := range 2 * maxWaiting {
				queueUp(t, n, Problem, fmt.Sprint("problem ", i))
			}
			c.down.Store(false)
			time.Sleep(time.Hour)
		}, c)
		c.log = slices.DeleteFunc(c.log, func(s string) bool { return strings.HasSuffix(s, "failed") })
		if len(c.log) != maxWaiting || !strings.Contains(c.log[0], ": break-in") || !strings.Contains(c.log[1], ": problem 51") {
			t.Errorf("%d messages: %q ...", len(c.log), c.log[:min(2, len(c.log))])
		}
	})
}
