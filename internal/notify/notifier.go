package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

const (
	maxWaiting = 50                 // messages kept for a service that is down
	maxAge     = 7 * 24 * time.Hour // older ones are not worth sending any more
	summaryAge = 24 * time.Hour     // there is a new summary by then
	lateAfter  = 15 * time.Minute   // later than this, the message says when it is from
	retryMin   = 30 * time.Second
	retryMax   = 10 * time.Minute
	gap        = time.Second // Telegram allows one message a second per chat
)

// KV keeps the messages that were not delivered yet.
type KV interface {
	GetKV(ctx context.Context, key string) (string, bool, error)
	SetKV(ctx context.Context, key, value string) error
}

// Notifier delivers messages to every service. Each has its own queue, which
// is kept in the database: a service that is slow or down holds up nothing,
// and a restart loses nothing.
type Notifier struct {
	kv     KV
	log    *slog.Logger
	now    func() time.Time
	queues []*queue
}

type queue struct {
	svc  *Service
	wake chan struct{}

	mu   sync.Mutex
	s    saved
	err  string // why the last try failed
	off  bool
	sent uint64
}

type saved struct {
	Waiting []Message `json:"waiting,omitempty"`
	Last    time.Time `json:"last,omitzero"` // the last delivery
}

// New returns a Notifier with the messages that were still waiting when
// sneechbot last stopped.
func New(ctx context.Context, services []*Service, kv KV, log *slog.Logger, now func() time.Time) *Notifier {
	n := &Notifier{kv: kv, log: log, now: now}
	for _, svc := range services {
		q := &queue{svc: svc, wake: make(chan struct{}, 1)}
		v, _, err := kv.GetKV(ctx, q.key())
		if err == nil && v != "" {
			err = json.Unmarshal([]byte(v), &q.s)
		}
		if err != nil {
			log.Error("read waiting messages", "service", svc.Name, "err", err)
		}
		n.queues = append(n.queues, q)
	}
	return n
}

func (q *queue) key() string { return "notify:" + q.svc.Name }

// Send queues m for every service and returns at once.
func (n *Notifier) Send(ctx context.Context, m Message) {
	ctx = context.WithoutCancel(ctx) // still saved while sneechbot stops
	if m.At.IsZero() {
		m.At = n.now()
	}
	for _, q := range n.queues {
		q.mu.Lock()
		if !q.off {
			if len(q.s.Waiting) >= maxWaiting {
				// Rather lose the oldest message that is not about a break-in.
				i := max(slices.IndexFunc(q.s.Waiting, func(m Message) bool { return m.Kind != Alarm }), 0)
				q.s.Waiting = slices.Delete(q.s.Waiting, i, i+1)
			}
			q.s.Waiting = append(q.s.Waiting, m)
			n.save(ctx, q)
		}
		q.mu.Unlock()
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
}

// save writes q to the database; q is locked.
func (n *Notifier) save(ctx context.Context, q *queue) {
	b, err := json.Marshal(&q.s)
	if err == nil {
		err = n.kv.SetKV(ctx, q.key(), string(b))
	}
	if err != nil {
		n.log.Error("save waiting messages", "service", q.svc.Name, "err", err)
	}
}

// Run delivers messages until ctx is cancelled.
func (n *Notifier) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, q := range n.queues {
		wg.Go(func() { n.deliver(ctx, q) })
	}
	wg.Wait()
}

func (n *Notifier) deliver(ctx context.Context, q *queue) {
	for fails := 0; ; {
		m, ok := q.next(n.now())
		if !ok {
			fails = 0
			select {
			case <-ctx.Done():
				return
			case <-q.wake:
				continue
			}
		}
		err := send(ctx, q.svc, m.dated(n.now()))
		if err != nil && ctx.Err() != nil {
			return // still waiting in the database
		}
		wait, wake := gap, chan struct{}(nil)
		if e, _ := err.(*Error); e != nil {
			n.log.Warn("message not delivered", "service", q.svc.Name, "title", m.Title, "err", e.Msg)
			if !e.Refused { // or else the next one may still be fine
				fails++
				wait = max(e.Wait, min(retryMin<<min(fails-1, 10), retryMax))
				if e.Wait == 0 {
					wake = q.wake // something new may be urgent: try again at once
				}
			}
		} else {
			fails = 0
		}
		n.done(context.WithoutCancel(ctx), q, m, err)
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(wait):
		}
	}
}

// send gives a request a few more seconds after ctx is cancelled. If it was cut
// off, nobody would know whether the message arrived, and it would come twice.
func send(ctx context.Context, svc *Service, m Message) error {
	reqCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-reqCtx.Done():
		case <-time.After(3 * time.Second):
			cancel()
		}
	})
	defer stop()
	return svc.Send(reqCtx, m)
}

// next returns the oldest message that is still worth sending.
func (q *queue) next(now time.Time) (Message, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.s.Waiting = slices.DeleteFunc(q.s.Waiting, func(m Message) bool {
		age := now.Sub(m.At)
		return age > maxAge || (m.Kind == Summary && age > summaryAge)
	})
	if q.off || len(q.s.Waiting) == 0 {
		return Message{}, false
	}
	return q.s.Waiting[0], true
}

// done records how sending m went.
func (n *Notifier) done(ctx context.Context, q *queue, m Message, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	remove := true
	if e, _ := err.(*Error); e != nil {
		q.err, q.off = e.Msg, e.Off
		if e.Off {
			q.s.Waiting = nil
		}
		remove = e.Refused
	} else {
		q.err, q.s.Last = "", n.now()
		q.sent++
	}
	if i := slices.Index(q.s.Waiting, m); remove && i >= 0 {
		q.s.Waiting = slices.Delete(q.s.Waiting, i, i+1)
	}
	n.save(ctx, q)
}

// dated adds when the message is from, if it is late.
func (m Message) dated(now time.Time) Message {
	if now.Sub(m.At) > lateAfter {
		m.Text += "\n(From " + m.At.Local().Format("Jan 2, 15:04") + ". It couldn't be delivered earlier.)"
	}
	return m
}

// Status describes each service for the dashboard.
func (n *Notifier) Status() []event.Status {
	var out []event.Status
	for _, q := range n.queues {
		q.mu.Lock()
		st := event.Status{Name: q.svc.Name, OK: q.err == "", Message: q.err, LastEvent: q.s.Last, Events: q.sent}
		if w := len(q.s.Waiting); w > 0 && q.err != "" {
			st.Message += fmt.Sprintf(" (%d waiting)", w)
		}
		q.mu.Unlock()
		out = append(out, st)
	}
	return out
}
