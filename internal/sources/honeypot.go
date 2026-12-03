package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/moyaicloud/abusedbip-bot/internal/config"
	"github.com/moyaicloud/abusedbip-bot/internal/event"
)

// Honeypot listens on decoy ports nobody legitimate has a reason to connect
// to. Every connection is recorded with whatever the client sent first.
type Honeypot struct {
	Cfg    *config.Honeypot
	Out    chan<- event.Event
	Health *event.Health
	Logger *slog.Logger
	Now    func() time.Time
}

// PortHealthName is the health-registry name for one honeypot port.
func PortHealthName(port int) string { return "honeypot:" + strconv.Itoa(port) }

// Run blocks until ctx is cancelled. A port that cannot be bound is marked
// unhealthy; the other ports keep running.
func (h *Honeypot) Run(ctx context.Context) error {
	sem := make(chan struct{}, h.Cfg.MaxConns)
	var wg sync.WaitGroup
	var listeners []net.Listener
	for _, p := range h.Cfg.Ports {
		name := PortHealthName(p.Port)
		addr := net.JoinHostPort(h.Cfg.Listen, strconv.Itoa(p.Port))
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			h.Logger.Error("honeypot port unavailable", "addr", addr, "err", err)
			h.Health.Set(name, false, err.Error())
			continue
		}
		h.Logger.Info("honeypot listening", "addr", addr, "name", p.Name)
		h.Health.Set(name, true, "listening on "+addr)
		listeners = append(listeners, ln)
		wg.Add(1)
		go func(ln net.Listener, p config.HoneypotPort) {
			defer wg.Done()
			h.serve(ctx, ln, p, sem, &wg)
		}(ln, p)
	}
	<-ctx.Done()
	for _, ln := range listeners {
		ln.Close()
	}
	wg.Wait()
	return nil
}

func (h *Honeypot) serve(ctx context.Context, ln net.Listener, p config.HoneypotPort, sem chan struct{}, wg *sync.WaitGroup) {
	name := PortHealthName(p.Port)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			h.Logger.Warn("honeypot accept", "port", p.Port, "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				h.handle(ctx, conn, p, name)
			}()
		default:
			// Saturated: record the connection without talking to it.
			h.record(conn, p, name, "connection dropped (honeypot busy)")
			conn.Close()
		}
	}
}

func (h *Honeypot) handle(ctx context.Context, conn net.Conn, p config.HoneypotPort, name string) {
	defer conn.Close()
	deadline := time.Now().Add(h.Cfg.ReadTimeout.D())
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if p.Banner != "" {
		if _, err := conn.Write([]byte(p.Banner)); err != nil {
			h.record(conn, p, name, "")
			return
		}
	}
	payload := make([]byte, 0, h.Cfg.MaxPayload)
	buf := make([]byte, 256)
	prompts := p.Prompts
	for len(payload) < h.Cfg.MaxPayload {
		n, err := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if room := h.Cfg.MaxPayload - len(payload); len(chunk) > room {
				chunk = chunk[:room]
			}
			payload = append(payload, chunk...)
			if len(prompts) > 0 && bytes.ContainsAny(buf[:n], "\r\n") {
				_, _ = conn.Write([]byte(prompts[0]))
				prompts = prompts[1:]
			}
		}
		if err != nil {
			break
		}
	}
	detail := ""
	if len(payload) > 0 {
		detail = SanitizeText(string(payload), 200)
	}
	h.record(conn, p, name, detail)
}

func (h *Honeypot) record(conn net.Conn, p config.HoneypotPort, name, detail string) {
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	ev := event.Event{
		Time:       h.Now(),
		IP:         ta.AddrPort().Addr().Unmap(),
		Source:     event.SourceHoneypot,
		Kind:       event.KindConnect,
		Rule:       event.RuleHoneypot,
		Port:       p.Port,
		Detail:     detail,
		Categories: p.Categories,
	}
	sent := event.Emit(h.Out, ev)
	h.Health.Seen(name, ev.Time, !sent)
	h.Health.Seen(event.SourceHoneypot, ev.Time, !sent)
}

// PortLabel renders "2323/telnet" for a port with a name.
func PortLabel(port int, ports []config.HoneypotPort) string {
	for _, p := range ports {
		if p.Port == port && p.Name != "" {
			return fmt.Sprintf("%d/%s", port, p.Name)
		}
	}
	return strconv.Itoa(port)
}
