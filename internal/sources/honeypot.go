package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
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
			h.record(conn, p, name, event.KindConnect, "connection dropped (honeypot busy)")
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
			h.record(conn, p, name, event.KindConnect, "")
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
	h.record(conn, p, name, ClassifyPayload(p, payload), detail)
}

func (h *Honeypot) record(conn net.Conn, p config.HoneypotPort, name, kind, detail string) {
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	ev := event.Event{
		Time:       h.Now(),
		IP:         ta.AddrPort().Addr().Unmap(),
		Source:     event.SourceHoneypot,
		Kind:       kind,
		Rule:       event.RuleHoneypot,
		Port:       p.Port,
		Detail:     detail,
		Categories: HoneypotCategories(p, kind),
	}
	sent := event.Emit(h.Out, ev)
	// A connection got through, so the port is reachable (again): clear a
	// "firewall blocks this port" warning from the firewall source.
	h.Health.Set(name, true, "listening; connections arrive")
	h.Health.Seen(name, ev.Time, !sent)
	h.Health.Seen(event.SourceHoneypot, ev.Time, !sent)
}

// loginName is what a username typed at a login prompt looks like. Probes
// for other protocols (an HTTP request line, a TLS handshake, Redis
// commands) do not match, so they are not mistaken for login attempts.
var loginName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// ClassifyPayload says what a honeypot client did: nothing (connect), sent
// something (probe), or, on a port with login prompts, typed a username
// and then a password line (login_attempt). The password may be empty:
// IoT bots try blank passwords too.
func ClassifyPayload(p config.HoneypotPort, payload []byte) string {
	if len(payload) == 0 {
		return event.KindConnect
	}
	if len(p.Prompts) == 0 {
		return event.KindProbe
	}
	text := string(stripTelnet(payload))
	text = strings.NewReplacer("\r\n", "\n", "\r\x00", "\n", "\r", "\n").Replace(text)
	lines := strings.Split(text, "\n")
	lines = lines[:len(lines)-1] // the last piece was not terminated
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if loginName.MatchString(l) && !strings.HasPrefix(l, "SSH-") && i+1 < len(lines) {
			return event.KindLogin
		}
		break
	}
	return event.KindProbe
}

// stripTelnet removes telnet option negotiation (IAC sequences), which
// real telnet clients send before any typed text.
func stripTelnet(b []byte) []byte {
	const (
		iac  = 0xff
		sb   = 0xfa
		se   = 0xf0
		will = 0xfb
	)
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != iac {
			out = append(out, b[i])
			continue
		}
		if i+1 >= len(b) {
			break
		}
		switch c := b[i+1]; {
		case c == iac: // escaped 0xff data byte
			out = append(out, iac)
			i++
		case c == sb: // subnegotiation until IAC SE
			j := i + 2
			for j+1 < len(b) && (b[j] != iac || b[j+1] != se) {
				j++
			}
			i = j + 1
		case c >= will: // WILL, WONT, DO, DONT + option
			i += 2
		default: // two-byte command
			i++
		}
	}
	return out
}

// loginCategories are added when a client types a login at a decoy prompt.
var loginCategories = []int{18} // Brute-Force

// HoneypotCategories returns the categories for an event of kind on port p:
// the port's own, plus Brute-Force for a login attempt.
func HoneypotCategories(p config.HoneypotPort, kind string) []int {
	if kind == event.KindLogin {
		return abuseipdb.MergeCategories(p.Categories, loginCategories)
	}
	return p.Categories
}

// HoneypotPortConfig finds the configuration of port, if it is a decoy.
func HoneypotPortConfig(port int, ports []config.HoneypotPort) (config.HoneypotPort, bool) {
	for _, p := range ports {
		if p.Port == port {
			return p, true
		}
	}
	return config.HoneypotPort{}, false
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
