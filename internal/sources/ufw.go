package sources

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
)

// "[UFW BLOCK]" is the prefix UFW gives the kernel log line of a blocked
// packet (other iptables LOG rules and nftables `log prefix` write the same
// fields after their own prefix, configured in log_prefixes):
//
//	[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=85.217.140.8 DST=203.0.113.5 LEN=52 ...
//	  PROTO=TCP SPT=41368 DPT=24521 WINDOW=65535 RES=0x00 SYN URGP=0
//
// It appears in /var/log/ufw.log, kern.log, dmesg and the kernel journal,
// each with its own prefix in front. Every field is written by the kernel,
// so unlike sshd lines nothing in it is chosen by the sender.

// udpReplyPorts are high source ports of UDP replies that can arrive after
// the firewall has forgotten the request: SSDP, STUN, IPsec NAT-T, mDNS and
// Google's STUN. Anything from a port below 1024 (DNS, NTP, QUIC) is also
// treated as a reply, not a probe.
var udpReplyPorts = []int{1900, 3478, 3479, 4500, 5353, 19302}

// ParseUFWLine turns one logged, blocked packet into an event when it is a
// new inbound connection attempt: a TCP SYN without ACK, or (with
// include_udp) a UDP packet that is not a reply. Packets of connections the
// firewall no longer tracks (ACK, RST, FIN) are ignored: they are not
// attacks.
func ParseUFWLine(line string, cfg *config.UFW) (event.Event, bool) {
	rest, ok := afterPrefix(line, cfg.LogPrefixes)
	if !ok {
		return event.Event{}, false
	}
	kv := map[string]string{}
	flags := map[string]bool{}
	for _, f := range strings.Fields(rest) {
		if k, v, ok := strings.Cut(f, "="); ok {
			kv[k] = v
		} else {
			flags[f] = true
		}
	}
	// Inbound to this machine only: forwarded packets have OUT set.
	if kv["IN"] == "" || kv["OUT"] != "" {
		return event.Event{}, false
	}
	src, err := netip.ParseAddr(kv["SRC"])
	if err != nil {
		return event.Event{}, false
	}
	if dst, err := netip.ParseAddr(kv["DST"]); err == nil &&
		(dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return event.Event{}, false // LAN chatter
	}
	dpt, _ := strconv.Atoi(kv["DPT"])
	spt, _ := strconv.Atoi(kv["SPT"])
	if dpt < 1 || dpt > 65535 || slices.Contains(cfg.IgnorePorts, dpt) {
		return event.Event{}, false
	}
	proto := kv["PROTO"]
	switch proto {
	case "TCP":
		if !flags["SYN"] || flags["ACK"] || flags["RST"] || flags["FIN"] {
			return event.Event{}, false
		}
	case "UDP":
		if !cfg.IncludeUDP || spt < 1024 || slices.Contains(udpReplyPorts, spt) {
			return event.Event{}, false
		}
	default:
		return event.Event{}, false
	}
	// No Rule: blocked packets are recorded for the dashboard and never
	// lead to a report. AbuseIPDB accepts only completed TCP connections,
	// and the sender of a packet that got no answer can be forged.
	return event.Event{
		IP:     src.Unmap(),
		Source: event.SourceUFW,
		Kind:   event.KindBlocked,
		Port:   dpt,
		Detail: proto,
	}, true
}

// afterPrefix returns the part of line after the first of prefixes it
// contains.
func afterPrefix(line string, prefixes []string) (string, bool) {
	for _, p := range prefixes {
		if i := strings.Index(line, p); i >= 0 {
			return line[i+len(p):], true
		}
	}
	return "", false
}

// UFW follows UFW's log of blocked packets.
type UFW struct {
	Cfg     *config.UFW
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time
	// DecoyPorts are the honeypot's ports. A logged block on one means the
	// firewall hides the honeypot; that port's health then says so.
	DecoyPorts map[int]bool

	recent    map[ufwKey]time.Time
	lastSweep time.Time
}

type ufwKey struct {
	ip    netip.Addr
	port  int
	proto string
}

// retransmitWindow: a scanner's repeated SYN to the same port within this
// time is one attempt, not several.
const retransmitWindow = time.Minute

// maxRecent bounds the retransmit filter's memory.
const maxRecent = 100_000

// Run blocks until ctx is cancelled.
func (u *UFW) Run(ctx context.Context) error {
	u.recent = map[ufwKey]time.Time{}
	handle := func(line string, at time.Time) {
		ev, ok := ParseUFWLine(line, u.Cfg)
		if !ok {
			return
		}
		ev.Time = at
		// A line from before the start says nothing about the rules now.
		if u.DecoyPorts[ev.Port] && u.Now().Sub(at) < time.Minute {
			u.Health.Set(PortHealthName(ev.Port), false, fmt.Sprintf(
				"the firewall blocks this port, so the honeypot never sees connections: sudo ufw allow %d/tcp", ev.Port))
		}
		if u.retransmit(ev) {
			return
		}
		u.Out <- ev
		u.Health.Seen(event.SourceUFW, ev.Time, false)
	}
	if u.Cfg.Mode == "journald" {
		// Not --dmesg: it leaves out what was logged before the last reboot.
		j := &journal{Bin: u.Cfg.Journalctl, What: "UFW (kernel)", Name: event.SourceUFW,
			Health: u.Health, Offsets: u.Offsets, Logger: u.Logger, Now: u.Now, Args: []string{"_TRANSPORT=kernel"}}
		return j.Run(ctx, func(_, msg string, at time.Time) { handle(msg, at) })
	}
	f := &tail.Follower{
		Path:      u.Cfg.Path,
		FromStart: u.Cfg.FromStart,
		Offsets:   u.Offsets,
		Logger:    u.Logger,
		Now:       u.Now,
		Time:      syslogTime,
		OnState:   func(ok bool, msg string) { u.Health.Set(event.SourceUFW, ok, msg) },
	}
	f.Run(ctx, handle)
	return nil
}

// retransmit reports whether ev repeats an attempt seen within the
// retransmit window, and remembers it.
func (u *UFW) retransmit(ev event.Event) bool {
	if ev.Time.Sub(u.lastSweep) > retransmitWindow || len(u.recent) >= maxRecent {
		for k, t := range u.recent {
			if ev.Time.Sub(t) > retransmitWindow {
				delete(u.recent, k)
			}
		}
		if len(u.recent) >= maxRecent {
			clear(u.recent)
		}
		u.lastSweep = ev.Time
	}
	k := ufwKey{ev.IP, ev.Port, ev.Detail}
	if t, ok := u.recent[k]; ok && ev.Time.Sub(t) <= retransmitWindow {
		return true
	}
	u.recent[k] = ev.Time
	return false
}
