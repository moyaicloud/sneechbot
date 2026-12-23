package sources

import (
	"context"
	"log/slog"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/tail"
)

// f2bBan matches e.g.
//
//	2026-12-03 14:06:23,123 fail2ban.actions        [812]: NOTICE  [sshd] Ban 203.0.113.5
//
// "Restore Ban" (re-applied after a fail2ban restart) and "Unban" do not match.
var f2bBan = regexp.MustCompile(`fail2ban\.actions\s*\[\d+\]:\s*(?:NOTICE|WARNING)\s+\[([^\]]+)\]\s+Ban\s+(\S+)\s*$`)

// fail2banTime reads the time at the start of a line in fail2ban.log, which
// is in the server's time zone.
func fail2banTime(line string, now time.Time) (time.Time, bool) {
	t, err := time.ParseInLocation(time.DateTime, line[:min(len(line), len(time.DateTime))], time.Local)
	return t, err == nil
}

// ParseFail2banLine parses one fail2ban.log line.
func ParseFail2banLine(line string, cfg *config.Fail2ban) (event.Event, bool) {
	m := f2bBan.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	jail := m[1]
	if matchJail(jail, cfg.IgnoreJails) || !JailReportable(jail, cfg) {
		return event.Event{}, false
	}
	ip, err := netip.ParseAddr(m[2])
	if err != nil {
		return event.Event{}, false
	}
	return event.Event{
		IP:         ip.Unmap(),
		Source:     event.SourceFail2ban,
		Kind:       event.KindBan,
		Rule:       event.RuleFail2ban,
		Detail:     SanitizeText(jail, 64),
		Categories: JailCategories(jail, cfg),
	}, true
}

// unconnectedJails match jails whose bans do not prove a completed TCP
// connection, which is all AbuseIPDB accepts: they read a firewall's or port
// scan detector's log, or guard a service that mostly speaks UDP, where the
// sender's address can be forged.
var unconnectedJails = []string{
	"*ufw*", "*iptables*", "*nftables*", "*firewall*", "*portscan*", "*port-scan*", "*port_scan*",
	"psad*", "portsentry*", "scanlogd*",
	"named*", "bind9*", "nsd*", "asterisk*", "freeswitch*", "kamailio*", "openvpn*", "wireguard*", "counter-strike*",
}

// JailReportable reports whether a ban from jail is evidence AbuseIPDB
// accepts. Listing a jail under jails: overrides the built-in list, for
// example an asterisk that only speaks TCP.
func JailReportable(jail string, cfg *config.Fail2ban) bool {
	if !matchJail(strings.ToLower(jail), unconnectedJails) {
		return true
	}
	pat := jailEntry(jail, cfg)
	return pat != "" && strings.Trim(pat, "*") != "" // "*" says nothing about this jail
}

// JailCategories picks the categories for a jail from its entry in jails:,
// or the default.
func JailCategories(jail string, cfg *config.Fail2ban) []int {
	if pat := jailEntry(jail, cfg); pat != "" {
		return cfg.Jails[pat]
	}
	return cfg.DefaultCategories
}

// jailEntry finds the entry of jails: that applies to jail: its exact name,
// else the longest matching wildcard pattern ("nginx-*"), else "".
func jailEntry(jail string, cfg *config.Fail2ban) string {
	if _, ok := cfg.Jails[jail]; ok {
		return jail
	}
	best := ""
	for pat := range cfg.Jails {
		if ok, _ := path.Match(pat, jail); ok && len(pat) > len(best) {
			best = pat
		}
	}
	return best
}

func matchJail(jail string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, jail); ok {
			return true
		}
	}
	return false
}

// Fail2ban watches fail2ban.log for bans.
type Fail2ban struct {
	Cfg     *config.Fail2ban
	Out     chan<- event.Event
	Health  *event.Health
	Offsets tail.OffsetStore
	Logger  *slog.Logger
	Now     func() time.Time
}

// Run blocks until ctx is cancelled.
func (f *Fail2ban) Run(ctx context.Context) error {
	t := &tail.Follower{
		Path:      f.Cfg.Path,
		FromStart: f.Cfg.FromStart,
		Offsets:   f.Offsets,
		Logger:    f.Logger,
		Now:       f.Now,
		Time:      fail2banTime,
		OnState:   func(ok bool, msg string) { f.Health.Set(event.SourceFail2ban, ok, msg) },
	}
	t.Run(ctx, func(line string, at time.Time) {
		ev, ok := ParseFail2banLine(line, f.Cfg)
		if !ok {
			return
		}
		ev.Time = at
		f.Out <- ev
		f.Health.Seen(event.SourceFail2ban, ev.Time, false)
	})
	return nil
}
