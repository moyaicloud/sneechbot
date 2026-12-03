package sources

import (
	"context"
	"log/slog"
	"net/netip"
	"path"
	"regexp"
	"time"

	"github.com/moyaicloud/abusedbip-bot/internal/config"
	"github.com/moyaicloud/abusedbip-bot/internal/event"
	"github.com/moyaicloud/abusedbip-bot/internal/tail"
)

// f2bBan matches e.g.
//
//	2026-12-03 14:06:23,123 fail2ban.actions        [812]: NOTICE  [sshd] Ban 203.0.113.5
//
// "Restore Ban" (re-applied after a fail2ban restart) and "Unban" do not match.
var f2bBan = regexp.MustCompile(`fail2ban\.actions\s*\[\d+\]:\s*(?:NOTICE|WARNING)\s+\[([^\]]+)\]\s+Ban\s+(\S+)\s*$`)

// ParseFail2banLine parses one fail2ban.log line.
func ParseFail2banLine(line string, cfg *config.Fail2ban) (event.Event, bool) {
	m := f2bBan.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	jail := m[1]
	if matchJail(jail, cfg.IgnoreJails) {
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

// JailCategories picks the categories for a jail: an exact entry first, then
// the longest matching wildcard pattern ("nginx-*"), then the default.
func JailCategories(jail string, cfg *config.Fail2ban) []int {
	if c, ok := cfg.Jails[jail]; ok {
		return c
	}
	best := ""
	for pat := range cfg.Jails {
		if ok, _ := path.Match(pat, jail); ok && len(pat) > len(best) {
			best = pat
		}
	}
	if best != "" {
		return cfg.Jails[best]
	}
	return cfg.DefaultCategories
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
		OnState:   func(ok bool, msg string) { f.Health.Set(event.SourceFail2ban, ok, msg) },
	}
	return t.Run(ctx, func(line string) {
		ev, ok := ParseFail2banLine(line, f.Cfg)
		if !ok {
			return
		}
		ev.Time = f.Now()
		if event.Send(ctx, f.Out, ev) {
			f.Health.Seen(event.SourceFail2ban, ev.Time, false)
		}
	})
}
