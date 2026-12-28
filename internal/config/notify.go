package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	telegramToken = regexp.MustCompile(`^\d+:[\w-]{30,}$`)
	telegramChat  = regexp.MustCompile(`^(-?\d+|@\w+)$`)
	discordHook   = regexp.MustCompile(`/webhooks/\d+/[\w-]+$`)
	ntfyTopic     = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
)

// Check validates the settings on their own.
func (n *Notify) Check() error {
	var errs []error
	n.validate(func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) })
	return errors.Join(errs...)
}

// validate checks the notification settings. Its errors never contain the
// secrets themselves.
func (n *Notify) validate(add func(string, ...any)) {
	if _, err := time.Parse("15:04", n.SummaryTime); err != nil {
		add("notify.summary_time %q must be a time such as \"08:00\"", n.SummaryTime)
	}
	n.DashboardURL = strings.TrimRight(n.DashboardURL, "/")
	if n.DashboardURL != "" && webURL(n.DashboardURL) == nil {
		add("notify.dashboard_url %q must be an address such as https://sneechbot.example.com", n.DashboardURL)
	}
	if v := n.DiscordWebhook; v != "" {
		if u := webURL(v); u == nil || !discordHook.MatchString(u.Path) {
			add("SNEECHBOT_DISCORD_WEBHOOK is not a webhook URL (https://discord.com/api/webhooks/...). " +
				"In Discord: the channel's settings, Integrations, Webhooks, Copy Webhook URL")
		}
	}
	if v := n.TelegramToken; v != "" && !telegramToken.MatchString(v) {
		add("SNEECHBOT_TELEGRAM_TOKEN is not a bot token (it looks like 123456789:AAF...). @BotFather on Telegram gives you one")
	}
	if v := n.TelegramChat; v != "" && !telegramChat.MatchString(v) {
		add("SNEECHBOT_TELEGRAM_CHAT must be a number, such as 123456789, or the @name of a channel. " +
			"`sudo sneechbot verify notify` shows your chat ID")
	}
	if n.TelegramChat != "" && n.TelegramToken == "" {
		add("SNEECHBOT_TELEGRAM_CHAT is set, but SNEECHBOT_TELEGRAM_TOKEN is not")
	}
	if v := n.NtfyURL; v != "" {
		if u := webURL(v); u == nil || !ntfyTopic.MatchString(u.Path[strings.LastIndex(u.Path, "/")+1:]) {
			add("SNEECHBOT_NTFY_URL must be the address of a topic, such as https://ntfy.sh/your-topic " +
				"(a topic has only letters, digits, - and _, up to 64)")
		}
	}
	if n.NtfyToken != "" && n.NtfyURL == "" {
		add("SNEECHBOT_NTFY_TOKEN is set, but SNEECHBOT_NTFY_URL is not")
	}
}

// webURL parses an http or https URL, or returns nil.
func webURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil
	}
	return u
}
