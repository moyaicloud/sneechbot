package config

import (
	"strings"
	"testing"
)

// The setup checks an answer before it asks the next question.
func TestCheckNotify(t *testing.T) {
	n := Default().Notify
	if err := n.Check(); err != nil {
		t.Errorf("defaults: %v", err)
	}
	n.TelegramToken = "s3cr3t"
	if err := n.Check(); err == nil || !strings.HasPrefix(err.Error(), "SNEECHBOT_TELEGRAM_TOKEN is not a bot token") {
		t.Errorf("wrong token: %v", err)
	}
}

func TestNotifySettings(t *testing.T) {
	const discord = "https://discord.com/api/webhooks/123456789012345678/s3cr3t-Webhook_Token"
	const telegram = "123456789:AAFs3cr3tTelegramTokenTelegramToken"
	for name, c := range map[string]struct {
		env  map[string]string
		yaml string
		want string // "" = valid
	}{
		"nothing set":        {},
		"all set":            {env: map[string]string{"DISCORD_WEBHOOK": discord, "TELEGRAM_TOKEN": telegram, "TELEGRAM_CHAT": "-1001234567890", "NTFY_URL": "https://ntfy.sh/s3cr3t-topic", "NTFY_TOKEN": "tk_s3cr3t"}},
		"spaces around it":   {env: map[string]string{"DISCORD_WEBHOOK": " " + discord + " \n"}},
		"webhook of a forum": {env: map[string]string{"DISCORD_WEBHOOK": discord + "?thread_id=1"}},
		"channel by name":    {env: map[string]string{"TELEGRAM_TOKEN": telegram, "TELEGRAM_CHAT": "@my_channel"}},
		"own ntfy server":    {env: map[string]string{"NTFY_URL": "http://user:s3cr3t@10.0.0.5:8090/alerts"}},
		"no chat yet":        {env: map[string]string{"TELEGRAM_TOKEN": telegram}},
		"channel link":       {env: map[string]string{"DISCORD_WEBHOOK": "https://discord.com/channels/1/s3cr3t"}, want: "SNEECHBOT_DISCORD_WEBHOOK is not a webhook URL"},
		"webhook, no scheme": {env: map[string]string{"DISCORD_WEBHOOK": "discord.com/api/webhooks/1/s3cr3t"}, want: "SNEECHBOT_DISCORD_WEBHOOK"},
		"broken URL":         {env: map[string]string{"DISCORD_WEBHOOK": "https://discord.com/api/webhooks/1/s3cr3t%zz"}, want: "SNEECHBOT_DISCORD_WEBHOOK"},
		"half a token":       {env: map[string]string{"TELEGRAM_TOKEN": "AAFs3cr3t"}, want: "SNEECHBOT_TELEGRAM_TOKEN is not a bot token"},
		"chat is a name":     {env: map[string]string{"TELEGRAM_TOKEN": telegram, "TELEGRAM_CHAT": "Me and s3cr3t"}, want: "SNEECHBOT_TELEGRAM_CHAT must be a number"},
		"chat, no token":     {env: map[string]string{"TELEGRAM_CHAT": "1"}, want: "SNEECHBOT_TELEGRAM_TOKEN is not"},
		"ntfy without topic": {env: map[string]string{"NTFY_URL": "https://ntfy.sh/"}, want: "SNEECHBOT_NTFY_URL must be the address of a topic"},
		"ntfy: bad topic":    {env: map[string]string{"NTFY_URL": "https://ntfy.sh/s3cr3t topic"}, want: "SNEECHBOT_NTFY_URL"},
		"ntfy token only":    {env: map[string]string{"NTFY_TOKEN": "tk_s3cr3t"}, want: "SNEECHBOT_NTFY_URL is not"},

		"time without quotes": {yaml: "summary_time: 08:00"},
		"short time":          {yaml: "summary_time: 7:05"},
		"late time":           {yaml: "summary_time: 23:59"},
		"no such time":        {yaml: "summary_time: 24:30", want: "notify.summary_time"},
		"time in words":       {yaml: "summary_time: 8am", want: "notify.summary_time"},
		"dashboard":           {yaml: "dashboard_url: https://bot.example.com/"},
		"dashboard, no https": {yaml: "dashboard_url: bot.example.com", want: "notify.dashboard_url"},
		"secret in the file":  {yaml: "discord_webhook: https://discord.com/api/webhooks/1/x", want: "field discord_webhook not found"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"DISCORD_WEBHOOK", "TELEGRAM_TOKEN", "TELEGRAM_CHAT", "NTFY_URL", "NTFY_TOKEN"} {
				t.Setenv("SNEECHBOT_"+k, c.env[k])
			}
			cfg, err := Load(write(t, "abuseipdb: {dry_run: true}\nnotify: {"+c.yaml+"}\n"))
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want == "" && c.yaml == "" && cfg.Notify.SummaryTime != "08:00":
				t.Errorf("defaults are gone: %+v", cfg.Notify)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("error = %v, want %q", err, c.want)
			case err != nil && strings.Contains(err.Error(), "s3cr3t"):
				t.Errorf("the error contains the secret: %v", err)
			}
			if name == "no chat yet" && !strings.Contains(strings.Join(cfg.Notes(), " "), "SNEECHBOT_TELEGRAM_CHAT") {
				t.Errorf("notes = %q", cfg.Notes())
			}
		})
	}
}
