package setup

import (
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/notify"
)

// alerts helps to set up a chat service. fresh means that the settings are
// new, so the owner can choose the time of the summary as well.
func (s *setup) alerts(ctx context.Context, n *config.Notify, fresh bool) {
	if s.yes || !fresh && !s.ask("Alerts on your phone or in Discord are off. Set them up now?", false) {
		return
	}
	s.step("Alerts")
	s.say("   sneechbot can write to you: at once after a possible break-in or when\n" +
		"   something stops working, and once a day with a summary.\n" +
		"     1  ntfy      an app for Android and iPhone, no account needed\n" +
		"     2  Telegram\n" +
		"     3  Discord")
	services := map[string]func(context.Context, *config.Notify) bool{"1": s.ntfy, "2": s.telegram, "3": s.discord}
	for s.err == nil {
		choice := s.line("Which one (1, 2 or 3; Enter for none)?")
		if choice == "" {
			s.say("   No alerts. To set them up later, run `sudo sneechbot setup` again.")
			return
		}
		connect, ok := services[choice]
		if !ok {
			continue
		}
		if fresh { // before the test message, which names the time
			s.summaryTime(n)
			fresh = false
		}
		if try := *n; connect(ctx, &try) {
			*n = try
			return
		}
	}
}

func (s *setup) ntfy(ctx context.Context, n *config.Notify) bool {
	topic := "sneechbot-" + strings.ToLower(rand.Text()[:16])
	s.say("   Install the app \"ntfy\" (Play Store or App Store), tap + and subscribe to this\n" +
		"   topic. Whoever knows its name can read your alerts, so keep it to yourself:\n\n" +
		"     " + topic + "\n")
	n.NtfyURL = "https://ntfy.sh/" + topic
	if own := s.line("Then press Enter (or type the address of a topic on your own ntfy server):"); own != "" {
		n.NtfyURL = own
		n.NtfyToken = s.secret("Access token, if that topic needs one (Enter for none; it stays invisible):")
	}
	return s.test(ctx, n, &config.Notify{NtfyURL: n.NtfyURL, NtfyToken: n.NtfyToken})
}

func (s *setup) discord(ctx context.Context, n *config.Notify) bool {
	s.say("   In Discord, open the settings of a channel that only you can read (the gear next\n" +
		"   to its name), then Integrations > Webhooks > New Webhook > Copy Webhook URL.")
	n.DiscordWebhook = s.secret("Paste the URL here (it stays invisible):")
	return n.DiscordWebhook != "" && s.test(ctx, n, &config.Notify{DiscordWebhook: n.DiscordWebhook})
}

func (s *setup) telegram(ctx context.Context, n *config.Notify) bool {
	s.say("   In Telegram, open a chat with @BotFather and send /newbot. It asks for a name,\n" +
		"   and for a username that ends in \"bot\". Then it gives you a token.")
	n.TelegramToken = s.secret("Paste the token here (it stays invisible):")
	if n.TelegramToken == "" {
		return false
	}
	if err := n.Check(); err != nil {
		s.sorry(err)
		return false
	}
	bot, chats, err := notify.TelegramChats(ctx, n.TelegramToken)
	if err != nil {
		s.sorry(err)
		return false
	}
	s.say("   OK, that's @%s. Now open https://t.me/%s and press Start.", bot, bot)
	for range 5 {
		s.line("Press Enter when you have done that.")
		if s.err != nil {
			return false
		}
		if _, chats, err = notify.TelegramChats(ctx, n.TelegramToken); err != nil {
			s.sorry(err)
			return false
		}
		if len(chats) > 0 {
			break
		}
		s.say("   Nothing has arrived yet. Write something to the bot.")
	}
	for _, c := range chats {
		if s.confirm(fmt.Sprintf("Send the messages to %s (%s chat)?", c.Name, c.Type), true) && s.err == nil {
			n.TelegramChat = fmt.Sprint(c.ID)
			return s.test(ctx, n, &config.Notify{TelegramToken: n.TelegramToken, TelegramChat: n.TelegramChat})
		}
	}
	return false
}

// test sends a message to the one service that is set up in only.
func (s *setup) test(ctx context.Context, n, only *config.Notify) bool {
	if s.err != nil {
		return false
	}
	if err := n.Check(); err != nil {
		s.sorry(err)
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, service := range notify.Services(only) {
		if err := service.Send(ctx, notify.TestMessage(n, s.sys.now())); err != nil {
			s.sorry(err)
			return false
		}
	}
	return s.confirm("You should have a test message now. Did it arrive?", true)
}

// sorry says why an answer doesn't work. The messages are written for the
// env file: they name its settings and then say how to change them there.
func (s *setup) sorry(err error) {
	why, _, _ := strings.Cut(err.Error(), ". ")
	s.say("   That didn't work: %s.", settingName.ReplaceAllString(why, "this"))
}

var settingName = regexp.MustCompile(`\bSNEECHBOT_[A-Z_]+`)

func (s *setup) summaryTime(n *config.Notify) {
	now := s.sys.now().Local()
	for s.err == nil {
		at := s.line(fmt.Sprintf("When should the daily summary come? It's %s here now. [%s]", now.Format("15:04 MST"), n.SummaryTime))
		if at == "" {
			return
		}
		if t, err := time.Parse("15:04", at); err == nil {
			n.SummaryTime = t.Format("15:04")
			return
		}
		s.say("   Please write it like 08:00 or 19:30.")
	}
}
