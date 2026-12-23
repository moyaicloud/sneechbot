package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/notify"
)

// verifyNotify sends a test message to every chat service that is set up, and
// helps to find the Telegram chat ID.
func verifyNotify(w io.Writer, cfgPath string) error {
	loadEnvBeside(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	n := &cfg.Notify
	services := notify.Services(n)
	if len(services) == 0 && n.TelegramToken == "" {
		return errors.New("no chat service is set up. Put SNEECHBOT_DISCORD_WEBHOOK, SNEECHBOT_TELEGRAM_TOKEN or " +
			"SNEECHBOT_NTFY_URL into sneechbot.env (with Docker: into .env, then docker compose up -d), and run this again")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ok := true
	for _, s := range services {
		m := notify.Message{Kind: notify.Test, Title: "Test message", At: time.Now(),
			Text: "It works. You will get: " + wanted(n) + "."}
		if err := s.Send(ctx, m.From(n, "/")); err != nil {
			fmt.Fprintf(w, "%-9s FAILED: %v\n", s.Name+":", err)
			ok = false
			continue
		}
		fmt.Fprintf(w, "%-9s OK, you should have a test message now\n", s.Name+":")
	}
	if n.TelegramToken != "" && n.TelegramChat == "" {
		telegramChats(ctx, w, n.TelegramToken)
		ok = false
	}
	zone, _ := time.Now().Zone()
	fmt.Fprintf(w, "messages: %s\n", wanted(n))
	fmt.Fprintf(w, "          The time is this server's: it's %s %s here now.\n", time.Now().Format("15:04"), zone)
	if !ok {
		return errors.New("not everything works yet, see above")
	}
	fmt.Fprintln(w, "Restart sneechbot if you changed its settings: only then does it use them.")
	return nil
}

// wanted lists the messages that are turned on.
func wanted(n *config.Notify) string {
	var out []string
	add := func(on bool, what string) {
		if on {
			out = append(out, what)
		}
	}
	add(n.BreakIn, "possible break-ins")
	add(n.Problems, "problems")
	add(n.NewLogin, "logins from new addresses")
	add(n.DailySummary, "a daily summary at "+n.SummaryTime)
	if len(out) == 0 {
		return "nothing, every kind of message is turned off under notify: in config.yml"
	}
	return strings.Join(out, ", ")
}

// telegramChats shows who wrote to the bot, so that the owner can find the
// ID of their own chat.
func telegramChats(ctx context.Context, w io.Writer, token string) {
	bot, chats, err := notify.TelegramChats(ctx, token)
	if err != nil {
		fmt.Fprintf(w, "Telegram: FAILED: %v\n", err)
		return
	}
	if len(chats) == 0 {
		fmt.Fprintf(w, "Telegram: the bot works. Now open https://t.me/%s, press Start, and run this again.\n", bot)
		return
	}
	fmt.Fprintf(w, "Telegram: the bot @%s works. These chats wrote to it in the last 24 hours:\n", bot)
	for _, c := range chats {
		fmt.Fprintf(w, "          %-15d %s (%s)\n", c.ID, c.Name, c.Type)
	}
	fmt.Fprintln(w, "          Pick yours and put its number into sneechbot.env as SNEECHBOT_TELEGRAM_CHAT")
	fmt.Fprintln(w, "          (with Docker: into .env, then docker compose up -d), and run this again.")
}
