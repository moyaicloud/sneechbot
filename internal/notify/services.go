package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ---- Discord: https://docs.discord.com/developers/resources/webhook ----

// markdown puts a backslash before the characters that Discord would read as
// formatting, such as the * in /var/log/nginx/*access.log.
var markdown = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `_`, `\_`, `~`, `\~`, "`", "\\`",
	`|`, `\|`, `>`, `\>`, `#`, `\#`, `[`, `\[`, `<`, `\<`, `@`, `\@`)

func discord(webhook string) *Service {
	u, err := url.Parse(webhook)
	if err != nil {
		return broken("Discord", "SNEECHBOT_DISCORD_WEBHOOK")
	}
	q := u.Query()
	q.Set("wait", "true") // otherwise a message that was not saved gives no error
	u.RawQuery = q.Encode()
	to := u.String()
	send := func(ctx context.Context, m Message) error {
		link := ""
		if m.Link != "" {
			link = "\n<" + m.Link + ">"
		}
		text := "**" + markdown.Replace(m.heading()) + "**\n" + markdown.Replace(m.Text)
		a, err := post(ctx, to, map[string]string{
			// Discord wants this format, and may block other clients.
			"User-Agent": "DiscordBot (https://github.com/moyaicloud/sneechbot, 1)",
		}, map[string]any{
			"content":          cut(text, 2000-len(link)) + link,
			"allowed_mentions": map[string]any{"parse": []string{}}, // the text can't notify anyone else
			"flags":            4,                                   // no previews of links
		})
		if err != nil {
			return err
		}
		var said struct {
			Message    string  `json:"message"`
			RetryAfter float64 `json:"retry_after"`
		}
		_ = json.Unmarshal(a.body, &said)
		switch a.status {
		case http.StatusOK, http.StatusNoContent:
			return nil
		case http.StatusUnauthorized, http.StatusNotFound:
			// Discord blocks servers that go on using a deleted webhook.
			return &Error{Msg: "Discord doesn't know the webhook: it was deleted, or its URL is incomplete. " +
				"Put the right URL into SNEECHBOT_DISCORD_WEBHOOK and restart sneechbot", Off: true}
		case http.StatusTooManyRequests:
			wait := time.Duration(said.RetryAfter * float64(time.Second))
			return &Error{Msg: "Discord asks to wait: too many messages", Wait: max(wait, seconds(a.header.Get("Retry-After")))}
		}
		return a.refusal("Discord", said.Message)
	}
	return &Service{Name: "Discord", secrets: []string{path.Base(u.Path)}, send: send}
}

func seconds(s string) time.Duration {
	f, _ := strconv.ParseFloat(s, 64)
	return time.Duration(f * float64(time.Second))
}

// broken is a service whose settings can't be used. The config check finds
// this first.
func broken(name, setting string) *Service {
	return &Service{Name: name, send: func(context.Context, Message) error {
		return &Error{Msg: setting + " is not a valid address", Off: true}
	}}
}

// ---- Telegram: https://core.telegram.org/bots/api ----

var telegramAPI = "https://api.telegram.org/bot" // tests change it

func telegram(token, chat string) *Service {
	var id any = chat // "@channel"
	if n, err := strconv.ParseInt(chat, 10, 64); err == nil {
		id = n
	}
	send := func(ctx context.Context, m Message) error {
		for moved := false; ; moved = true {
			newID, err := callTelegram(ctx, token, "sendMessage", map[string]any{
				"chat_id":              id,
				"text":                 cut(m.text(), 4096),
				"link_preview_options": map[string]any{"is_disabled": true},
			}, nil)
			if err == nil || newID == 0 || moved {
				return err
			}
			id = newID // the group became a "supergroup", which has another ID
		}
	}
	return &Service{Name: "Telegram", secrets: telegramSecrets(token), send: send}
}

func telegramSecrets(token string) []string {
	_, secret, _ := strings.Cut(token, ":")
	return []string{token, secret}
}

// callTelegram calls a method of the Bot API and decodes the result into out.
// newID is the ID of the chat's successor, if Telegram names one.
func callTelegram(ctx context.Context, token, method string, params, out any) (newID int64, err error) {
	a, err := post(ctx, telegramAPI+token+"/"+method, nil, params)
	if err != nil {
		return 0, err
	}
	var said struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
		Parameters  struct {
			RetryAfter int   `json:"retry_after"`
			NewID      int64 `json:"migrate_to_chat_id"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(a.body, &said); err != nil {
		return 0, a.refusal("Telegram", "")
	}
	if said.OK {
		if out == nil {
			return 0, nil
		}
		return 0, json.Unmarshal(said.Result, out)
	}
	switch why := strings.ToLower(said.Description); {
	case a.status == http.StatusUnauthorized || a.status == http.StatusNotFound:
		return 0, &Error{Msg: "Telegram doesn't know the bot token. Copy it again from @BotFather into SNEECHBOT_TELEGRAM_TOKEN and restart sneechbot", Off: true}
	case a.status == http.StatusTooManyRequests:
		return 0, &Error{Msg: "Telegram asks to wait: too many messages", Wait: time.Duration(said.Parameters.RetryAfter) * time.Second}
	case strings.Contains(why, "chat not found") || a.status == http.StatusForbidden:
		return 0, &Error{Msg: "Telegram: " + said.Description + ". Open your bot in Telegram and press Start, or add it to the group. " +
			"`sudo sneechbot verify notify` helps to find the right chat ID"}
	}
	return said.Parameters.NewID, a.refusal("Telegram", said.Description)
}

// Chat is a Telegram chat that wrote to the bot.
type Chat struct {
	ID   int64
	Name string // chosen by whoever wrote: made safe to print
	Type string // "private", "group", "supergroup" or "channel"
}

// TelegramChats returns the bot's name and the chats it heard from within
// the last 24 hours, so that the owner can pick theirs.
func TelegramChats(ctx context.Context, token string) (bot string, chats []Chat, err error) {
	var me struct {
		Username string `json:"username"`
	}
	var updates []map[string]json.RawMessage
	_, err = callTelegram(ctx, token, "getMe", struct{}{}, &me)
	if err == nil {
		// Without an offset, nothing is marked as read.
		_, err = callTelegram(ctx, token, "getUpdates", map[string]any{"limit": 100}, &updates)
	}
	if err != nil {
		return me.Username, nil, readable(err, telegramSecrets(token)...)
	}
	seen := map[int64]bool{}
	for _, u := range updates {
		for _, part := range u { // "message", "channel_post", "my_chat_member" ...
			var p struct {
				Chat struct {
					ID    int64  `json:"id"`
					Type  string `json:"type"`
					Title string `json:"title"`
					First string `json:"first_name"`
					Last  string `json:"last_name"`
					User  string `json:"username"`
				} `json:"chat"`
			}
			if json.Unmarshal(part, &p) != nil || p.Chat.ID == 0 || seen[p.Chat.ID] {
				continue
			}
			seen[p.Chat.ID] = true
			name := strings.TrimSpace(p.Chat.Title + " " + p.Chat.First + " " + p.Chat.Last)
			if p.Chat.User != "" {
				name += " (@" + p.Chat.User + ")"
			}
			chats = append(chats, Chat{ID: p.Chat.ID, Name: cut(printable(name), 80), Type: printable(p.Chat.Type)})
		}
	}
	return me.Username, chats, nil
}

// printable drops control characters, which could change what the terminal
// shows.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// ---- ntfy: https://docs.ntfy.sh/publish/#publish-as-json ----

func ntfy(topicURL, token string) *Service {
	u, err := url.Parse(topicURL)
	if err != nil {
		return broken("ntfy", "SNEECHBOT_NTFY_URL")
	}
	slash := strings.LastIndex(u.Path, "/")
	topic := u.Path[slash+1:]
	u.Path = u.Path[:slash+1] // JSON goes to the server, not to the topic
	to, header := u.String(), map[string]string{}
	if token != "" {
		header["Authorization"] = "Bearer " + token
	}
	send := func(ctx context.Context, m Message) error {
		look := looks[m.Kind]
		msg := map[string]any{"topic": topic, "title": m.Title, "message": cut(m.Text, 4096),
			"tags": []string{look.tag}, "priority": look.priority}
		if m.Link != "" {
			msg["click"] = m.Link
		}
		a, err := post(ctx, to, header, msg)
		if err != nil {
			return err
		}
		var said struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(a.body, &said)
		switch {
		case a.status == http.StatusOK && said.ID != "":
			return nil
		case a.status == http.StatusOK:
			return &Error{Msg: fmt.Sprintf("the server at %s doesn't answer like ntfy: check SNEECHBOT_NTFY_URL", u.Host)}
		case a.status == http.StatusUnauthorized || a.status == http.StatusForbidden:
			return &Error{Msg: "ntfy doesn't let sneechbot write to the topic: check SNEECHBOT_NTFY_TOKEN"}
		case a.status == http.StatusTooManyRequests:
			return &Error{Msg: "ntfy's limit is reached: too many messages"}
		}
		return a.refusal("ntfy", said.Error)
	}
	pass, _ := u.User.Password()
	return &Service{Name: "ntfy", secrets: []string{topic, token, pass}, send: send}
}
