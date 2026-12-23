package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
)

const (
	hookToken = "wEbHoOk-s3cr3t"
	botToken  = "123456789:AAF-s3cr3t-token-s3cr3t-token-s3cr3t"
	topic     = "s3cr3t-topic"
	ntfyToken = "tk_s3cr3t"
)

// request is what a service received.
type request struct {
	Method, Path, Query, Agent, Auth string
	JSON                             map[string]any
}

// fake starts a server and returns the three services pointed at it.
func fake(t *testing.T, answer func(r request) (int, string)) (services []*Service, got *[]request) {
	t.Helper()
	got = &[]request{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Agent: r.UserAgent(), Auth: r.Header.Get("Authorization")}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &q.JSON); err != nil || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: not JSON: %q (%v)", r.URL.Path, body, err)
		}
		*got = append(*got, q)
		status, text := answer(q)
		if status == http.StatusMovedPermanently {
			w.Header().Set("Location", text)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	old := telegramAPI
	telegramAPI = srv.URL + "/bot"
	t.Cleanup(func() { srv.Close(); telegramAPI = old })
	return Services(&config.Notify{
		DiscordWebhook: srv.URL + "/api/webhooks/42/" + hookToken + "?thread_id=7",
		TelegramToken:  botToken, TelegramChat: "-1001234567890",
		NtfyURL: srv.URL + "/" + topic, NtfyToken: ntfyToken,
	}), got
}

var msg = Message{Kind: Alarm, Title: "Possible break-in (web_1)", Text: "*.log @everyone\n45.1.2.3 logged in",
	Link: "https://bot.example.com/ip/45.1.2.3#break-in"}

func TestRequests(t *testing.T) {
	services, got := fake(t, func(r request) (int, string) {
		switch {
		case strings.HasPrefix(r.Path, "/api/webhooks/"):
			return 200, `{"id":"1","content":"..."}`
		case strings.HasPrefix(r.Path, "/bot"):
			return 200, `{"ok":true,"result":{"message_id":1}}`
		}
		return 200, `{"id":"xE73Iyuabi","time":1673542291,"event":"message","topic":"` + topic + `"}`
	})
	for _, s := range services {
		if err := s.Send(t.Context(), msg); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	want := []request{
		{Method: "POST", Path: "/api/webhooks/42/" + hookToken, Query: "thread_id=7&wait=true",
			Agent: "DiscordBot (https://github.com/moyaicloud/sneechbot, 1)",
			JSON: map[string]any{
				"content": "**🚨 Possible break-in (web\\_1)**\n\\*.log \\@everyone\n45.1.2.3 logged in\n" +
					"<https://bot.example.com/ip/45.1.2.3#break-in>",
				"allowed_mentions": map[string]any{"parse": []any{}}, "flags": 4.0}},
		{Method: "POST", Path: "/bot" + botToken + "/sendMessage", Agent: "sneechbot/1",
			JSON: map[string]any{"chat_id": -1001234567890.0,
				"text":                 "🚨 Possible break-in (web_1)\n*.log @everyone\n45.1.2.3 logged in\nhttps://bot.example.com/ip/45.1.2.3#break-in",
				"link_preview_options": map[string]any{"is_disabled": true}}},
		{Method: "POST", Path: "/", Agent: "sneechbot/1", Auth: "Bearer " + ntfyToken,
			JSON: map[string]any{"topic": topic, "title": "Possible break-in (web_1)", "message": "*.log @everyone\n45.1.2.3 logged in",
				"tags": []any{"rotating_light"}, "priority": 5.0, "click": "https://bot.example.com/ip/45.1.2.3#break-in"}},
	}
	for i, w := range want {
		if i >= len(*got) || !reflect.DeepEqual((*got)[i], w) {
			t.Errorf("request %d:\n got %+v\nwant %+v", i, (*got)[i], w)
		}
	}
}

func TestLongMessages(t *testing.T) {
	services, got := fake(t, func(request) (int, string) { return 200, `{"ok":true,"id":"1"}` })
	long := msg
	long.Text = strings.Repeat("ä*€", 3000)
	for _, s := range services {
		if err := s.Send(t.Context(), long); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	for i, field := range []string{"content", "text", "message"} {
		text := (*got)[i].JSON[field].(string)
		if limit := []int{2000, 4096, 4096}[i]; len(text) > limit || len(text) < limit-10 {
			t.Errorf("%s: %d bytes, limit %d", field, len(text), limit)
		}
	}
	if s := (*got)[0].JSON["content"].(string); !strings.HasSuffix(s, "…\n<"+msg.Link+">") {
		t.Errorf("the link is gone: %q", s[len(s)-80:])
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		service int // 0 Discord, 1 Telegram, 2 ntfy
		status  int
		body    string
		want    Error
	}{
		"Discord, no content":     {0, 204, "", Error{}},
		"Discord, webhook gone":   {0, 404, `{"message":"Unknown Webhook","code":10015}`, Error{Msg: "Discord doesn't know the webhook", Off: true}},
		"Discord, wrong token":    {0, 401, `{"message":"Invalid Webhook Token","code":50027}`, Error{Msg: "Discord doesn't know the webhook", Off: true}},
		"Discord, too fast":       {0, 429, `{"message":"You are being rate limited.","retry_after":64.5,"global":false}`, Error{Msg: "too many messages", Wait: 64500 * time.Millisecond}},
		"Discord, bad message":    {0, 400, `{"message":"Invalid Form Body","code":50035}`, Error{Msg: "Discord answered 400 Bad Request: Invalid Form Body", Refused: true}},
		"Discord is down":         {0, 502, "<html>", Error{Msg: "Discord answered 502 Bad Gateway"}},
		"Discord, moved":          {0, 301, "https://other.example/api/webhooks/42/" + hookToken, Error{Msg: "moved to https://other.example"}},
		"Telegram, wrong token":   {1, 401, `{"ok":false,"error_code":401,"description":"Unauthorized"}`, Error{Msg: "Telegram doesn't know the bot token", Off: true}},
		"Telegram, broken token":  {1, 404, `{"ok":false,"error_code":404,"description":"Not Found"}`, Error{Msg: "Telegram doesn't know the bot token", Off: true}},
		"Telegram, no chat":       {1, 400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`, Error{Msg: "chat not found. Open your bot"}},
		"Telegram, blocked":       {1, 403, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`, Error{Msg: "bot was blocked by the user"}},
		"Telegram, bad message":   {1, 400, `{"ok":false,"error_code":400,"description":"Bad Request: message text is empty"}`, Error{Msg: "message text is empty", Refused: true}},
		"Telegram, too fast":      {1, 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 35","parameters":{"retry_after":35}}`, Error{Msg: "too many messages", Wait: 35 * time.Second}},
		"Telegram is down":        {1, 502, "<html>", Error{Msg: "Telegram answered 502 Bad Gateway"}},
		"ntfy, not allowed":       {2, 403, `{"code":40301,"http":403,"error":"forbidden"}`, Error{Msg: "check SNEECHBOT_NTFY_TOKEN"}},
		"ntfy, too many":          {2, 429, `{"code":42901,"http":429,"error":"limit reached"}`, Error{Msg: "ntfy's limit is reached"}},
		"ntfy, not found":         {2, 404, `{"code":40401,"http":404,"error":"page not found"}`, Error{Msg: "ntfy answered 404 Not Found: page not found"}},
		"some other web server":   {2, 200, "<html>Welcome to nginx!</html>", Error{Msg: "doesn't answer like ntfy"}},
		"ntfy, http to https":     {2, 301, "https://ntfy.example/", Error{Msg: "moved to https://ntfy.example"}},
		"an answer with a secret": {2, 500, `{"error":"no topic ` + topic + ` for ` + ntfyToken + `"}`, Error{Msg: "no topic [hidden] for [hidden]"}},
	} {
		t.Run(name, func(t *testing.T) {
			services, _ := fake(t, func(request) (int, string) { return c.status, c.body })
			err := services[c.service].Send(t.Context(), msg)
			if c.want.Msg == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("error = %v", err)
			}
			if !strings.Contains(e.Msg, c.want.Msg) || strings.Contains(e.Msg, "s3cr3t") {
				t.Errorf("message = %q, want %q", e.Msg, c.want.Msg)
			}
			if e.Wait != c.want.Wait || e.Refused != c.want.Refused || e.Off != c.want.Off {
				t.Errorf("error = %+v, want %+v", *e, c.want)
			}
		})
	}
}

// Go's network errors contain the address, which is the secret here.
func TestNetworkErrorsHideSecrets(t *testing.T) {
	services, _ := fake(t, nil)
	for _, s := range services {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := s.Send(ctx, msg)
		if err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), "canceled") {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	for _, s := range Services(&config.Notify{DiscordWebhook: "http://127.0.0.1:1/webhooks/1/" + hookToken, NtfyURL: "http://me:pw-s3cr3t@127.0.0.1:1/" + topic}) {
		if err := s.Send(t.Context(), msg); err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
}

func TestTelegramGroupMoves(t *testing.T) {
	services, got := fake(t, func(r request) (int, string) {
		if r.JSON["chat_id"] == -1001234567890.0 {
			return 400, `{"ok":false,"error_code":400,"description":"Bad Request: group chat was upgraded to a supergroup chat","parameters":{"migrate_to_chat_id":-1009999999999}}`
		}
		return 200, `{"ok":true,"result":{}}`
	})
	for range 2 {
		if err := services[1].Send(t.Context(), msg); err != nil {
			t.Fatal(err)
		}
	}
	if len(*got) != 3 { // the second message goes to the new chat right away
		t.Errorf("%d requests, want 3", len(*got))
	}
}

func TestTelegramChats(t *testing.T) {
	_, got := fake(t, func(r request) (int, string) {
		if strings.HasSuffix(r.Path, "/getMe") {
			return 200, `{"ok":true,"result":{"id":1,"is_bot":true,"username":"my_sneech_bot"}}`
		}
		return 200, `{"ok":true,"result":[
			{"update_id":1,"message":{"chat":{"id":4242,"type":"private","first_name":"Max","last_name":"M.","username":"max"},"text":"/start"}},
			{"update_id":2,"message":{"chat":{"id":4242,"type":"private","first_name":"Max"},"text":"hi"}},
			{"update_id":3,"my_chat_member":{"chat":{"id":-1001234567890,"type":"supergroup","title":"Server\u001b[2J\u202e team"}}},
			{"update_id":4,"poll":{"id":"5"}}]}`
	})
	bot, chats, err := TelegramChats(t.Context(), botToken)
	want := []Chat{{4242, "Max M. (@max)", "private"}, {-1001234567890, "Server[2J team", "supergroup"}}
	if err != nil || bot != "my_sneech_bot" || !reflect.DeepEqual(chats, want) {
		t.Errorf("bot %q, chats %+v, %v", bot, chats, err)
	}
	if len(*got) != 2 || fmt.Sprint((*got)[1].JSON) != "map[limit:100]" {
		t.Errorf("requests: %+v", *got) // an offset would mark messages as read
	}
	_, _ = fake(t, func(request) (int, string) { return 401, `{"ok":false,"description":"Unauthorized"}` })
	if _, _, err := TelegramChats(t.Context(), botToken); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("wrong token: %v", err)
	}
}
