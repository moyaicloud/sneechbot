// Package notify sends short messages to Discord, Telegram and ntfy.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moyaicloud/sneechbot/internal/config"
)

// Kind is what a message is about. It decides the symbol in front, and how
// loud the notification is on ntfy.
type Kind string

// Kinds of messages.
const (
	Alarm   Kind = "alarm"   // someone may have broken in
	Problem Kind = "problem" // something stopped working
	Fixed   Kind = "fixed"   // it works again
	Login   Kind = "login"   // someone logged in from a new address
	Summary Kind = "summary" // the daily summary
	Test    Kind = "test"
)

// looks maps a kind to its symbol, ntfy's name for that symbol, and ntfy's
// priority (3 is normal, 5 the loudest).
var looks = map[Kind]struct {
	emoji, tag string
	priority   int
}{
	Alarm:   {"🚨", "rotating_light", 5},
	Problem: {"⚠️", "warning", 4},
	Fixed:   {"✅", "white_check_mark", 3},
	Login:   {"🔑", "key", 4},
	Summary: {"📊", "bar_chart", 3},
	Test:    {"👋", "wave", 3},
}

// Message is one notification in plain text.
type Message struct {
	Kind  Kind      `json:"kind"`
	Title string    `json:"title"`
	Text  string    `json:"text"`
	Link  string    `json:"link,omitempty"` // a page of the dashboard
	At    time.Time `json:"at"`
}

// From adds the server's name and a link to a page of its dashboard, if the
// owner set them.
func (m Message) From(c *config.Notify, page string) Message {
	if c.ServerName != "" {
		m.Title += " (" + c.ServerName + ")"
	}
	if c.DashboardURL != "" {
		m.Link = c.DashboardURL + page
	}
	return m
}

// TestMessage shows the owner that a service works, and what will come.
func TestMessage(c *config.Notify, now time.Time) Message {
	return Message{Kind: Test, Title: "Test message", Text: "It works. You will get: " + Wanted(c) + ".", At: now}.From(c, "/")
}

// Wanted lists the messages that are turned on.
func Wanted(c *config.Notify) string {
	var out []string
	add := func(on bool, what string) {
		if on {
			out = append(out, what)
		}
	}
	add(c.BreakIn, "possible break-ins")
	add(c.Problems, "problems")
	add(c.NewLogin, "logins from new addresses")
	add(c.DailySummary, "a daily summary at "+c.SummaryTime)
	if len(out) == 0 {
		return "nothing, every kind of message is turned off under notify: in config.yml"
	}
	return strings.Join(out, ", ")
}

// Service is a place messages go to.
type Service struct {
	Name    string // "Discord", "Telegram" or "ntfy"
	secrets []string
	send    func(ctx context.Context, m Message) error
}

// Services returns the services that are set up.
func Services(c *config.Notify) []*Service {
	var out []*Service
	if c.DiscordWebhook != "" {
		out = append(out, discord(c.DiscordWebhook))
	}
	if c.TelegramToken != "" && c.TelegramChat != "" {
		out = append(out, telegram(c.TelegramToken, c.TelegramChat))
	}
	if c.NtfyURL != "" {
		out = append(out, ntfy(c.NtfyURL, c.NtfyToken))
	}
	return out
}

// Send delivers one message. The error is always an *Error.
func (s *Service) Send(ctx context.Context, m Message) error {
	if err := s.send(ctx, m); err != nil {
		return readable(err, s.secrets...)
	}
	return nil
}

// Error says in words for the owner why a message was not delivered.
type Error struct {
	Msg string
	// Wait: the service asked to wait this long.
	Wait time.Duration
	// Refused: this message will never be accepted.
	Refused bool
	// Off: no message will be, until the settings change.
	Off bool
}

func (e *Error) Error() string { return e.Msg }

// readable turns any error into an *Error without the secrets. Go's network
// errors contain the whole address, and for Discord, Telegram and ntfy the
// address is the secret.
func readable(err error, secrets ...string) *Error {
	var e *Error
	if !errors.As(err, &e) {
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err
		}
		e = &Error{Msg: err.Error()}
	}
	for _, s := range secrets {
		if len(s) >= 6 {
			e.Msg = strings.ReplaceAll(e.Msg, s, "[hidden]")
		}
	}
	return e
}

var client = &http.Client{
	Timeout: 20 * time.Second,
	// A redirected POST arrives as a GET without the message.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

// post sends v as JSON.
func post(ctx context.Context, to string, header map[string]string, v any) (*answer, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sneechbot/1")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	a := &answer{status: resp.StatusCode, header: resp.Header}
	if a.body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20)); err != nil {
		return nil, err
	}
	if a.status >= 300 && a.status < 400 {
		where := "another address"
		if u, err := resp.Location(); err == nil {
			where = u.Scheme + "://" + u.Host
		}
		return nil, &Error{Msg: "the address has moved to " + where}
	}
	return a, nil
}

// refusal is the error for an answer that nothing else explains.
func (a *answer) refusal(who, why string) *Error {
	e := &Error{Msg: fmt.Sprintf("%s answered %d %s", who, a.status, http.StatusText(a.status))}
	if why != "" {
		e.Msg += ": " + why
	}
	e.Refused = a.status == http.StatusBadRequest || a.status == http.StatusRequestEntityTooLarge
	return e
}

// text is the message for services that take one plain text.
func (m Message) text() string {
	s := m.heading() + "\n" + m.Text
	if m.Link != "" {
		s += "\n" + m.Link
	}
	return s
}

func (m Message) heading() string { return looks[m.Kind].emoji + " " + m.Title }

// cut shortens s to at most n bytes. That is never more than n characters,
// which is what most services count.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	n = max(n-len("…"), 0)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
