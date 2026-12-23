package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyNotify(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, string(body))
		if strings.Contains(r.URL.Path, "/webhooks/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"id":"1"}`)
	}))
	defer srv.Close()
	for _, v := range []string{"DISCORD_WEBHOOK", "TELEGRAM_TOKEN", "TELEGRAM_CHAT", "NTFY_URL", "NTFY_TOKEN"} {
		t.Setenv("SNEECHBOT_"+v, "")
		os.Unsetenv("SNEECHBOT_" + v)
	}
	dir := t.TempDir()
	cfg, env := filepath.Join(dir, "config.yml"), filepath.Join(dir, "sneechbot.env")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() (string, error) {
		var out strings.Builder
		err := verifyNotify(&out, cfg)
		return out.String(), err
	}
	write(cfg, "abuseipdb: {dry_run: true}\nnotify: {server_name: web1, new_login: true, summary_time: \"07:30\"}\n")

	if out, err := verify(); err == nil || !strings.Contains(err.Error(), "no chat service is set up") {
		t.Errorf("nothing set up: %v\n%s", err, out)
	}

	write(env, "SNEECHBOT_NTFY_URL="+srv.URL+"/s3cr3t-topic\n")
	out, err := verify()
	if err != nil || !strings.Contains(out, "ntfy:     OK") ||
		!strings.Contains(out, "messages: possible break-ins, problems, logins from new addresses, a daily summary at 07:30") {
		t.Errorf("ntfy: %v\n%s", err, out)
	}
	if len(got) != 1 || !strings.Contains(got[0], `"title":"Test message (web1)"`) {
		t.Errorf("sent %q", got)
	}

	os.Unsetenv("SNEECHBOT_NTFY_URL")
	write(env, "SNEECHBOT_NTFY_URL="+srv.URL+"/s3cr3t-topic\nSNEECHBOT_DISCORD_WEBHOOK="+srv.URL+"/api/webhooks/1/s3cr3t\n")
	out, err = verify()
	if err == nil || !strings.Contains(out, "ntfy:     OK") || !strings.Contains(out, "Discord:  FAILED: Discord doesn't know the webhook") {
		t.Errorf("a deleted webhook: %v\n%s", err, out)
	}
	if strings.Contains(out, "s3cr3t") {
		t.Errorf("a secret on the screen:\n%s", out)
	}
}
