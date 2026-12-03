package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sneechbot.env")
	body := "# comment\n\nSNEECHBOT_T_KEY=abc123\nexport SNEECHBOT_T_QUOTED=\"with space\"\nSNEECHBOT_T_SET=from-file\nSNEECHBOT_T_EMPTY=\nnot a line\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SNEECHBOT_T_SET", "from-env")
	for _, k := range []string{"SNEECHBOT_T_KEY", "SNEECHBOT_T_QUOTED", "SNEECHBOT_T_EMPTY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	if err := LoadEnvFile(p); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"SNEECHBOT_T_KEY": "abc123", "SNEECHBOT_T_QUOTED": "with space", "SNEECHBOT_T_SET": "from-env", "SNEECHBOT_T_EMPTY": "",
	} {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if err := LoadEnvFile(filepath.Join(dir, "missing.env")); err != nil {
		t.Errorf("missing file: %v", err)
	}
	if os.Geteuid() != 0 { // root can read anything
		_ = os.Chmod(p, 0)
		if err := LoadEnvFile(p); err == nil || !strings.Contains(err.Error(), "sudo") {
			t.Errorf("unreadable file: err = %v", err)
		}
	}
}
