package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
)

// logConfig reads an SSH log and nothing else.
func logConfig(t *testing.T, lines ...string) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.AbuseIPDB.DryRun = true
	cfg.AbuseIPDB.Enrich = false
	cfg.Storage.Path = filepath.Join(t.TempDir(), "t.db")
	cfg.Web.Enabled = false
	cfg.Sources.Fail2ban.Enabled, cfg.Sources.Honeypot.Enabled = false, false
	cfg.Sources.SSH.Path = filepath.Join(t.TempDir(), "auth.log")
	cfg.Sources.SSH.FromStart = true
	if err := os.WriteFile(cfg.Sources.SSH.Path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func failLine(ip string, at time.Time) string {
	return fmt.Sprintf("%s web1 sshd[7]: Failed password for root from %s port 4001 ssh2", at.Format(time.RFC3339), ip)
}

// runUntil runs the whole bot until it handled n events, or none for half a
// second. It returns the addresses of all stored events, and when the queued
// addresses were first seen.
func runUntil(t *testing.T, cfg *config.Config, n uint64) (stored map[string]int, queued map[string]time.Time) {
	t.Helper()
	a := appWith(t, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		for last, quiet := uint64(0), 0; quiet < 100 && last < n; time.Sleep(5 * time.Millisecond) {
			quiet++
			if h := a.Health.Snapshot(); a.processed.Load() != last || len(h) == 0 || !h[0].OK {
				last, quiet = a.processed.Load(), 0 // busy, or still starting
			}
		}
	}()
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	stored = map[string]int{}
	rows, err := a.Store.EventsBySource(context.Background(), event.SourceSSH, time.Time{}, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		stored[r.IP]++
	}
	due, err := a.Store.DuePending(context.Background(), time.Now().Add(48*time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	queued = map[string]time.Time{}
	for _, r := range due {
		queued[r.IP] = r.FirstSeen
	}
	a.Close()
	return stored, queued
}

// The bot is stopped again and again while it reads a long log. In the end
// every line was counted exactly once.
func TestStoppingLosesNothing(t *testing.T) {
	t.Parallel()
	const n = 9_000
	lines := make([]string, n) // each from another address
	for i := range lines {
		lines[i] = failLine(fmt.Sprintf("45.%d.%d.10", i/250, i%250), time.Now().Add(-time.Hour))
	}
	cfg := logConfig(t, lines...)
	stops := 0
	for last := -1; ; stops++ {
		stored, _ := runUntil(t, cfg, 1000)
		if len(stored) == last {
			break
		}
		last = len(stored)
		for ip, times := range stored {
			if times != 1 {
				t.Fatalf("the line of %s was counted %d times", ip, times)
			}
		}
	}
	if stored, _ := runUntil(t, cfg, n); len(stored) != n {
		t.Fatalf("stored %d of %d lines after %d stops", len(stored), n, stops)
	}
	if stops < 2 {
		t.Errorf("everything was read with only %d stops: this proves nothing", stops)
	}
}

// Lines that are read late count at the time they were written.
func TestOldLinesKeepTheirTime(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	const typos, attacker, ancient = "45.135.232.10", "45.135.232.11", "45.135.232.12"
	var lines []string
	for i := range 5 { // too old to matter
		lines = append(lines, failLine(ancient, now.Add(-8*24*time.Hour+time.Duration(i)*time.Second)))
	}
	for day := range 3 { // two typos every morning
		at := now.Add(-time.Duration(3-day) * 24 * time.Hour)
		lines = append(lines, failLine(typos, at), failLine(typos, at.Add(time.Minute)))
	}
	start := now.Add(-26 * time.Hour)
	for i := range 5 {
		lines = append(lines, failLine(attacker, start.Add(time.Duration(i)*time.Minute)))
	}
	stored, queued := runUntil(t, logConfig(t, lines...), 1000)
	if stored[ancient] != 0 || stored[typos] != 6 || stored[attacker] != 5 {
		t.Errorf("stored = %v", stored)
	}
	if len(queued) != 1 || !queued[attacker].Equal(start) {
		t.Errorf("queued = %v, want only %s since %s", queued, attacker, start)
	}
}
