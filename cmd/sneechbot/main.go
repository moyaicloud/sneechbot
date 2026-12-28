// Command sneechbot detects abusive IP addresses (SSH brute force, fail2ban
// bans, honeypot hits), reports them to AbuseIPDB and serves a dashboard.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/app"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/event"
	"github.com/moyaicloud/sneechbot/internal/notify"
	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
)

var version = "dev"

const usage = `sneechbot - automatic AbuseIPDB reporter with a web dashboard

Usage:
  sneechbot [-config FILE] [command]

Commands:
  setup         install sneechbot as a service, or update it. Asks what it
                needs to know; "setup -yes" takes the recommended answers
  run           start the bot (default)
  verify        check the config and that the API key works (uses 1 lookup)
  verify report also send a test report for 127.0.0.2, AbuseIPDB's test
                address: it answers with a simulated rate limit and
                publishes nothing (uses 1 report)
  verify notify send a test message to Discord, Telegram or ntfy, and show
                your Telegram chat ID
  check IP      look an address up on AbuseIPDB (uses 1 lookup)
  healthcheck   exit 0 if the dashboard answers /healthz (for Docker)
  version       print the version

Flags:
`

func main() {
	fs := flag.NewFlagSet("sneechbot", flag.ExitOnError)
	defCfg := os.Getenv("SNEECHBOT_CONFIG")
	if defCfg == "" {
		defCfg = "/etc/sneechbot/config.yml"
	}
	cfgPath := fs.String("config", defCfg, "path to the config file (env SNEECHBOT_CONFIG)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])

	cmd := "run"
	if fs.NArg() > 0 {
		cmd = fs.Arg(0)
	}
	var err error
	switch cmd {
	case "setup":
		err = setUp(fs.Args()[1:])
	case "run":
		err = run(*cfgPath)
	case "verify":
		switch strings.Join(fs.Args()[1:], " ") {
		case "":
			err = verify(*cfgPath, false)
		case "report":
			err = verify(*cfgPath, true)
		case "notify":
			err = verifyNotify(os.Stdout, *cfgPath)
		default:
			err = errors.New("usage: sneechbot verify [report | notify]")
		}
	case "check":
		if fs.NArg() != 2 {
			err = errors.New("usage: sneechbot check IP")
			break
		}
		err = check(*cfgPath, fs.Arg(1))
	case "healthcheck":
		err = healthcheck(*cfgPath)
	case "version":
		fmt.Println("sneechbot", version)
	case "help", "-h", "--help":
		fs.Usage()
	default:
		err = fmt.Errorf("unknown command %q (try: sneechbot help)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sneechbot:", err)
		os.Exit(1)
	}
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel, os.Stderr)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.New(cfg, log, version)
	if err != nil {
		return err
	}
	defer a.Close()
	return a.Run(ctx)
}

func allowListed(b *bool) string {
	switch {
	case b == nil:
		return "unknown (AbuseIPDB did not check)"
	case *b:
		return "yes (AbuseIPDB treats it as trusted)"
	}
	return "no"
}

// loadEnvBeside loads the sneechbot.env next to the config file, as the
// systemd unit does, so commands run by hand see the same API key.
func loadEnvBeside(cfgPath string) {
	if err := config.LoadEnvFile(filepath.Join(filepath.Dir(cfgPath), "sneechbot.env")); err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
}

// loadForAPI loads the config but only insists on what API commands need.
func loadForAPI(cfgPath string) (*config.Config, *abuseipdb.Client, error) {
	loadEnvBeside(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	if cfg.AbuseIPDB.APIKey == "" {
		return cfg, nil, errors.New("no API key: set ABUSEIPDB_API_KEY or abuseipdb.api_key")
	}
	return cfg, abuseipdb.New(cfg.AbuseIPDB.APIKey, cfg.AbuseIPDB.BaseURL), nil
}

func verify(cfgPath string, testReport bool) error {
	loadEnvBeside(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	fmt.Println("config: OK")
	for _, n := range cfg.Notes() {
		fmt.Println("note:   " + n)
	}
	if cfg.AbuseIPDB.DryRun {
		fmt.Println("mode:   dry run (reports are recorded, not sent)")
	} else {
		fmt.Println("mode:   live")
	}
	var chats []string
	for _, s := range notify.Services(&cfg.Notify) {
		chats = append(chats, s.Name)
	}
	if len(chats) > 0 {
		fmt.Println("alerts: go to " + strings.Join(chats, " and ") + " (test them with: sneechbot verify notify)")
	} else {
		fmt.Println("alerts: off (no Discord, Telegram or ntfy)")
	}
	if cfg.AbuseIPDB.APIKey == "" {
		fmt.Println("api:    no key configured; skipping the API test")
		return nil
	}
	c := abuseipdb.New(cfg.AbuseIPDB.APIKey, cfg.AbuseIPDB.BaseURL)
	quotas := map[string]abuseipdb.Quota{}
	c.OnQuota = func(endpoint string, q abuseipdb.Quota) { quotas[endpoint] = q }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := c.Check(ctx, "127.0.0.1", 1); err != nil {
		return fmt.Errorf("api: %w", err)
	}
	fmt.Println("api:    key accepted")
	printQuota(quotas, abuseipdb.EndpointCheck, "lookups", cfg.AbuseIPDB.MaxChecksPerDay, "max_checks_per_day")
	if !testReport {
		return nil
	}
	err = verifyReport(ctx, c)
	printQuota(quotas, abuseipdb.EndpointReport, "reports", cfg.AbuseIPDB.MaxReportsPerDay, "max_reports_per_day")
	return err
}

// printQuota shows AbuseIPDB's daily limit for an endpoint next to the
// bot's own budget, which stops the bot first when it is lower.
func printQuota(quotas map[string]abuseipdb.Quota, endpoint, noun string, budget int, key string) {
	q, ok := quotas[endpoint]
	if !ok || q.Limit <= 0 {
		return
	}
	fmt.Printf("quota:  %d of %d %s left today on this AbuseIPDB account", q.Remaining, q.Limit, noun)
	if !q.ResetAt.IsZero() {
		fmt.Printf(" (resets %s)", q.ResetAt.UTC().Format("15:04 UTC"))
	}
	fmt.Println()
	switch {
	case budget < q.Limit:
		fmt.Printf("        the bot stops at %d a day (%s)\n", budget, key)
	case budget > q.Limit:
		fmt.Printf("        %s is %d, above the account's %d: AbuseIPDB's limit applies\n", key, budget, q.Limit)
	}
}

// reportTestIP is the address AbuseIPDB documents for testing: "Reporting
// 127.0.0.2 will simulate a short term rate limit." It is the only address
// verify ever reports, so the test cannot publish anything.
const reportTestIP = "127.0.0.2"

// reportTest sends one report for AbuseIPDB's test address. A key that may
// report gets the answer that this address was reported already.
func reportTest(ctx context.Context, c *abuseipdb.Client) error {
	now := time.Now().UTC()
	sample := []store.EventRow{
		{Time: now.Add(-3 * time.Minute), Source: event.SourceSSH, Kind: event.KindInvalidUser, Username: "admin"},
		{Time: now.Add(-2 * time.Minute), Source: event.SourceSSH, Kind: event.KindInvalidUser, Username: "test"},
		{Time: now.Add(-time.Minute), Source: event.SourceSSH, Kind: event.KindAuthFail},
	}
	comment := reporter.BuildComment(sample, reporter.CommentOptions{Suffix: "sneechbot verify: test report for AbuseIPDB's test address."})
	_, err := c.Report(ctx, reportTestIP, []int{18, 22}, comment, sample[0].Time)
	return err
}

// verifyReport checks that the key may report and that the bot reads the
// answer as a duplicate.
func verifyReport(ctx context.Context, c *abuseipdb.Client) error {
	err := reportTest(ctx, c)
	switch {
	case err == nil:
		fmt.Println("report: AbuseIPDB accepted the test report for " + reportTestIP + " instead of simulating a rate limit.")
		fmt.Println("        The key can report; " + reportTestIP + " is a loopback address, so nothing public is affected.")
		return nil
	case abuseipdb.IsDuplicate(err):
		fmt.Println("report: OK, the key can report. AbuseIPDB's test address " + reportTestIP +
			" answered with its simulated rate limit, so nothing was published.")
		var ae *abuseipdb.APIError
		if errors.As(err, &ae) {
			fmt.Printf("        AbuseIPDB said: %q\n", ae.Detail)
		}
		return nil
	case abuseipdb.IsAuth(err):
		return fmt.Errorf("report: this key cannot report: %w", err)
	case abuseipdb.IsRateLimited(err):
		return fmt.Errorf("report: AbuseIPDB answered with a rate limit the bot does not recognise as a repeat report, "+
			"so it would pause all reporting; please report this: %w", err)
	}
	return fmt.Errorf("report: %w", err)
}

func check(cfgPath, ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("%q is not an IP address", ip)
	}
	cfg, c, err := loadForAPI(cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := c.Check(ctx, addr.String(), cfg.AbuseIPDB.CheckMaxAgeDays)
	if err != nil {
		return err
	}
	tor := "no"
	if r.IsTor {
		tor = "yes"
	}
	rows := [][2]string{
		{"IP", r.IPAddress},
		{"Abuse score", fmt.Sprintf("%d%%", r.AbuseConfidenceScore)},
		{"Reports", fmt.Sprintf("%d from %d users (last %d days)", r.TotalReports, r.NumDistinctUsers, cfg.AbuseIPDB.CheckMaxAgeDays)},
		{"Last reported", r.LastReportedAt},
		{"Country", r.CountryCode},
		{"ISP", r.ISP},
		{"Usage type", r.UsageType},
		{"Domain", r.Domain},
		{"Hostnames", strings.Join(r.Hostnames, ", ")},
		{"Tor", tor},
		{"Allow-listed", allowListed(r.IsWhitelisted)},
	}
	for _, row := range rows {
		fmt.Printf("%-14s %s\n", row[0]+":", row[1])
	}
	return nil
}

func healthcheck(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if !cfg.Web.Enabled {
		return nil
	}
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Get(cfg.Web.LocalURL() + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}
