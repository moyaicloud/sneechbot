package main

import (
	"context"
	"flag"
	"time"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/setup"
)

// setUp installs sneechbot as a service, or updates it.
func setUp(args []string) error {
	fs := flag.NewFlagSet("sneechbot setup", flag.ExitOnError)
	yes := fs.Bool("yes", false, "ask nothing and take the recommended answers")
	_ = fs.Parse(args)
	return setup.Run(setup.Options{Version: version, Yes: *yes, TestKey: testKey})
}

// testKey tries whether a key may look addresses up and report.
func testKey(ctx context.Context, a config.AbuseIPDB) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := abuseipdb.New(a.APIKey, a.BaseURL)
	if _, err := c.Check(ctx, "127.0.0.1", 1); err != nil {
		return err
	}
	if err := reportTest(ctx, c); err != nil && !abuseipdb.IsDuplicate(err) {
		return err
	}
	return nil
}
