package app

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moyaicloud/sneechbot/internal/event"
)

// diskFull returns SQLite's own error for a full disk.
func diskFull(t *testing.T) error {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.ExecContext(t.Context(), `PRAGMA max_page_count = 1; CREATE TABLE a(b)`)
	if err == nil {
		t.Fatal("no error from a full database")
	}
	return err
}

func writeApp() *App {
	return &App{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Health: event.NewHealth()}
}

// While the disk is full, writing waits. It goes on once there is space.
func TestWriteWaitsForDatabase(t *testing.T) {
	full := diskFull(t)
	synctest.Test(t, func(t *testing.T) {
		a, start, tries := writeApp(), time.Now(), 0
		f := func(context.Context) error {
			if tries++; time.Since(start) < 10*time.Minute {
				return full
			}
			return nil
		}
		go func() {
			time.Sleep(5 * time.Minute)
			if h := a.Health.Snapshot(); len(h) != 1 || h[0].Name != "database" || h[0].OK || h[0].Message == "" {
				t.Errorf("state with a full disk = %+v", h)
			}
		}()
		if !a.write(t.Context(), "test", f) {
			t.Error("gave up")
		}
		if d := time.Since(start); d > 10*time.Minute+30*time.Second || tries > 30 {
			t.Errorf("%d tries in %v", tries, d)
		}
		if h := a.Health.Snapshot(); !h[0].OK {
			t.Errorf("state with space again = %+v", h)
		}
	})
}

// A mistake that time does not fix must not hold up everything.
func TestWriteSkipsWhatNeverWorks(t *testing.T) {
	a, tries := writeApp(), 0
	if a.write(t.Context(), "test", func(context.Context) error { tries++; return errors.New("syntax error") }) || tries != 1 {
		t.Errorf("%d tries", tries)
	}
	if h := a.Health.Snapshot(); len(h) != 0 {
		t.Errorf("state = %+v", h)
	}
	if !a.write(t.Context(), "test", func(context.Context) error { return nil }) {
		t.Error("the next write was not tried")
	}
}

// Stopping stores what is queued, but does not wait for a full disk.
func TestWriteWhileStopping(t *testing.T) {
	full := diskFull(t)
	synctest.Test(t, func(t *testing.T) {
		a, start, tries := writeApp(), time.Now(), 0
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !a.write(ctx, "test", func(ctx context.Context) error { return ctx.Err() }) {
			t.Error("did not store what was queued")
		}
		for range 20 {
			if a.write(ctx, "test", func(context.Context) error { tries++; return full }) {
				t.Error("written on a full disk")
			}
		}
		if d := time.Since(start); d > time.Second || tries != 1 {
			t.Errorf("%d tries in %v", tries, d)
		}
	})
}
