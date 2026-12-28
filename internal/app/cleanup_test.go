//go:build integration

package app

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"log/slog"
	"os"
	"testing"
)

func TestCleanupLockAndRestart(t *testing.T) {
	url := os.Getenv("SSO_TEST_CLEANUP_DATABASE_URL")
	if url == "" {
		t.Skip("Нужна одноразовая БД")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if _, err := c.Exec(ctx, "SELECT pg_advisory_lock($1)", cleanupLock); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `INSERT INTO rate_limit_buckets SELECT digest('cleanup-test'||n,'sha256'),0,now(),now()-interval '1 hour' FROM generate_series(1,1101)n`); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		var n int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM rate_limit_buckets WHERE expires_at<now()").Scan(&n); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	if err := cleanup(ctx, pool, slog.Default()); err != nil {
		t.Fatal(err)
	}
	count(1101)
	if _, err := c.Exec(ctx, "SELECT pg_advisory_unlock($1)", cleanupLock); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if cleanup(cancelled, pool, slog.Default()) == nil {
		t.Fatal("Отмена проигнорирована")
	}
	count(1101)
	for range 2 {
		if err := cleanup(ctx, pool, slog.Default()); err != nil {
			t.Fatal(err)
		}
		count(0)
	}
}
