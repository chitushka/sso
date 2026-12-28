//go:build integration

package integration

import (
	"github.com/chitushka/sso/internal/audit"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditRoundTrip(t *testing.T) {
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	month := time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	defer func(file string) { _ = os.Chmod(file, 0600) }(path)
	add := func() {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_logs(created_at,action,target_type,target_id) VALUES($1,'example','user','тест')`, month); err != nil {
			t.Fatal(err)
		}
	}
	add()
	add()
	run := func(mode, digest string, years int) (audit.ArchiveResult, error) {
		return audit.ArchiveMonth(ctx, pool, month, mode, path, digest, years, 5)
	}
	res, err := run("export", "", 3)
	if err != nil || res.Count != 2 || res.RetainUntil.Year() != time.Now().UTC().Year()+5 {
		t.Fatal(res, err)
	}
	if _, err := run("prune", res.Digest, 100); err == nil {
		t.Fatal("Нарушен срок хранения")
	}
	if _, err := run("prune", strings.Repeat("0", 64), 3); err == nil {
		t.Fatal("Принята неверная сумма")
	}
	add()
	if _, err := run("prune", res.Digest, 3); err == nil {
		t.Fatal("Принят неполный архив")
	}
	path = filepath.Join(filepath.Dir(path), "full.jsonl")
	defer func() { _ = os.Chmod(path, 0600) }()
	res, err = run("export", "", 3)
	if err != nil || res.Count != 3 {
		t.Fatal(res, err)
	}
	if _, err = run("verify", res.Digest, 3); err != nil {
		t.Fatal(err)
	}
	if _, err = run("prune", res.Digest, 3); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM audit_logs WHERE created_at=$1", month).Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
