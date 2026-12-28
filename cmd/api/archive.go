package main

import (
	"context"
	"fmt"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/config"
	"github.com/chitushka/sso/internal/dbmigrate"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"time"
)

func runArchive(args []string) int {
	if !(len(args) == 3 && args[0] == "export" || len(args) == 4 && (args[0] == "verify" || args[0] == "prune")) {
		fmt.Fprintln(os.Stderr, "audit-archive export|verify|prune YYYY-MM FILE [SHA256]")
		return 2
	}
	month, err := time.Parse("2006-01", args[1])
	if err != nil {
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		return 1
	}
	defer pool.Close()
	if dbmigrate.CheckSchema(ctx, pool) != nil {
		return 1
	}
	digest := ""
	if len(args) == 4 {
		digest = args[3]
	}
	result, err := audit.ArchiveMonth(ctx, pool, month, args[0], args[2], digest, cfg.AuditDBYears, cfg.AuditArchiveYears)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Операция с архивом не завершена. Проверьте период, файл, контрольную сумму и доступность БД.")
		return 1
	}
	fmt.Printf("events=%d sha256=%s retain_until=%s\n", result.Count, result.Digest, result.RetainUntil.Format(time.RFC3339))
	return 0
}
