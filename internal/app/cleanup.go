package app

import (
	"context"
	"github.com/chitushka/sso/internal/telemetry"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jackc/pgx/v5/pgxpool"
)

// startCleanup ежечасно удаляет устаревшие данные аутентификации, чтобы таблицы
// не росли бесконечно. Окна хранения сохраняют недавние записи для аудита и диагностики.
func startCleanup(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			if err := cleanup(ctx, pool, logger); err != nil && ctx.Err() == nil {
				logger.Warn("Ошибка фоновой очистки")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

const cleanupLock int64 = 14339212

func cleanup(parent context.Context, pool *pgxpool.Pool, logger *slog.Logger) (result error) {
	defer func() {
		if result != nil {
			telemetry.Cleanup.Record(result)
		}
	}()
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	// Отдельное соединение гарантирует освобождение блокировки даже при отмене.
	conn, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	var acquired bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", cleanupLock).Scan(&acquired); err != nil || !acquired {
		return err
	}

	if _, err := conn.Exec(ctx, "SELECT public.prepare_audit_months()"); err != nil {
		return err
	}
	statements := []struct{ table, filter string }{
		{"key_challenges", "expires_at<now()"},
		{"delivery_jobs", "expires_at < now() - interval '7 days'"},
		{"sessions", "(expires_at < now() - interval '24 hours' AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.proof->>'SID'=sessions.id::text AND r.revoked_at IS NULL AND r.expires_at>now())) OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '24 hours')"},
		{"oauth_authorization_codes", "expires_at < now() - interval '1 hour'"},
		{"refresh_tokens", "expires_at < now() - interval '7 days' OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days')"},
		{"one_time_tokens", "expires_at < now() - interval '7 days' OR (used_at IS NOT NULL AND used_at < now() - interval '7 days')"},
		{"rate_limit_buckets", "expires_at < now()"},
		{"broker_login_states", "expires_at < now()"},
		{"oauth_authorization_requests", "expires_at < now()"},
		{"mfa_login_challenges", "expires_at < now()"},
	}
	for _, statement := range statements {
		table, filter := statement.table, statement.filter
		query := "DELETE FROM " + table + " WHERE ctid IN (SELECT ctid FROM " + table + " WHERE " + filter + " LIMIT 500 FOR UPDATE SKIP LOCKED)"
		started := time.Now()
		var deleted int64
		var startLSN string
		if err := conn.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()::text").Scan(&startLSN); err != nil {
			return err
		}
		for range 200 {
			op, stop := context.WithTimeout(ctx, 5*time.Second)
			tag, err := conn.Exec(op, query)
			stop()
			if err != nil {
				return err
			}
			deleted += tag.RowsAffected()
			if tag.RowsAffected() < 500 {
				break
			}
		}
		var wal int64
		var lag *float64
		if err := conn.QueryRow(ctx, `SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint, (SELECT max(extract(epoch from replay_lag))::float8 FROM pg_stat_replication)`, startLSN).Scan(&wal, &lag); err != nil {
			return err
		}
		var replayLag any
		if lag != nil {
			replayLag = *lag
		}
		logger.Info("Очистка таблицы", "table", table, "deleted", deleted, "duration_ms", time.Since(started).Milliseconds(), "cluster_wal_bytes", wal, "replay_lag_seconds", replayLag)
	}
	telemetry.Cleanup.Record(nil)
	return nil
}
