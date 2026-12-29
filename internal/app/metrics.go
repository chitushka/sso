package app

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
)

func runtimeMetrics(pool *pgxpool.Pool) func(context.Context, *strings.Builder) {
	return func(ctx context.Context, b *strings.Builder) {
		s := pool.Stat()
		fmt.Fprintf(b, "sso_pool_acquired %d\n"+"sso_pool_idle %d\n"+"sso_pool_max %d\n"+"sso_pool_waits_total %d\n"+"sso_pool_cancelled_total %d\n", s.AcquiredConns(), s.IdleConns(), s.MaxConns(), s.EmptyAcquireCount(), s.CanceledAcquireCount())
		rows, err := pool.Query(ctx, `SELECT kind,state,count(*),greatest(0,extract(epoch from now()-min(available_at)))::bigint FROM delivery_jobs WHERE state IN ('queued','running') GROUP BY kind,state`)
		if err != nil {
			b.WriteString("sso_queue_scrape_error 1\n")
			return
		}
		defer rows.Close()
		var pending strings.Builder
		for rows.Next() {
			var kind, state string
			var n, age int64
			if rows.Scan(&kind, &state, &n, &age) != nil {
				b.WriteString("sso_queue_scrape_error 1\n")
				return
			}
			fmt.Fprintf(&pending, "sso_queue_jobs{kind=%q,state=%q} %d\nsso_queue_overdue_seconds{kind=%q,state=%q} %d\n", kind, state, n, kind, state, age)
		}
		if rows.Err() != nil {
			b.WriteString("sso_queue_scrape_error 1\n")
			return
		}
		b.WriteString("sso_queue_scrape_error 0\n")
		b.WriteString(pending.String())
	}
}
