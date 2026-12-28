package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"os"
	"time"
)

type ArchiveResult struct {
	Count       int64
	Digest      string
	RetainUntil time.Time
}

var errArchive = errors.New("архив не прошёл проверку")

// Архив содержит один полный объект события на строку. Файл создаётся исключительно для новой выгрузки.
func ArchiveMonth(ctx context.Context, pool *pgxpool.Pool, start time.Time, mode, path, expected string, dbYears, archiveYears int) (out ArchiveResult, err error) {
	if dbYears < 1 || archiveYears < 1 || !start.Equal(time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)) {
		return out, errArchive
	}
	end := start.UTC().AddDate(0, 1, 0)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
		return out, err
	}
	if end.After(now) || mode == "prune" && end.AddDate(dbYears, 0, 0).After(now) {
		return out, errArchive
	}
	out.RetainUntil = now.UTC().AddDate(archiveYears, 0, 0)
	if mode == "export" {
		if err = writeMonth(ctx, tx, start, end, path, &out); err != nil {
			return out, err
		}
		expected = out.Digest
	} else if (mode != "verify" && mode != "prune") || len(expected) != 64 {
		return out, errArchive
	}
	if err = restoreMonth(ctx, tx, path, expected, &out); err != nil {
		return out, err
	}
	// Сравнение в обе стороны учитывает все поля, включая NULL и кратность строк.
	var different bool
	err = tx.QueryRow(ctx, `WITH original AS (SELECT * FROM public.audit_logs WHERE created_at >= $1 AND created_at < $2)
 SELECT EXISTS((TABLE original EXCEPT ALL TABLE restored) UNION ALL (TABLE restored EXCEPT ALL TABLE original))`, start, end).Scan(&different)
	if err != nil {
		return out, err
	}
	if different {
		return out, errArchive
	}
	if mode == "prune" {
		if out.Count == 0 {
			return out, errArchive
		}
		tag, e := tx.Exec(ctx, "DELETE FROM public.audit_logs WHERE created_at >= $1 AND created_at < $2", start, end)
		if e != nil {
			return out, e
		}
		if tag.RowsAffected() != out.Count {
			return out, errArchive
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.audit_logs(action,target_type,target_id) VALUES('security.audit.prune','audit_month',$1)`, start.Format("2006-01")+":"+out.Digest)
		if err != nil {
			return out, err
		}
	}
	return out, tx.Commit(ctx)
}
func writeMonth(ctx context.Context, tx pgx.Tx, start, end time.Time, path string, out *ArchiveResult) error {
	rows, err := tx.Query(ctx, `SELECT row_to_json(a)::text FROM public.audit_logs a WHERE created_at >= $1 AND created_at < $2 ORDER BY created_at,id`, start, end)
	if err != nil {
		return err
	}
	defer rows.Close()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	w := bufio.NewWriter(io.MultiWriter(file, h))
	for rows.Next() {
		var line string
		if err = rows.Scan(&line); err != nil {
			return err
		}
		if _, err = w.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = w.Flush(); err != nil {
		return err
	}
	if err = file.Chmod(0400); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	out.Digest = hex.EncodeToString(h.Sum(nil))
	return nil
}
func restoreMonth(ctx context.Context, tx pgx.Tx, path, expected string, out *ArchiveResult) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, e := f.Stat(); e != nil || !info.Mode().IsRegular() {
		return errArchive
	}
	_, err = tx.Exec(ctx, "CREATE TEMP TABLE archive_lines(line text) ON COMMIT DROP; CREATE TEMP TABLE restored (LIKE public.audit_logs INCLUDING DEFAULTS) ON COMMIT DROP")
	if err != nil {
		return err
	}
	h := sha256.New()
	scan := bufio.NewScanner(io.TeeReader(f, h))
	scan.Buffer(nil, 16<<20)
	out.Count, err = tx.CopyFrom(ctx, pgx.Identifier{"archive_lines"}, []string{"line"}, pgx.CopyFromFunc(func() ([]any, error) {
		if !scan.Scan() {
			return nil, scan.Err()
		}
		return []any{scan.Text()}, nil
	}))
	if err != nil {
		return err
	}
	out.Digest = hex.EncodeToString(h.Sum(nil))
	if out.Digest != expected {
		return errArchive
	}
	_, err = tx.Exec(ctx, `INSERT INTO restored SELECT (json_populate_record(NULL::public.audit_logs,line::json)).* FROM archive_lines`)
	return err
}
