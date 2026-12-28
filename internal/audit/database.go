package audit

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Database передаёт атрибуцию обязательным SQL-триггерам только в пределах
// текущей транзакции. Настройки не сохраняются в соединении пула.
type Database struct{ pool *pgxpool.Pool }

func NewDatabase(pool *pgxpool.Pool) *Database { return &Database{pool: pool} }

// Для одноразового grant инициатор становится известен после его проверки.
func SetActor(ctx context.Context, tx pgx.Tx, actor uuid.UUID) error {
	r, _ := ctx.Value(requestContextKey{}).(RequestContext)
	if r.ActorUserID != uuid.Nil {
		actor = r.ActorUserID
	}
	_, err := tx.Exec(ctx, `SELECT set_config('sso.actor_user_id',$1,true)`, actor.String())
	return err
}

func (d *Database) Begin(ctx context.Context) (pgx.Tx, error) { return d.BeginTx(ctx, pgx.TxOptions{}) }
func (d *Database) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := d.pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	r, _ := ctx.Value(requestContextKey{}).(RequestContext)
	actor := ""
	if r.ActorUserID != uuid.Nil {
		actor = r.ActorUserID.String()
	}
	_, err = tx.Exec(ctx, `SELECT set_config('sso.actor_user_id',$1,true),set_config('sso.audit_ip',$2,true),set_config('sso.audit_user_agent',$3,true)`, actor, r.IP, r.UserAgent)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

func (d *Database) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx, err := d.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, sql, args...)
	if err != nil {
		return tag, err
	}
	return tag, tx.Commit(ctx)
}

// Query используется адаптерами для списков. Мутации с RETURNING используют
// QueryRow и фиксируются после успешного Scan вместе с обязательным аудитом.
func (d *Database) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return d.pool.Query(ctx, sql, args...)
}
func (d *Database) ReadRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return d.pool.QueryRow(ctx, sql, args...)
}

func (d *Database) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx, err := d.Begin(ctx)
	if err != nil {
		return &transactionRow{err: err}
	}
	return &transactionRow{ctx: ctx, tx: tx, row: tx.QueryRow(ctx, sql, args...)}
}

type transactionRow struct {
	ctx context.Context
	tx  pgx.Tx
	row pgx.Row
	err error
}

func (r *transactionRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer func() { _ = r.tx.Rollback(r.ctx) }()
	if err := r.row.Scan(dest...); err != nil {
		return err
	}
	return r.tx.Commit(r.ctx)
}
