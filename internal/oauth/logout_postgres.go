package oauth

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Отзыв сериализуется с обменом grants общей блокировкой пользователя.
func (r *PostgresRepository) RevokeForLogout(ctx context.Context, userID uuid.UUID, sessionHash, sid string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp()
		WHERE user_id=$1 AND (($3<>'' AND id::text=$3) OR ($3='' AND token_hash=$2)) AND revoked_at IS NULL`, userID, sessionHash, sid); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
