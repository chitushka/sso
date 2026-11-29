package oauth

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Отзыв сериализуется с обменом grants общей блокировкой пользователя.
func (r *PostgresRepository) RevokeForLogout(ctx context.Context, userID uuid.UUID, sessionHash string) error {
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
		WHERE user_id=$1 AND token_hash=$2 AND revoked_at IS NULL`, userID, sessionHash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=clock_timestamp()
		WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE oauth_authorization_codes SET used_at=clock_timestamp()
		WHERE user_id=$1 AND used_at IS NULL`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
