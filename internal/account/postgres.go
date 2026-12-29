package account

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"time"

	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresTokenRepository struct{ pool *audit.Database }

func NewPostgresTokenRepository(pool *pgxpool.Pool) *PostgresTokenRepository {
	return &PostgresTokenRepository{pool: audit.NewDatabase(pool)}
}
func (r *PostgresTokenRepository) CreatePasswordReset(ctx context.Context, owner CredentialOwner, tokenHash string, expiresAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND email=$2 AND auth_version=$3
		AND status='active' AND source='local' FOR UPDATE`, owner.UserID, owner.Email, owner.AuthVersion).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE one_time_tokens SET used_at=clock_timestamp() WHERE user_id=$1 AND purpose='password_reset' AND used_at IS NULL`, owner.UserID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at,email,auth_version)
		VALUES($1,$2,$3,$4,$5,$6)`, owner.UserID, PurposePasswordReset, tokenHash, expiresAt, owner.Email, owner.AuthVersion); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type PostgresRecoveryCodeRepository struct{ pool *audit.Database }

func NewPostgresRecoveryCodeRepository(pool *pgxpool.Pool) *PostgresRecoveryCodeRepository {
	return &PostgresRecoveryCodeRepository{pool: audit.NewDatabase(pool)}
}
func (r *PostgresRecoveryCodeRepository) Consume(ctx context.Context, userID uuid.UUID, codeHash string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `UPDATE mfa_recovery_codes SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, codeHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
func (r *PostgresRecoveryCodeRepository) DeleteAll(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id=$1`, userID)
	return err
}
