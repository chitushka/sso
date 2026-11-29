package account

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"time"

	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (r *PostgresTokenRepository) ResetPassword(ctx context.Context, tokenHash, passwordHash string) (uuid.UUID, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	userID, err := consumeCredential(ctx, tx, PurposePasswordReset, tokenHash)
	if err != nil {
		return uuid.Nil, err
	}
	if err = replacePasswordAndRevoke(ctx, tx, userID, "", passwordHash); err != nil {
		return uuid.Nil, err
	}
	return userID, tx.Commit(ctx)
}

func (r *PostgresTokenRepository) ChangePassword(ctx context.Context, userID uuid.UUID, currentHash, newHash string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = replacePasswordAndRevoke(ctx, tx, userID, currentHash, newHash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func replacePasswordAndRevoke(ctx context.Context, tx pgx.Tx, userID uuid.UUID, currentHash, newHash string) error {
	query := `UPDATE users SET password_hash=$2,tokens_invalid_before=clock_timestamp(),updated_at=now()
		WHERE id=$1 AND status='active' AND source='local'`
	args := []any{userID, newHash}
	if currentHash != "" {
		query += ` AND password_hash=$3`
		args = append(args, currentHash)
	}
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return storage.ErrConflict
	}
	// Триггер пользователя атомарно отзывает сессии, OAuth и контексты MFA.
	return nil
}

func (r *PostgresTokenRepository) RotateEmailVerification(ctx context.Context, owner CredentialOwner, tokenHash string, expiresAt, notBefore time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return rotateEmailVerification(ctx, tx, owner, tokenHash, expiresAt, notBefore)
}

func rotateEmailVerification(ctx context.Context, tx pgx.Tx, owner CredentialOwner, tokenHash string, expiresAt, notBefore time.Time) error {
	var lockedID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND email=$2 AND auth_version=$3
		AND status IN ('active','pending') AND NOT email_verified FOR UPDATE`, owner.UserID, owner.Email, owner.AuthVersion).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return storage.ErrNotFound
		}
		return err
	}
	var recent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM one_time_tokens
		WHERE user_id=$1 AND purpose=$2 AND used_at IS NULL AND created_at>$3)`,
		owner.UserID, PurposeEmailVerify, notBefore).Scan(&recent); err != nil {
		return err
	}
	if recent {
		return ErrVerificationRateLimited
	}
	if _, err := tx.Exec(ctx, `UPDATE one_time_tokens SET used_at=now()
		WHERE user_id=$1 AND purpose=$2 AND used_at IS NULL`, owner.UserID, PurposeEmailVerify); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at,email,auth_version)
		VALUES($1,$2,$3,$4,$5,$6)`, owner.UserID, PurposeEmailVerify, tokenHash, expiresAt, owner.Email, owner.AuthVersion); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresTokenRepository) VerifyEmail(ctx context.Context, tokenHash string) (uuid.UUID, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	userID, err := consumeCredential(ctx, tx, PurposeEmailVerify, tokenHash)
	if err != nil {
		return uuid.Nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET email_verified=true,
		status=CASE WHEN status='pending' THEN 'active' ELSE status END,updated_at=now() WHERE id=$1`, userID)
	if err != nil {
		return uuid.Nil, err
	}
	if tag.RowsAffected() != 1 {
		return uuid.Nil, storage.ErrNotFound
	}
	return userID, tx.Commit(ctx)
}

// Во всех операциях сначала блокируется пользователь, затем одноразовый токен.
// Это исключает взаимную блокировку потребления с отзывом и ротацией ссылок.
func consumeCredential(ctx context.Context, tx pgx.Tx, purpose, tokenHash string) (uuid.UUID, error) {
	var userID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT user_id FROM one_time_tokens WHERE purpose=$1 AND token_hash=$2`, purpose, tokenHash).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, storage.ErrNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	var email, status, source string
	var version int64
	err = tx.QueryRow(ctx, `SELECT email,auth_version,status,source FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&email, &version, &status, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, storage.ErrNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	if (status != "active" && status != "pending") || (purpose == PurposePasswordReset && (status != "active" || source != "local")) {
		return uuid.Nil, storage.ErrNotFound
	}
	if err := audit.SetActor(ctx, tx, userID); err != nil {
		return uuid.Nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE one_time_tokens SET used_at=clock_timestamp()
		WHERE user_id=$1 AND purpose=$2 AND token_hash=$3 AND email=$4 AND auth_version=$5
		AND used_at IS NULL AND expires_at>clock_timestamp()`, userID, purpose, tokenHash, email, version)
	if err != nil {
		return uuid.Nil, err
	}
	if tag.RowsAffected() != 1 {
		return uuid.Nil, storage.ErrNotFound
	}
	return userID, nil
}

func (r *PostgresTokenRepository) ActivateMFA(ctx context.Context, userID uuid.UUID, encryptedSecret string, codeHashes []string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE users SET mfa_enabled=true,updated_at=now()
		WHERE id=$1 AND mfa_enabled=false AND mfa_secret=$2`, userID, encryptedSecret)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrMFAState
	}
	if _, err = tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, hash := range codeHashes {
		if _, err = tx.Exec(ctx, `INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES($1,$2)`, userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
