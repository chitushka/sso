package auth

import (
	"context"
	"errors"

	"github.com/chitushka/sso/internal/storage"
	"github.com/jackc/pgx/v5"
)

func (r *PostgresSessionRepository) CreateMFALogin(ctx context.Context, pending MFALogin) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var valid bool
	err = tx.QueryRow(ctx, `SELECT status='active' AND mfa_enabled AND auth_version=$2
		FROM users WHERE id=$1 FOR UPDATE`, pending.UserID, pending.AuthVersion).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return storage.ErrNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mfa_login_challenges(token_hash,user_id,auth_version,expires_at)
		VALUES($1,$2,$3,clock_timestamp()+$4*interval '1 second')`, pending.TokenHash, pending.UserID, pending.AuthVersion, MFALoginTTL.Seconds())
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresSessionRepository) FindMFALogin(ctx context.Context, hash string) (MFALogin, error) {
	var pending MFALogin
	err := r.pool.QueryRow(ctx, `SELECT c.token_hash,c.user_id,c.auth_version FROM mfa_login_challenges c
		JOIN users u ON u.id=c.user_id AND u.auth_version=c.auth_version
		WHERE c.token_hash=$1 AND c.expires_at>clock_timestamp() AND u.status='active' AND u.mfa_enabled`, hash).
		Scan(&pending.TokenHash, &pending.UserID, &pending.AuthVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return MFALogin{}, storage.ErrNotFound
	}
	return pending, err
}
