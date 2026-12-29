package auth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresSessionRepository struct{ pool *audit.Database }

func NewPostgresSessionRepository(pool *pgxpool.Pool) *PostgresSessionRepository {
	return &PostgresSessionRepository{pool: audit.NewDatabase(pool)}
}
func (r *PostgresSessionRepository) Create(ctx context.Context, s Session) (Session, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return s, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var active, mfaEnabled bool
	var version int64
	if err := tx.QueryRow(ctx, `SELECT status='active',auth_version,mfa_enabled FROM users WHERE id=$1 FOR UPDATE`, s.UserID).Scan(&active, &version, &mfaEnabled); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return s, storage.ErrNotFound
		}
		return s, err
	}
	if !active || version != s.AuthVersion {
		return s, storage.ErrNotFound
	}
	if s.MFALoginHash != "" {
		if !mfaEnabled {
			return s, storage.ErrNotFound
		}
		tag, err := tx.Exec(ctx, `DELETE FROM mfa_login_challenges
			WHERE token_hash=$1 AND user_id=$2 AND auth_version=$3 AND expires_at>clock_timestamp()`, s.MFALoginHash, s.UserID, s.AuthVersion)
		if err != nil {
			return s, err
		}
		if tag.RowsAffected() != 1 {
			return s, storage.ErrNotFound
		}
	}
	s.MFAVersion = nil
	if s.MFALoginHash != "" {
		s.MFAVersion = &version
	}
	row := tx.QueryRow(ctx, `INSERT INTO sessions(user_id,token_hash,ip,user_agent,expires_at,auth_time,mfa_version) VALUES($1,$2,$3,$4,$5,clock_timestamp(),$6) RETURNING id,user_id,token_hash,ip,user_agent,expires_at,revoked_at,auth_time`, s.UserID, s.TokenHash, s.IP, s.UserAgent, s.ExpiresAt, s.MFAVersion)
	if err := row.Scan(&s.ID, &s.UserID, &s.TokenHash, &s.IP, &s.UserAgent, &s.ExpiresAt, &s.RevokedAt, &s.AuthTime); err != nil {
		return s, err
	}
	if err := tx.Commit(ctx); err != nil {
		return s, err
	}
	return s, nil
}
func (r *PostgresSessionRepository) FindByTokenHash(ctx context.Context, hash string) (Session, error) {
	var s Session
	err := r.pool.QueryRow(ctx, `WITH touched AS (
 UPDATE sessions SET last_activity=clock_timestamp()
 WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()
 AND last_activity>clock_timestamp()-interval '15 minutes' AND last_activity<clock_timestamp()-interval '15 seconds'
 RETURNING last_activity)
 SELECT id,user_id,token_hash,ip,user_agent,least(expires_at,coalesce((SELECT last_activity FROM touched),last_activity)+interval '15 minutes'),revoked_at,auth_time,mfa_version
 FROM sessions WHERE token_hash=$1`, hash).Scan(&s.ID, &s.UserID, &s.TokenHash, &s.IP, &s.UserAgent, &s.ExpiresAt, &s.RevokedAt, &s.AuthTime, &s.MFAVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, storage.ErrNotFound
	}
	return s, err
}
func (r *PostgresSessionRepository) RevokeByTokenHash(ctx context.Context, hash string) error {
	return r.revoke(ctx, hash, uuid.Nil, uuid.Nil)
}
func (r *PostgresSessionRepository) revoke(ctx context.Context, hash string, userID, sessionID uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var owner uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE id=(SELECT user_id FROM sessions WHERE ($1<>'' AND token_hash=$1) OR (id=$2 AND user_id=$3)) FOR UPDATE`, hash, sessionID, userID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		if hash != "" {
			return nil
		}
		return storage.ErrNotFound
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND (($2<>'' AND token_hash=$2) OR id=$3) AND revoked_at IS NULL`, owner, hash, sessionID)
	if err != nil {
		return err
	}
	if hash == "" && tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return tx.Commit(ctx)
}
func (r *PostgresSessionRepository) RevokeAllByUser(ctx context.Context, userID uuid.UUID) error {
	// Триггер отзывает все полномочия и контексты входа в той же транзакции.
	tag, err := r.pool.Exec(ctx, `UPDATE users SET auth_version=auth_version+1,
		tokens_invalid_before=clock_timestamp(),updated_at=now() WHERE id=$1`, userID)
	if err == nil && tag.RowsAffected() != 1 {
		return storage.ErrNotFound
	}
	return err
}
func (r *PostgresSessionRepository) ListByUser(ctx context.Context, userID uuid.UUID) ([]Session, error) {
	rows, err := r.pool.Query(ctx, `SELECT id,user_id,token_hash,ip,user_agent,expires_at,revoked_at,created_at,auth_time FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() AND last_activity>now()-interval '15 minutes' ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.ID, &s.UserID, &s.TokenHash, &s.IP, &s.UserAgent, &s.ExpiresAt, &s.RevokedAt, &s.CreatedAt, &s.AuthTime); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
func (r *PostgresSessionRepository) RevokeByID(ctx context.Context, userID, sessionID uuid.UUID) error {
	return r.revoke(ctx, "", userID, sessionID)
}
