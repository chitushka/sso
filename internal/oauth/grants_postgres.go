package oauth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"reflect"
	"time"

	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const codeCols = "id,code_hash,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,nonce,expires_at,created_at,used_at,auth_version,auth_time,proof"

func scanCode(row pgx.Row) (AuthorizationCode, error) {
	var c AuthorizationCode
	err := row.Scan(&c.ID, &c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope, &c.CodeChallenge, &c.CodeChallengeMethod, &c.Nonce, &c.ExpiresAt, &c.CreatedAt, &c.UsedAt, &c.AuthVersion, &c.AuthTime, &c.Proof)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, storage.ErrNotFound
	}
	return c, err
}

func (r *PostgresRepository) FindCodeByHash(ctx context.Context, hash string) (AuthorizationCode, error) {
	return scanCode(r.pool.ReadRow(ctx, `SELECT `+codeCols+` FROM oauth_authorization_codes WHERE code_hash=$1`, hash))
}

func (r *PostgresRepository) CreateCode(ctx context.Context, c AuthorizationCode) (AuthorizationCode, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return c, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var active bool
	err = tx.QueryRow(ctx, `SELECT status='active',auth_version FROM users WHERE id=$1 FOR UPDATE`, c.UserID).Scan(&active, &c.AuthVersion)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !active) {
		return c, ErrLoginRequired
	}
	if err != nil {
		return c, err
	}
	var valid bool
	var allowedScopes []string
	err = tx.QueryRow(ctx, `SELECT enabled AND $2=ANY(redirect_uris) AND id=$3,allowed_scopes FROM oauth_clients WHERE client_id=$1 FOR SHARE`, c.ClientID, c.RedirectURI, c.ClientInstanceID).Scan(&valid, &allowedScopes)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return c, ErrInvalidClient
	}
	if err != nil {
		return c, err
	}
	if err := validateScope(c.Scope, allowedScopes); err != nil {
		return c, err
	}
	var sessionID uuid.UUID
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT id,auth_time,clock_timestamp(),mfa_version IS NOT NULL FROM sessions WHERE token_hash=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND last_activity>clock_timestamp()-interval '15 minutes' FOR SHARE`, c.SessionHash, c.UserID).Scan(&sessionID, &c.AuthTime, &now, &c.Proof.MFA)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrLoginRequired
	}
	if err != nil {
		return c, err
	}
	if err := c.Requirements.check(c.AuthTime, c.Started, now, c.Proof.MFA); err != nil {
		return c, err
	}
	if !c.Proof.MFA {
		var required bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mfa_required_users WHERE user_id=$1)`, c.UserID).Scan(&required); err != nil {
			return c, err
		}
		if required {
			return c, errACR
		}
	}
	c.Proof.SID = sessionID.String()
	err = tx.QueryRow(ctx, `INSERT INTO oauth_authorization_codes(code_hash,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,nonce,expires_at,auth_version,auth_time,proof)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+interval '5 minutes',$9,$10,$11) RETURNING id,created_at,expires_at`,
		c.CodeHash, c.ClientID, c.UserID, c.RedirectURI, c.Scope, c.CodeChallenge, c.CodeChallengeMethod, c.Nonce, c.AuthVersion, c.AuthTime, c.Proof).Scan(&c.ID, &c.CreatedAt, &c.ExpiresAt)
	if err != nil {
		return c, err
	}
	return c, tx.Commit(ctx)
}

func (r *PostgresRepository) ExchangeGrant(ctx context.Context, exchange GrantExchange) error {
	t := exchange.RefreshToken
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Все операции над grant и его семьёй сначала блокируют пользователя.
	var valid bool
	err = tx.QueryRow(ctx, `SELECT status='active' AND auth_version=$2 AND ($3 OR NOT EXISTS(SELECT FROM mfa_required_users WHERE user_id=$1)) FROM users WHERE id=$1 FOR UPDATE`, t.UserID, t.AuthVersion, t.Proof.MFA).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return ErrInvalidGrant
	}
	if err != nil {
		return err
	}
	var allowedScopes []string
	err = tx.QueryRow(ctx, `SELECT enabled AND client_secret_hash IS NOT DISTINCT FROM $2::text AND id=$3,allowed_scopes FROM oauth_clients WHERE client_id=$1 FOR SHARE`, t.ClientID, exchange.ClientSecretHash, exchange.ClientInstanceID).Scan(&valid, &allowedScopes)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return ErrInvalidClient
	}
	if err != nil {
		return err
	}
	if err := validateScope(t.Scope, allowedScopes); err != nil {
		return err
	}
	if err := audit.SetActor(ctx, tx, t.UserID); err != nil {
		return err
	}
	switch exchange.GrantType {
	case "authorization_code":
		c, err := scanCode(tx.QueryRow(ctx, `SELECT `+codeCols+` FROM oauth_authorization_codes WHERE code_hash=$1 FOR UPDATE`, exchange.SourceHash))
		if errors.Is(err, storage.ErrNotFound) {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(c.Proof, t.Proof) || c.UserID != t.UserID || c.ClientID != t.ClientID || c.AuthVersion != t.AuthVersion || c.Scope != t.Scope || c.UsedAt != nil || !c.AuthTime.Equal(t.AuthTime) {
			return ErrInvalidGrant
		}
		tag, err := tx.Exec(ctx, `UPDATE oauth_authorization_codes SET used_at=clock_timestamp() WHERE id=$1 AND used_at IS NULL AND expires_at>clock_timestamp()`, c.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidGrant
		}
	case "refresh_token":
		source, err := scanRefreshToken(tx.QueryRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE`, exchange.SourceHash))
		if errors.Is(err, storage.ErrNotFound) {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(source.Proof, t.Proof) || source.UserID != t.UserID || source.ClientID != t.ClientID || source.AuthVersion != t.AuthVersion || source.Scope != t.Scope || source.FamilyID != t.FamilyID || source.RevokedAt != nil || !source.AuthTime.Equal(t.AuthTime) {
			return ErrInvalidGrant
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if !now.Before(source.ExpiresAt) {
			return ErrInvalidGrant
		}
		if source.RotatedAt != nil {
			if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND family_id=$2 AND revoked_at IS NULL`, t.UserID, t.FamilyID); err != nil {
				return err
			}
			// Повтор должен сохранить отзыв семьи, а не откатить его вместе с ошибкой.
			if err := tx.Commit(ctx); err != nil {
				return err
			}
			return ErrRefreshReuse
		}
		tag, err := tx.Exec(ctx, `UPDATE refresh_tokens SET rotated_at=clock_timestamp() WHERE id=$1 AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()`, source.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidGrant
		}
	default:
		return ErrInvalidGrant
	}
	if t.Proof.SID != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO session_clients(sid,client_uuid) SELECT $1,id FROM oauth_clients WHERE client_id=$2 ON CONFLICT DO NOTHING`, t.Proof.SID, t.ClientID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens(token_hash,family_id,user_id,client_id,scope,expires_at,auth_version,auth_time,proof) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.TokenHash, t.FamilyID, t.UserID, t.ClientID, t.Scope, t.ExpiresAt, t.AuthVersion, t.AuthTime, t.Proof); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepository) revokeRefresh(ctx context.Context, userID uuid.UUID, familyID *uuid.UUID) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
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
	if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND ($2::uuid IS NULL OR family_id=$2) AND revoked_at IS NULL`, userID, familyID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
