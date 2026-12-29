package oauth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"time"
)

// Согласие относится к действующему request и экземпляру клиента. Блокировки
// сериализуют запись с отзывом пользователя, удалением клиента и отказом от request.
func (r *PostgresRepository) GrantRequestConsent(ctx context.Context, requestHash, sessionHash string, userID uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var active bool
	err = tx.QueryRow(ctx, `SELECT status='active' FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !active) {
		return ErrLoginRequired
	}
	if err != nil {
		return err
	}
	req, err := scanAuthorizationRequest(tx.QueryRow(ctx, `SELECT `+authorizationRequestCols+` FROM oauth_authorization_requests WHERE request_hash=$1`, requestHash))
	if err != nil {
		return err
	}
	var scopes []string
	err = tx.QueryRow(ctx, `SELECT enabled,allowed_scopes FROM oauth_clients WHERE id=$1 AND client_id=$2 FOR SHARE`, req.ClientInstanceID, req.ClientID).Scan(&active, &scopes)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !active) {
		return ErrInvalidClient
	}
	if err != nil {
		return err
	}
	if err := validateScope(req.Scope, scopes); err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `SELECT true FROM oauth_authorization_requests WHERE request_hash=$1 AND expires_at>clock_timestamp() FOR UPDATE`, requestHash).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidGrant
	}
	if err != nil {
		return err
	}
	var at, now time.Time
	var mfa bool
	err = tx.QueryRow(ctx, `SELECT auth_time,clock_timestamp(),mfa_version IS NOT NULL FROM sessions WHERE user_id=$1 AND token_hash=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND last_activity>clock_timestamp()-interval '15 minutes' FOR SHARE`, userID, sessionHash).Scan(&at, &now, &mfa)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrLoginRequired
	}
	if err != nil {
		return err
	}
	if err := req.Requirements.check(at, req.Started, now, mfa); err != nil {
		return err
	}
	existing := ""
	err = tx.QueryRow(ctx, `SELECT scopes FROM user_consents WHERE user_id=$1 AND client_id=$2`, userID, req.ClientID).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err := audit.SetActor(ctx, tx, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,$3) ON CONFLICT(user_id,client_id) DO UPDATE SET scopes=EXCLUDED.scopes,updated_at=clock_timestamp()`, userID, req.ClientID, mergeScopes(existing, req.Scope)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
