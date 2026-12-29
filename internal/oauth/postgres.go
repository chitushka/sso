package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/page"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct {
	pool   *audit.Database
	hasher auth.PasswordHasher
}

func NewPostgresRepository(pool *pgxpool.Pool, hasher auth.PasswordHasher) *PostgresRepository {
	return &PostgresRepository{pool: audit.NewDatabase(pool), hasher: hasher}
}
func scanClient(row pgx.Row) (Client, error) {
	var c Client
	err := row.Scan(&c.ID, &c.ClientID, &c.ClientSecretHash, &c.Name, &c.Type, &c.RedirectURIs, &c.AllowedScopes, &c.PostLogoutRedirectURIs, &c.BackchannelLogoutURI, &c.SkipConsent, &c.Enabled, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, storage.ErrNotFound
	}
	return c, err
}

const clientCols = "id,client_id,client_secret_hash,name,type,redirect_uris,allowed_scopes,post_logout_redirect_uris,backchannel_logout_uri,skip_consent,enabled,created_at,updated_at"

func secret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func (r *PostgresRepository) CreateClient(ctx context.Context, c Client) (Client, string, error) {
	raw := ""
	var hash *string
	if c.Type == ClientConfidential {
		s, err := secret()
		if err != nil {
			return c, "", err
		}
		h, err := r.hasher.Hash(ctx, s)
		if err != nil {
			return c, "", err
		}
		raw = s
		hash = &h
	}
	row := r.pool.QueryRow(ctx, `INSERT INTO oauth_clients(client_id,client_secret_hash,name,type,redirect_uris,allowed_scopes,post_logout_redirect_uris,backchannel_logout_uri,skip_consent,enabled) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+clientCols, c.ClientID, hash, c.Name, c.Type, c.RedirectURIs, c.AllowedScopes, c.PostLogoutRedirectURIs, c.BackchannelLogoutURI, c.SkipConsent, c.Enabled)
	out, err := scanClient(row)
	return out, raw, err
}
func (r *PostgresRepository) ListClients(ctx context.Context, filter page.Query) ([]Client, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+clientCols+` FROM oauth_clients WHERE strpos(lower(client_id),lower($1))>0 OR strpos(lower(name),lower($1))>0 ORDER BY created_at DESC,id DESC LIMIT NULLIF($2::int,0) OFFSET $3`, filter.Search, filter.Limit, filter.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (r *PostgresRepository) FindClientByClientID(ctx context.Context, clientID string) (Client, error) {
	return scanClient(r.pool.ReadRow(ctx, `SELECT `+clientCols+` FROM oauth_clients WHERE client_id=$1`, clientID))
}
func (r *PostgresRepository) UpdateClient(ctx context.Context, c Client) (Client, error) {
	return scanClient(r.pool.QueryRow(ctx, `UPDATE oauth_clients SET name=$2,redirect_uris=$3,allowed_scopes=$4,post_logout_redirect_uris=$5,backchannel_logout_uri=$6,skip_consent=$7,enabled=$8,updated_at=now() WHERE id=$1 RETURNING `+clientCols, c.ID, c.Name, c.RedirectURIs, c.AllowedScopes, c.PostLogoutRedirectURIs, c.BackchannelLogoutURI, c.SkipConsent, c.Enabled))
}
func (r *PostgresRepository) FindClientByID(ctx context.Context, id uuid.UUID) (Client, error) {
	return scanClient(r.pool.ReadRow(ctx, `SELECT `+clientCols+` FROM oauth_clients WHERE id=$1`, id))
}
func (r *PostgresRepository) RotateClientSecret(ctx context.Context, id uuid.UUID) (Client, string, error) {
	raw, err := secret()
	if err != nil {
		return Client{}, "", err
	}
	hash, err := r.hasher.Hash(ctx, raw)
	if err != nil {
		return Client{}, "", err
	}
	c, err := scanClient(r.pool.QueryRow(ctx, `UPDATE oauth_clients SET client_secret_hash=$2,updated_at=now() WHERE id=$1 AND type='confidential' RETURNING `+clientCols, id, hash))
	return c, raw, err
}
func (r *PostgresRepository) DeleteClient(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return err
}

const refreshCols = "id,token_hash,family_id,user_id,client_id,scope,expires_at,rotated_at,revoked_at,created_at,auth_version,auth_time,proof"

func scanRefreshToken(row pgx.Row) (RefreshToken, error) {
	var t RefreshToken
	err := row.Scan(&t.ID, &t.TokenHash, &t.FamilyID, &t.UserID, &t.ClientID, &t.Scope, &t.ExpiresAt, &t.RotatedAt, &t.RevokedAt, &t.CreatedAt, &t.AuthVersion, &t.AuthTime, &t.Proof)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, storage.ErrNotFound
	}
	return t, err
}
func (r *PostgresRepository) FindRefreshTokenByHash(ctx context.Context, hash string) (RefreshToken, error) {
	return scanRefreshToken(r.pool.ReadRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE token_hash=$1`, hash))
}

func (r *PostgresRepository) RevokeRefreshFamily(ctx context.Context, familyID uuid.UUID) error {
	var userID uuid.UUID
	err := r.pool.ReadRow(ctx, `SELECT user_id FROM refresh_tokens WHERE family_id=$1 LIMIT 1`, familyID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return r.revokeRefresh(ctx, userID, &familyID)
}
func (r *PostgresRepository) RevokeRefreshTokensByUser(ctx context.Context, userID uuid.UUID) error {
	return r.revokeRefresh(ctx, userID, nil)
}
func (r *PostgresRepository) GetConsent(ctx context.Context, userID uuid.UUID, clientID string) (UserConsent, error) {
	var c UserConsent
	err := r.pool.ReadRow(ctx, `SELECT user_id,client_id,scopes,granted_at FROM user_consents WHERE user_id=$1 AND client_id=$2`, userID, clientID).Scan(&c.UserID, &c.ClientID, &c.Scopes, &c.GrantedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, storage.ErrNotFound
	}
	return c, err
}

const authorizationRequestCols = "request_hash,response_type,client_id,redirect_uri,scope,state,code_challenge,code_challenge_method,nonce,expires_at,client_instance_id,requirements,started_at"

func scanAuthorizationRequest(row pgx.Row) (AuthorizationRequest, error) {
	var req AuthorizationRequest
	err := row.Scan(&req.RequestHash, &req.ResponseType, &req.ClientID, &req.RedirectURI, &req.Scope, &req.State, &req.CodeChallenge, &req.CodeChallengeMethod, &req.Nonce, &req.ExpiresAt, &req.ClientInstanceID, &req.Requirements, &req.Started)
	if errors.Is(err, pgx.ErrNoRows) {
		return req, storage.ErrNotFound
	}
	return req, err
}

func (r *PostgresRepository) CreateAuthorizationRequest(ctx context.Context, req AuthorizationRequest) error {
	_, err := r.pool.Exec(ctx, `INSERT INTO oauth_authorization_requests(request_hash,response_type,client_id,redirect_uri,scope,state,code_challenge,code_challenge_method,nonce,expires_at,client_instance_id,requirements)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, req.RequestHash, req.ResponseType, req.ClientID, req.RedirectURI, req.Scope, req.State, req.CodeChallenge, req.CodeChallengeMethod, req.Nonce, req.ExpiresAt, req.ClientInstanceID, req.Requirements)
	return err
}

func (r *PostgresRepository) FindAuthorizationRequest(ctx context.Context, hash string) (AuthorizationRequest, error) {
	return scanAuthorizationRequest(r.pool.ReadRow(ctx, `SELECT `+authorizationRequestCols+` FROM oauth_authorization_requests WHERE request_hash=$1 AND expires_at>now()`, hash))
}

// ConsumeAuthorizationRequest атомарно удаляет одноразовый контекст. Это не
// позволяет параллельным запросам выпустить два кода авторизации.
func (r *PostgresRepository) ConsumeAuthorizationRequest(ctx context.Context, hash string) (AuthorizationRequest, error) {
	return scanAuthorizationRequest(r.pool.QueryRow(ctx, `DELETE FROM oauth_authorization_requests WHERE request_hash=$1 AND expires_at>now() RETURNING `+authorizationRequestCols, hash))
}
