package users

import (
	"context"
	"errors"
	"time"

	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct{ pool *pgxpool.Pool }

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}
func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Status, &u.Source, &u.FirstName, &u.LastName, &u.Attributes, &u.EmailVerified, &u.MFAEnabled, &u.MFASecret, &u.MFALastUsedCounter, &u.LDAPProviderID, &u.LDAPDN, &u.TokensInvalidBefore, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, storage.ErrNotFound
	}
	if u.Attributes == nil {
		u.Attributes = map[string]string{}
	}
	return u, err
}

const userCols = "id,username,email,password_hash,status,source,first_name,last_name,attributes,email_verified,mfa_enabled,mfa_secret,mfa_last_used_counter,ldap_provider_id,ldap_dn,tokens_invalid_before,created_at,updated_at,last_login_at"

func (r *PostgresRepository) Create(ctx context.Context, u User) (User, error) {
	if u.Attributes == nil {
		u.Attributes = map[string]string{}
	}
	row := r.pool.QueryRow(ctx, `INSERT INTO users(username,email,password_hash,status,source,first_name,last_name,attributes,ldap_provider_id,ldap_dn) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+userCols, u.Username, u.Email, u.PasswordHash, u.Status, u.Source, u.FirstName, u.LastName, u.Attributes, u.LDAPProviderID, u.LDAPDN)
	x, err := scanUser(row)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return x, storage.ErrConflict
		}
		return x, err
	}
	return x, nil
}
func (r *PostgresRepository) CreatePending(ctx context.Context, u User, tokenHash string, expiresAt time.Time) (User, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return r.createPending(ctx, tx, u, tokenHash, expiresAt)
}

func (r *PostgresRepository) createPending(ctx context.Context, tx pgx.Tx, u User, tokenHash string, expiresAt time.Time) (User, error) {
	if u.Attributes == nil {
		u.Attributes = map[string]string{}
	}
	query := `INSERT INTO users(username,email,password_hash,status,source,first_name,last_name,attributes)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING ` + userCols
	out, err := scanUser(tx.QueryRow(ctx, query, u.Username, u.Email, u.PasswordHash,
		u.Status, u.Source, u.FirstName, u.LastName, u.Attributes))
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return User{}, storage.ErrConflict
		}
		return User{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at)
		VALUES($1,'email_verify',$2,$3)`, out.ID, tokenHash, expiresAt); err != nil {
		return User{}, err
	}
	return out, tx.Commit(ctx)
}

func (r *PostgresRepository) UpsertLDAP(ctx context.Context, u User) (User, error) {
	if u.LDAPProviderID == nil || u.LDAPDN == nil || *u.LDAPDN == "" {
		return User{}, errors.New("ldap provider and immutable dn are required")
	}
	row := r.pool.QueryRow(ctx, `INSERT INTO users(username,email,password_hash,status,source,ldap_provider_id,ldap_dn) VALUES($1,$2,NULL,$3,'ldap',$4,$5) ON CONFLICT (ldap_provider_id, lower(ldap_dn)) WHERE source='ldap' DO UPDATE SET username=EXCLUDED.username,email=EXCLUDED.email,updated_at=now() RETURNING `+userCols, u.Username, u.Email, u.Status, u.LDAPProviderID, u.LDAPDN)
	return scanUser(row)
}
func (r *PostgresRepository) FindByID(ctx context.Context, id uuid.UUID) (User, error) {
	return scanUser(r.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
}
func (r *PostgresRepository) FindByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(r.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE lower(username)=$1`, NormalizeUsername(username)))
}
func (r *PostgresRepository) FindByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(r.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE lower(email)=lower($1) AND status <> 'deleted' ORDER BY created_at ASC LIMIT 1`, email))
}
func (r *PostgresRepository) List(ctx context.Context, limit, offset int) ([]User, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (r *PostgresRepository) Update(ctx context.Context, u User) (User, error) {
	if u.Attributes == nil {
		u.Attributes = map[string]string{}
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var current Status
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id=$1 FOR UPDATE`, u.ID).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, storage.ErrNotFound
		}
		return User{}, err
	}
	if current == StatusDeleted && u.Status != StatusDeleted {
		return User{}, ErrDeletedUserRestore
	}

	out, err := scanUser(tx.QueryRow(ctx, `UPDATE users
SET username=$2,email=$3,status=$4,first_name=$5,last_name=$6,attributes=$7,
    tokens_invalid_before=CASE WHEN $4 <> 'active' THEN now() ELSE tokens_invalid_before END,
    updated_at=now()
WHERE id=$1 RETURNING `+userCols, u.ID, u.Username, u.Email, u.Status, u.FirstName, u.LastName, u.Attributes))
	if err != nil {
		return User{}, err
	}
	if u.Status != StatusActive {
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, u.ID); err != nil {
			return User{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, u.ID); err != nil {
			return User{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE oauth_authorization_codes SET used_at=now() WHERE user_id=$1 AND used_at IS NULL`, u.ID); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return out, nil
}
func (r *PostgresRepository) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET email_verified=$2,updated_at=now() WHERE id=$1`, id, verified)
	return err
}
func (r *PostgresRepository) SetMFA(ctx context.Context, id uuid.UUID, enabled bool, secret string) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET mfa_enabled=$2,mfa_secret=$3,updated_at=now() WHERE id=$1`, id, enabled, secret)
	return err
}
func (r *PostgresRepository) SetPasswordHash(ctx context.Context, id uuid.UUID, hash string) error {
	tag, err := r.pool.Exec(ctx, `UPDATE users SET password_hash=$2,updated_at=now() WHERE id=$1`, id, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}
func (r *PostgresRepository) TouchLastLogin(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// InvalidateTokens revokes every access token already issued to the user by
// advancing tokens_invalid_before to now(). Admin authentication and OAuth
// introspection both reject older user tokens.
func (r *PostgresRepository) InvalidateTokens(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET tokens_invalid_before=now(),updated_at=now() WHERE id=$1`, id)
	return err
}

// AccessState returns whether the account is still active and the cutoff before
// which all of its user-delegated access tokens are void.
func (r *PostgresRepository) AccessState(ctx context.Context, id uuid.UUID) (bool, *time.Time, error) {
	var status Status
	var t *time.Time
	err := r.pool.QueryRow(ctx, `SELECT status, tokens_invalid_before FROM users WHERE id=$1`, id).Scan(&status, &t)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, storage.ErrNotFound
	}
	if err != nil {
		return false, nil, err
	}
	return status == StatusActive, t, nil
}

// ConsumeMFACounter atomically spends a TOTP time-step to prevent concurrent replay.
func (r *PostgresRepository) ConsumeMFACounter(ctx context.Context, id uuid.UUID, counter int64) (bool, error) {
	tag, err := r.pool.Exec(ctx, `UPDATE users SET mfa_last_used_counter=$2 WHERE id=$1 AND mfa_last_used_counter < $2`, id, counter)
	return err == nil && tag.RowsAffected() == 1, err
}
func (r *PostgresRepository) Count(ctx context.Context) (int64, error) {
	var c int64
	err := r.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&c)
	return c, err
}
