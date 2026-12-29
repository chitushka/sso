package fido

import (
	"context"
	"github.com/chitushka/sso/internal/audit"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Postgres struct{ db *audit.Database }

func NewPostgres(p *pgxpool.Pool) *Postgres { return &Postgres{audit.NewDatabase(p)} }
func (r *Postgres) load(ctx context.Context, b binding) (owner, []Key, error) {
	u := owner{ID: b.User}
	keys := []Key{}
	err := r.db.ReadRow(ctx, `SELECT username FROM users WHERE id=$1 AND auth_version=$2 AND mfa_enabled AND status='active'`, b.User, b.Version).Scan(&u.Name)
	if err != nil {
		return u, nil, err
	}
	rows, err := r.db.Query(ctx, `SELECT id,created_at,credential FROM security_keys WHERE user_id=$1 ORDER BY created_at`, b.User)
	if err != nil {
		return u, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key Key
		var c webauthn.Credential
		if err = rows.Scan(&key.ID, &key.Created, &c); err != nil {
			return u, nil, err
		}
		keys = append(keys, key)
		u.Credentials = append(u.Credentials, c)
	}
	return u, keys, rows.Err()
}
func (r *Postgres) begin(ctx context.Context, b binding, d *webauthn.SessionData) error {
	_, err := r.db.Exec(ctx, `INSERT INTO key_challenges(binding,user_id,auth_version,ceremony) VALUES($1,$2,$3,$4)
 ON CONFLICT(binding) DO UPDATE SET ceremony=excluded.ceremony,expires_at=excluded.expires_at,auth_version=excluded.auth_version`, b.Hash, b.User, b.Version, d)
	return err
}
func (r *Postgres) consume(ctx context.Context, b binding) (webauthn.SessionData, error) {
	var d webauthn.SessionData
	err := r.db.QueryRow(ctx, `DELETE FROM key_challenges WHERE binding=$1 AND user_id=$2 AND auth_version=$3 AND expires_at>clock_timestamp() RETURNING ceremony`, b.Hash, b.User, b.Version).Scan(&d)
	return d, err
}
func (r *Postgres) save(ctx context.Context, b binding, c *webauthn.Credential, previous uint32) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var active bool
	if err = tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1 AND auth_version=$2 AND mfa_enabled AND status='active' FOR UPDATE`, b.User, b.Version).Scan(&active); err != nil {
		return err
	}
	if b.Register {
		tag, e := tx.Exec(ctx, `INSERT INTO security_keys(user_id,credential_id,credential) SELECT $1,$2,$3 WHERE (SELECT count(*) FROM security_keys WHERE user_id=$1)<10`, b.User, c.ID, c)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
	} else {
		var old webauthn.Credential
		if err = tx.QueryRow(ctx, `SELECT credential FROM security_keys WHERE user_id=$1 AND credential_id=$2 FOR UPDATE`, b.User, c.ID).Scan(&old); err != nil {
			return err
		}
		if old.Authenticator.SignCount != previous {
			return pgx.ErrNoRows
		}
		if _, err = tx.Exec(ctx, `UPDATE security_keys SET credential=$3 WHERE user_id=$1 AND credential_id=$2`, b.User, c.ID, c); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
func (r *Postgres) remove(ctx context.Context, b binding, id uuid.UUID) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE users SET auth_version=auth_version+1 WHERE id=$1 AND auth_version=$2 AND mfa_enabled`, b.User, b.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	tag, err = tx.Exec(ctx, `DELETE FROM security_keys WHERE user_id=$1 AND id=$2`, b.User, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return tx.Commit(ctx)
}
