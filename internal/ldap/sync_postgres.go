package ldap

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
)

func (r *PostgresRepository) pending(ctx context.Context, p Provider) ([]syncUser, error) {
	var lag int64
	if err := r.pool.QueryRow(ctx, `SELECT COALESCE((SELECT EXTRACT(EPOCH FROM now()-coalesce(ldap_synced_at,created_at))::bigint FROM users WHERE source='ldap' AND status='active' AND ldap_provider_id=$1 ORDER BY ldap_synced_at NULLS FIRST,created_at LIMIT 1),0)`, p.ID).Scan(&lag); err != nil {
		return nil, err
	}
	syncLag.Store(lag)
	rows, err := r.pool.Query(ctx, `SELECT id,ldap_object_id,updated_at FROM users WHERE source='ldap' AND status='active' AND ldap_provider_id=$1 AND (ldap_checked_at IS NULL OR ldap_checked_at<now()-interval '1 minute') ORDER BY ldap_checked_at NULLS FIRST,id LIMIT 100`, p.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []syncUser
	for rows.Next() {
		var u syncUser
		if err := rows.Scan(&u.id, &u.key, &u.modified); err != nil {
			return nil, err
		}
		batch = append(batch, u)
	}
	return batch, rows.Err()
}
func (r *PostgresRepository) apply(ctx context.Context, p Provider, u syncUser, item snapshot) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var valid bool
	err = tx.QueryRow(ctx, `SELECT true FROM ldap_providers WHERE id=$1 AND enabled AND updated_at=$2 FOR SHARE`, p.ID, p.UpdatedAt).Scan(&valid)
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1 AND ldap_provider_id=$2 AND ldap_object_id=$3 AND updated_at=$4 AND status='active' AND (ldap_checked_at IS NULL OR ldap_checked_at<now()-interval '1 minute') FOR UPDATE`, u.id, p.ID, u.key, u.modified).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if item.key != "" && item.key != u.key {
		return incomplete
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET ldap_checked_at=clock_timestamp(),ldap_synced_at=CASE WHEN $4 THEN clock_timestamp() ELSE ldap_synced_at END,ldap_dn=COALESCE(NULLIF($2,''),ldap_dn),status=CASE WHEN $3 THEN 'blocked' ELSE status END WHERE id=$1`, u.id, item.dn, item.blocked, item.key != ""); err != nil {
		return err
	}
	if item.key != "" {
		if _, err = tx.Exec(ctx, `DELETE FROM user_groups ug WHERE user_id=$1 AND source='ldap' AND NOT EXISTS (SELECT 1 FROM ldap_group_mappings m WHERE m.provider_id=$2 AND m.group_id=ug.group_id AND m.ldap_group=ANY($3::text[]))`, u.id, p.ID, item.groups); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO user_groups(user_id,group_id,source) SELECT $1,group_id,'ldap' FROM ldap_group_mappings WHERE provider_id=$2 AND ldap_group=ANY($3::text[]) ON CONFLICT DO NOTHING`, u.id, p.ID, item.groups); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
