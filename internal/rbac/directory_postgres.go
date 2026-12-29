package rbac

import (
	"context"
	"github.com/google/uuid"
)

func (r *PostgresRepository) CountUsers(ctx context.Context) (int64, error) {
	var n int64
	err := r.pool.ReadRow(ctx, `SELECT count(*) FROM users WHERE status<>'deleted'`).Scan(&n)
	return n, err
}
func (r *PostgresRepository) Effective(ctx context.Context, user uuid.UUID) ([]Assignment, error) {
	rows, err := r.pool.Query(ctx, `SELECT p.code,r.code,coalesce(g.code,''),e.source FROM effective_roles e JOIN roles r ON r.id=e.role_id LEFT JOIN groups g ON e.group_id=g.id JOIN role_permissions rp ON rp.role_id=r.id JOIN permissions p ON rp.permission_id=p.id WHERE e.user_id=$1 ORDER BY p.code,r.code,g.code`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Assignment{}
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.Permission, &a.Role, &a.Group, &a.Source); err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}
func (r *PostgresRepository) ApplySelection(ctx context.Context, actor uuid.UUID, op string, ids []uuid.UUID) ([]ExportUser, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT id,username,email,source,status FROM users WHERE id=ANY($1) AND status<>'deleted' ORDER BY id FOR UPDATE`, ids)
	if err != nil {
		return nil, err
	}
	list := []ExportUser{}
	for rows.Next() {
		var a ExportUser
		if err := rows.Scan(&a.ID, &a.Username, &a.Email, &a.Source, &a.Status); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, a)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(list) != len(ids) {
		return nil, errSelection
	}
	switch op {
	case "block":
		for _, u := range list {
			if u.Source != "local" || u.Status != "active" {
				return nil, errSelection
			}
		}
		_, err = tx.Exec(ctx, `UPDATE users SET status='blocked',updated_at=now() WHERE id=ANY($1)`, ids)
	case "revoke":
		_, err = tx.Exec(ctx, `UPDATE users SET auth_version=auth_version+1,updated_at=now() WHERE id=ANY($1)`, ids)
	case "export":
	default:
		return nil, errSelection
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,ip,user_agent)
 SELECT $1,$2,'user',id::text,nullif(current_setting('sso.audit_ip',true),''),nullif(current_setting('sso.audit_user_agent',true),'') FROM users WHERE id=ANY($3)`, actor, "users."+op, ids)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	if op != "export" {
		return nil, nil
	}
	return list, nil
}
