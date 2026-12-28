package rbac

import (
	"context"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"net/http"
)

type SessionPermissionReader interface {
	EffectivePermissions(context.Context, uuid.UUID) ([]string, error)
}

// Пользователь читает только собственные эффективные права; это не API
// управления ролями. Каждая административная мутация отдельно проверяет RBAC.
func RegisterSessionPermissions(r chi.Router, repo SessionPermissionReader, protected func(http.Handler) http.Handler) {
	r.With(protected).Get("/api/v1/auth/permissions", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		id, err := uuid.Parse(auth.IdentityFromContext(r.Context()).UserID)
		if err != nil {
			httpx.Error(w, 401, "invalid session")
			return
		}
		if !auth.IdentityFromContext(r.Context()).MFAVerified {
			httpx.JSON(w, 200, []string{})
			return
		}
		out, err := repo.EffectivePermissions(r.Context(), id)
		if err != nil {
			httpx.Error(w, 503, "permissions unavailable")
			return
		}
		httpx.JSON(w, 200, out)
	})
}

func (r *PostgresRepository) EffectivePermissions(ctx context.Context, userID uuid.UUID) ([]string, error) {
	rows, err := r.pool.Query(ctx, `SELECT DISTINCT p.code FROM permissions p JOIN role_permissions rp ON rp.permission_id=p.id
		WHERE rp.role_id IN (SELECT role_id FROM user_roles WHERE user_id=$1 UNION SELECT gr.role_id FROM user_groups ug JOIN group_roles gr ON gr.group_id=ug.group_id WHERE ug.user_id=$1) ORDER BY p.code`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, err
		}
		out = append(out, code)
	}
	return out, rows.Err()
}
