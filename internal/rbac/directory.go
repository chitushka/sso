package rbac

import (
	"context"
	"errors"
	"github.com/google/uuid"
)

type Assignment struct {
	Permission string `json:"permission"`
	Role       string `json:"role"`
	Group      string `json:"group"`
	Source     string `json:"source"`
}
type ExportUser struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
	Email    string    `json:"email"`
	Source   string    `json:"source"`
	Status   string    `json:"status"`
}
type Directory interface {
	CountUsers(context.Context) (int64, error)
	Effective(context.Context, uuid.UUID) ([]Assignment, error)
	ApplySelection(context.Context, uuid.UUID, string, []uuid.UUID) ([]ExportUser, error)
}
type Selection struct {
	IDs []uuid.UUID `json:"ids"`
}

var errSelection = errors.New("неверный список пользователей")

func (s Selection) apply(ctx context.Context, d Directory, actor uuid.UUID, op string) ([]ExportUser, error) {
	if len(s.IDs) == 0 || len(s.IDs) > 100 {
		return nil, errSelection
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range s.IDs {
		if id == uuid.Nil || seen[id] || id == actor && op != "export" {
			return nil, errSelection
		}
		seen[id] = true
	}
	return d.ApplySelection(ctx, actor, op, s.IDs)
}
