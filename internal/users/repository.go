package users

import (
	"context"
	"github.com/chitushka/sso/internal/page"
	"time"

	"github.com/google/uuid"
)

type Repository interface {
	Create(ctx context.Context, u User) (User, error)
	UpsertLDAP(ctx context.Context, u User) (User, error)
	FindByID(ctx context.Context, id uuid.UUID) (User, error)
	FindByUsername(ctx context.Context, username string) (User, error)
	List(ctx context.Context, filter page.Query) ([]User, error)
	Update(ctx context.Context, u User) (User, error)
	SetMFA(ctx context.Context, id uuid.UUID, enabled bool, secret string) error
	ConsumeMFACounter(ctx context.Context, id uuid.UUID, counter int64) (bool, error)
	FindByEmail(ctx context.Context, email string) (User, error)
	TouchLastLogin(ctx context.Context, id uuid.UUID) error
	AccessState(ctx context.Context, id uuid.UUID) (active bool, invalidBefore *time.Time, err error)
}
