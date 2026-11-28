package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
)

const MFALoginTTL = 5 * time.Minute

// MFALogin хранит подтверждение первого фактора без исходного токена и пароля.
type MFALogin struct {
	TokenHash   string
	UserID      uuid.UUID
	AuthVersion int64
}

type MFALoginRepository interface {
	CreateMFALogin(ctx context.Context, pending MFALogin) error
	FindMFALogin(ctx context.Context, tokenHash string) (MFALogin, error)
}
