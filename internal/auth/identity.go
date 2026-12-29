package auth

import (
	"context"
	"time"
)

// Identity представляет пользователя действующей browser-сессии.
// Контракт административных обработчиков не содержит JWT claims.
type Identity struct {
	AuthTime    time.Time
	SessionID   string
	AuthVersion int64
	MFAVerified bool
	UserID      string
	Username    string
	Email       string
	Source      string
}
type identityKey struct{}

func IdentityFromContext(ctx context.Context) *Identity {
	v, _ := ctx.Value(identityKey{}).(*Identity)
	return v
}

func (i *Identity) Recent() bool {
	age := time.Since(i.AuthTime)
	return age >= 0 && age < 5*time.Minute
}
