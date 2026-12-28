package auth

import "context"

// Identity представляет пользователя действующей browser-сессии.
// Контракт административных обработчиков не содержит JWT claims.
type Identity struct {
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
