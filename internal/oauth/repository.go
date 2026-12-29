package oauth

import (
	"context"
	"github.com/chitushka/sso/internal/page"

	"github.com/google/uuid"
)

type Repository interface {
	CreateClient(ctx context.Context, c Client) (Client, string, error)
	ListClients(ctx context.Context, filter page.Query) ([]Client, error)
	FindClientByClientID(ctx context.Context, clientID string) (Client, error)
	FindClientByID(ctx context.Context, id uuid.UUID) (Client, error)
	UpdateClient(ctx context.Context, c Client) (Client, error)
	RotateClientSecret(ctx context.Context, id uuid.UUID) (Client, string, error)
	DeleteClient(ctx context.Context, id uuid.UUID) error
	CreateCode(ctx context.Context, c AuthorizationCode) (AuthorizationCode, error)
	FindCodeByHash(ctx context.Context, hash string) (AuthorizationCode, error)
	CreateAuthorizationRequest(ctx context.Context, req AuthorizationRequest) error
	FindAuthorizationRequest(ctx context.Context, hash string) (AuthorizationRequest, error)
	ConsumeAuthorizationRequest(ctx context.Context, hash string) (AuthorizationRequest, error)
	FindRefreshTokenByHash(ctx context.Context, hash string) (RefreshToken, error)
	ExchangeGrant(ctx context.Context, exchange GrantExchange) error
	RevokeRefreshFamily(ctx context.Context, familyID uuid.UUID) error
	RevokeRefreshTokensByUser(ctx context.Context, userID uuid.UUID) error
	RevokeForLogout(ctx context.Context, userID uuid.UUID, sessionHash, sid string) error
	GetConsent(ctx context.Context, userID uuid.UUID, clientID string) (UserConsent, error)
	GrantRequestConsent(ctx context.Context, requestHash, sessionHash string, userID uuid.UUID) error
}
