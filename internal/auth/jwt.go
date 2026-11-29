package auth

import (
	"context"
	"time"

	"github.com/chitushka/sso/internal/users"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	TokenTypeOAuthAccess       = "oauth_access"
	TokenTypeClientCredentials = "client_credentials"
)

type Claims struct {
	UserID           string `json:"-"`
	Username         string `json:"username,omitempty"`
	Email            string `json:"email,omitempty"`
	Source           string `json:"source,omitempty"`
	ClientID         string `json:"client_id,omitempty"`
	ClientInstanceID string `json:"client_instance_id,omitempty"`
	Scope            string `json:"scope,omitempty"`
	TokenType        string `json:"token_type"`
	jwt.RegisteredClaims
}

type JWTIssuer interface {
	IssueOAuthAccessToken(ctx context.Context, u users.User, clientID, scope string, clientInstanceID uuid.UUID) (string, time.Time, error)
	IssueClientCredentialsToken(ctx context.Context, u users.User, clientID, scope string) (string, time.Time, error)
}
