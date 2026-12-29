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

type Proof struct {
	SID      string
	MFA      bool
	ID, Info map[string]bool
}
type proofKey struct{}

func WithProof(ctx context.Context, p Proof) context.Context {
	return context.WithValue(ctx, proofKey{}, p)
}
func CurrentProof(ctx context.Context) Proof { p, _ := ctx.Value(proofKey{}).(Proof); return p }

type Claims struct {
	Info map[string]bool `json:"userinfo_fields"`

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
