package oauth

import (
	"github.com/chitushka/sso/internal/auth"
	"github.com/google/uuid"
	"time"
)

type ClientType string

const (
	ClientConfidential ClientType = "confidential"
	ClientPublic       ClientType = "public"
)

type Client struct {
	ID                     uuid.UUID  `json:"id"`
	ClientID               string     `json:"client_id"`
	ClientSecretHash       *string    `json:"-"`
	Name                   string     `json:"name"`
	Type                   ClientType `json:"type"`
	RedirectURIs           []string   `json:"redirect_uris"`
	AllowedScopes          []string   `json:"allowed_scopes"`
	PostLogoutRedirectURIs []string   `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI   string     `json:"backchannel_logout_uri"`
	SkipConsent            bool       `json:"skip_consent"`
	Enabled                bool       `json:"enabled"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}
type UserConsent struct {
	UserID    uuid.UUID `json:"user_id"`
	ClientID  string    `json:"client_id"`
	Scopes    string    `json:"scopes"`
	GrantedAt time.Time `json:"granted_at"`
}
type RefreshToken struct {
	Proof       auth.Proof
	AuthTime    time.Time
	ID          uuid.UUID
	TokenHash   string
	FamilyID    uuid.UUID
	UserID      uuid.UUID
	ClientID    string
	Scope       string
	ExpiresAt   time.Time
	RotatedAt   *time.Time
	RevokedAt   *time.Time
	CreatedAt   time.Time
	AuthVersion int64
}
type AuthorizationCode struct {
	Requirements        Requirements
	Started             time.Time
	Proof               auth.Proof
	AuthTime            time.Time
	ClientInstanceID    uuid.UUID
	ID                  uuid.UUID
	CodeHash            string
	ClientID            string
	UserID              uuid.UUID
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAt           time.Time
	UsedAt              *time.Time
	CreatedAt           time.Time
	AuthVersion         int64
	// SessionHash передаётся только при создании кода и повторно проверяется в БД.
	SessionHash string
}

// GrantExchange атомарно заменяет исходный grant новым refresh-токеном.
// Хеш секрета клиента — снимок успешно проверенных учётных данных клиента.
type GrantExchange struct {
	ClientInstanceID uuid.UUID
	GrantType        string
	SourceHash       string
	ClientSecretHash *string
	RefreshToken     RefreshToken
}

// AuthorizationRequest хранит неизменяемый контекст интерактивной авторизации.
// Браузеру передаётся только случайный одноразовый идентификатор, а не исходные
// OAuth-параметры, поэтому их нельзя подменить между входом и согласием.
type AuthorizationRequest struct {
	Requirements        Requirements
	Started             time.Time
	ClientInstanceID    uuid.UUID
	RequestHash         string
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAt           time.Time
}
