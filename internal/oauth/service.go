package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/chitushka/sso/internal/page"
	"net/url"
	"strings"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type IDTokenIssuer interface {
	IssueIDToken(ctx context.Context, u users.User, clientID, nonce, scope string, authTime time.Time) (string, error)
}
type TokenVerifier interface {
	VerifyOAuthAccessToken(ctx context.Context, token, audience string) (*auth.Claims, error)
}

// IDTokenVerifier проверяет назначение hint, subject и аудиторию.
type IDTokenVerifier interface {
	VerifyIDToken(ctx context.Context, raw string) (sub, clientID, sid string, err error)
}

type Service struct {
	clientLimit func(context.Context, string, string) (bool, error)
	repo        Repository
	users       users.Repository
	sessions    auth.SessionRepository
	tokens      auth.JWTIssuer
	audit       audit.Repository
	secrets     auth.PasswordHasher
	idTokens    IDTokenIssuer
	verifier    TokenVerifier
	idVerifier  IDTokenVerifier
	refreshTTL  time.Duration
}

var (
	ErrInvalidClient        = errors.New("invalid client credentials")
	ErrInvalidScope         = errors.New("invalid_scope")
	ErrInvalidGrant         = errors.New("invalid_grant")
	ErrConsentRequired      = errors.New("consent_required")
	ErrInvalidRedirect      = errors.New("invalid post_logout_redirect_uri")
	ErrLoginRequired        = errors.New("login required")
	ErrRefreshReuse         = errors.New("refresh token reused")
	ErrInvalidLogoutHint    = errors.New("invalid logout hint")
	ErrAuthorizationRequest = errors.New("invalid or expired authorization request")
)

func NewService(repo Repository, users users.Repository, sessions auth.SessionRepository, tokens auth.JWTIssuer, audit audit.Repository, secrets auth.PasswordHasher) *Service {
	return &Service{repo: repo, users: users, sessions: sessions, tokens: tokens, audit: audit, secrets: secrets, refreshTTL: 720 * time.Hour}
}
func (s *Service) WithIDTokenIssuer(i IDTokenIssuer) *Service     { s.idTokens = i; return s }
func (s *Service) WithTokenVerifier(v TokenVerifier) *Service     { s.verifier = v; return s }
func (s *Service) WithRefreshTTL(d time.Duration) *Service        { s.refreshTTL = d; return s }
func (s *Service) WithIDTokenVerifier(v IDTokenVerifier) *Service { s.idVerifier = v; return s }

type CreateClientInput struct {
	ClientID               string     `json:"client_id"`
	Name                   string     `json:"name"`
	Type                   ClientType `json:"type"`
	RedirectURIs           []string   `json:"redirect_uris"`
	AllowedScopes          []string   `json:"allowed_scopes"`
	PostLogoutRedirectURIs []string   `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI   string     `json:"backchannel_logout_uri"`
	SkipConsent            bool       `json:"skip_consent"`
	Enabled                bool       `json:"enabled"`
}
type CreateClientResult struct {
	Client       Client `json:"client"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// nonNil keeps pgx from encoding omitted JSON arrays as NULL into NOT NULL
// TEXT[] columns.
func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func (s *Service) CreateClient(ctx context.Context, in CreateClientInput) (CreateClientResult, error) {
	if in.Type == "" {
		in.Type = ClientConfidential
	}
	if err := validateClientURLs(in.Type, in.RedirectURIs, in.PostLogoutRedirectURIs, in.BackchannelLogoutURI); err != nil {
		return CreateClientResult{}, err
	}
	c, sec, err := s.repo.CreateClient(ctx, Client{ClientID: in.ClientID, Name: in.Name, Type: in.Type, RedirectURIs: nonNil(in.RedirectURIs), AllowedScopes: nonNil(in.AllowedScopes), PostLogoutRedirectURIs: nonNil(in.PostLogoutRedirectURIs), BackchannelLogoutURI: in.BackchannelLogoutURI, SkipConsent: in.SkipConsent, Enabled: in.Enabled})
	if err != nil {
		return CreateClientResult{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "oauth_client_created", TargetType: "oauth_client", TargetID: c.ClientID})
	return CreateClientResult{Client: c, ClientSecret: sec}, nil
}
func (s *Service) GetClient(ctx context.Context, id uuid.UUID) (Client, error) {
	return s.repo.FindClientByID(ctx, id)
}
func (s *Service) ListClients(ctx context.Context, filter page.Query) ([]Client, error) {
	return s.repo.ListClients(ctx, filter)
}

type UpdateClientInput struct {
	Name                   string   `json:"name"`
	RedirectURIs           []string `json:"redirect_uris"`
	AllowedScopes          []string `json:"allowed_scopes"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI   string   `json:"backchannel_logout_uri"`
	SkipConsent            bool     `json:"skip_consent"`
	Enabled                bool     `json:"enabled"`
}

func (s *Service) UpdateClient(ctx context.Context, id uuid.UUID, in UpdateClientInput) (Client, error) {
	current, err := s.repo.FindClientByID(ctx, id)
	if err != nil {
		return Client{}, err
	}
	if err := validateClientURLs(current.Type, in.RedirectURIs, in.PostLogoutRedirectURIs, in.BackchannelLogoutURI); err != nil {
		return Client{}, err
	}
	c, err := s.repo.UpdateClient(ctx, Client{ID: id, Name: in.Name, RedirectURIs: nonNil(in.RedirectURIs), AllowedScopes: nonNil(in.AllowedScopes), PostLogoutRedirectURIs: nonNil(in.PostLogoutRedirectURIs), BackchannelLogoutURI: in.BackchannelLogoutURI, SkipConsent: in.SkipConsent, Enabled: in.Enabled})
	if err != nil {
		return Client{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "oauth_client_updated", TargetType: "oauth_client", TargetID: c.ClientID})
	return c, nil
}
func (s *Service) RotateClientSecret(ctx context.Context, id uuid.UUID) (CreateClientResult, error) {
	c, raw, err := s.repo.RotateClientSecret(ctx, id)
	if err != nil {
		return CreateClientResult{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "oauth_client_secret_rotated", TargetType: "oauth_client", TargetID: c.ClientID})
	return CreateClientResult{Client: c, ClientSecret: raw}, nil
}
func (s *Service) DeleteClient(ctx context.Context, id uuid.UUID) error {
	if err := s.repo.DeleteClient(ctx, id); err != nil {
		return err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "oauth_client_deleted", TargetType: "oauth_client", TargetID: id.String()})
	return nil
}

type AuthorizeInput struct {
	Requirements                                                                                               Requirements
	Started                                                                                                    time.Time
	ResponseType, ClientID, RedirectURI, Scope, State, CodeChallenge, CodeChallengeMethod, Nonce, SessionToken string
}
type AuthorizeResult struct {
	Redirect string `json:"redirect"`
	Code     string `json:"code"`
	State    string `json:"state,omitempty"`
}

func (s *Service) validateAuthorization(ctx context.Context, in AuthorizeInput) (Client, error) {
	c, err := s.repo.FindClientByClientID(ctx, in.ClientID)
	if err != nil {
		return Client{}, err
	}
	if !c.Enabled {
		return Client{}, errors.New("client disabled")
	}
	if !contains(c.RedirectURIs, in.RedirectURI) {
		return Client{}, errors.New("invalid redirect_uri")
	}
	if in.ResponseType != "code" {
		return Client{}, errors.New("unsupported response_type")
	}
	if err := validateScope(in.Scope, c.AllowedScopes); err != nil {
		return Client{}, err
	}
	if c.Type == ClientPublic && (in.CodeChallenge == "" || in.CodeChallengeMethod != "S256") {
		return Client{}, errors.New("PKCE S256 required")
	}
	return c, nil
}

func (s *Service) authorizationSubject(ctx context.Context, in AuthorizeInput) (Client, uuid.UUID, error) {
	c, err := s.validateAuthorization(ctx, in)
	if err != nil {
		return Client{}, uuid.Nil, err
	}
	if in.Requirements.Invalid {
		return c, uuid.Nil, errRequirements
	}
	userID, err := s.checkedSession(ctx, in.SessionToken, in.Requirements, in.Started)
	if err != nil {
		return c, uuid.Nil, err
	}
	if !c.SkipConsent {
		granted := ""
		if consent, cerr := s.repo.GetConsent(ctx, userID, c.ClientID); cerr == nil {
			granted = consent.Scopes
		}
		if !scopeCovered(in.Scope, granted) {
			return c, uuid.Nil, ErrConsentRequired
		}
	}
	return c, userID, nil
}

func (s *Service) issueAuthorization(ctx context.Context, c Client, userID uuid.UUID, in AuthorizeInput) (AuthorizeResult, error) {
	raw, hash, err := newCode()
	if err != nil {
		return AuthorizeResult{}, err
	}
	_, err = s.repo.CreateCode(ctx, AuthorizationCode{Requirements: in.Requirements, Started: in.Started, Proof: auth.Proof{ID: in.Requirements.ID, Info: in.Requirements.Info}, ClientInstanceID: c.ID, CodeHash: hash, ClientID: c.ClientID, UserID: userID, SessionHash: auth.HashSessionToken(in.SessionToken), RedirectURI: in.RedirectURI, Scope: in.Scope, CodeChallenge: in.CodeChallenge, CodeChallengeMethod: in.CodeChallengeMethod, Nonce: in.Nonce, ExpiresAt: time.Now().Add(5 * time.Minute)})
	if err != nil {
		return AuthorizeResult{}, err
	}
	u, _ := url.Parse(in.RedirectURI)
	q := u.Query()
	q.Set("code", raw)
	if in.State != "" {
		q.Set("state", in.State)
	}
	u.RawQuery = q.Encode()
	return AuthorizeResult{Redirect: u.String(), Code: raw, State: in.State}, nil
}

func authorizationInput(req AuthorizationRequest, sessionToken string) AuthorizeInput {
	return AuthorizeInput{Requirements: req.Requirements, Started: req.Started, ResponseType: req.ResponseType, ClientID: req.ClientID, RedirectURI: req.RedirectURI, Scope: req.Scope, State: req.State, CodeChallenge: req.CodeChallenge, CodeChallengeMethod: req.CodeChallengeMethod, Nonce: req.Nonce, SessionToken: sessionToken}
}

func interactionRedirect(raw string, err error, hint string) string {
	resume := "/oauth2/authorize?request=" + url.QueryEscape(raw)
	if errors.Is(err, ErrLoginRequired) {
		target := "/login?continue=" + url.QueryEscape(resume)
		if hint != "" {
			target += "#login_hint=" + url.QueryEscape(hint)
		}
		return target
	}
	return "/consent?request=" + url.QueryEscape(raw)
}

func (s *Service) saveAuthorizationRequest(ctx context.Context, in AuthorizeInput, client Client) (string, error) {
	raw, hash, err := newCode()
	if err != nil {
		return "", err
	}
	req := AuthorizationRequest{Requirements: in.Requirements, ClientInstanceID: client.ID, RequestHash: hash, ResponseType: in.ResponseType, ClientID: in.ClientID, RedirectURI: in.RedirectURI, Scope: in.Scope, State: in.State, CodeChallenge: in.CodeChallenge, CodeChallengeMethod: in.CodeChallengeMethod, Nonce: in.Nonce, ExpiresAt: time.Now().Add(10 * time.Minute)}
	if err := s.repo.CreateAuthorizationRequest(ctx, req); err != nil {
		return "", err
	}
	return raw, nil
}

// StartAuthorization либо завершает запрос немедленно, либо сохраняет его
// неизменяемый контекст и возвращает локальную страницу входа или согласия.
func (s *Service) StartAuthorization(ctx context.Context, in AuthorizeInput) (AuthorizeResult, error) {
	c, userID, err := s.authorizationSubject(ctx, in)
	if err == nil {
		return s.issueAuthorization(ctx, c, userID, in)
	}
	if !errors.Is(err, ErrLoginRequired) && !errors.Is(err, ErrConsentRequired) {
		return AuthorizeResult{}, err
	}
	if in.Requirements.Prompt == "none" {
		return AuthorizeResult{}, err
	}
	raw, saveErr := s.saveAuthorizationRequest(ctx, in, c)
	if saveErr != nil {
		return AuthorizeResult{}, saveErr
	}
	return AuthorizeResult{Redirect: interactionRedirect(raw, err, in.Requirements.LoginHint)}, nil
}

// ResumeAuthorization загружает параметры только из серверного одноразового
// контекста. Значения из query string после входа не используются.
func (s *Service) ResumeAuthorization(ctx context.Context, raw, sessionToken string) (AuthorizeResult, error) {
	hash := hashCode(raw)
	req, err := s.repo.FindAuthorizationRequest(ctx, hash)
	if errors.Is(err, storage.ErrNotFound) {
		return AuthorizeResult{}, ErrAuthorizationRequest
	}
	if err != nil {
		return AuthorizeResult{}, err
	}
	in := authorizationInput(req, sessionToken)
	c, userID, err := s.authorizationSubject(ctx, in)
	if c.ID != req.ClientInstanceID {
		return AuthorizeResult{}, ErrInvalidClient
	}
	if errors.Is(err, ErrLoginRequired) || errors.Is(err, ErrConsentRequired) {
		return AuthorizeResult{Redirect: interactionRedirect(raw, err, in.Requirements.LoginHint)}, nil
	}
	if err != nil {
		return AuthorizeResult{}, err
	}
	if _, err := s.repo.ConsumeAuthorizationRequest(ctx, hash); err != nil {
		return AuthorizeResult{}, ErrAuthorizationRequest
	}
	return s.issueAuthorization(ctx, c, userID, in)
}

func authorizationErrorDetails(err error) (string, string) {
	switch {
	case errors.Is(err, errRequirements):
		return "invalid_request", "invalid authentication requirements"
	case errors.Is(err, ErrLoginRequired):
		return "login_required", "authentication required"
	case errors.Is(err, ErrConsentRequired):
		return "consent_required", "consent required"
	case errors.Is(err, errACR):
		return "unmet_authentication_requirements", "authentication requirements not met"
	case errors.Is(err, ErrInvalidScope):
		return "invalid_scope", "requested scope is not allowed for this client"
	case err != nil && err.Error() == "unsupported response_type":
		return "unsupported_response_type", "response_type is not supported"
	case err != nil && err.Error() == "PKCE S256 required":
		return "invalid_request", "PKCE S256 is required for public clients"
	case errors.Is(err, storage.ErrNotFound), err != nil && (err.Error() == "client disabled" || err.Error() == "invalid redirect_uri" || err.Error() == "invalid or expired authorization request"):
		return "invalid_request", "authorization request is invalid or expired"
	default:
		return "server_error", "authorization request could not be processed"
	}
}

func authorizationErrorURL(in AuthorizeInput, code, description string) string {
	u, _ := url.Parse(in.RedirectURI)
	q := u.Query()
	q.Set("error", code)
	q.Set("error_description", description)
	if in.State != "" {
		q.Set("state", in.State)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// AuthorizationErrorRedirect возвращает redirect только после повторной
// проверки зарегистрированного redirect_uri.
func (s *Service) AuthorizationErrorRedirect(ctx context.Context, in AuthorizeInput, err error) (string, bool) {
	c, findErr := s.repo.FindClientByClientID(ctx, in.ClientID)
	if findErr != nil || !c.Enabled || !contains(c.RedirectURIs, in.RedirectURI) {
		return "", false
	}
	code, description := authorizationErrorDetails(err)
	return authorizationErrorURL(in, code, description), true
}

func (s *Service) AuthorizationRequestErrorRedirect(ctx context.Context, raw string, err error) (string, bool) {
	req, findErr := s.repo.FindAuthorizationRequest(ctx, hashCode(raw))
	if findErr != nil {
		return "", false
	}
	return s.AuthorizationErrorRedirect(ctx, authorizationInput(req, ""), err)
}

type TokenInput struct {
	GrantType, Code, RedirectURI, ClientID, ClientSecret, CodeVerifier, RefreshToken, Scope string
}
type TokenResult struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Service) Token(ctx context.Context, in TokenInput) (TokenResult, error) {
	switch in.GrantType {
	case "authorization_code":
		return s.codeGrant(ctx, in)
	case "refresh_token":
		return s.refreshGrant(ctx, in)
	case "client_credentials":
		return s.clientCredentialsGrant(ctx, in)
	default:
		return TokenResult{}, errors.New("unsupported grant_type")
	}
}

// clientCredentialsGrant issues a service-account token: sub is the client's
// internal id, no refresh or ID token.
func (s *Service) clientCredentialsGrant(ctx context.Context, in TokenInput) (TokenResult, error) {
	c, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret, "token")
	if err != nil {
		return TokenResult{}, err
	}
	if c.Type != ClientConfidential {
		return TokenResult{}, ErrInvalidClient
	}
	if err := validateScope(in.Scope, c.AllowedScopes); err != nil {
		return TokenResult{}, err
	}
	svcAccount := users.User{ID: c.ID, Username: c.ClientID, Source: "client"}
	access, exp, err := s.tokens.IssueClientCredentialsToken(ctx, svcAccount, c.ClientID, in.Scope)
	if err != nil {
		return TokenResult{}, err
	}
	// Подпись может занять время: проверяем, что клиент и его права ещё действуют.
	current, err := s.repo.FindClientByID(ctx, c.ID)
	if errors.Is(err, storage.ErrNotFound) {
		return TokenResult{}, ErrInvalidClient
	}
	if err != nil {
		return TokenResult{}, err
	}
	if !current.Enabled || current.Type != ClientConfidential || current.ClientID != c.ClientID || current.ClientSecretHash == nil || c.ClientSecretHash == nil || *current.ClientSecretHash != *c.ClientSecretHash {
		return TokenResult{}, ErrInvalidClient
	}
	if err := validateScope(in.Scope, current.AllowedScopes); err != nil {
		return TokenResult{}, err
	}
	return TokenResult{AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(time.Until(exp).Seconds()), Scope: in.Scope}, nil
}

var ErrClientLimit = errors.New("превышен бюджет клиента")

func (s *Service) WithClientLimit(limit func(context.Context, string, string) (bool, error)) *Service {
	s.clientLimit = limit
	return s
}
func (s *Service) authenticateClient(ctx context.Context, clientID, clientSecret, operation string) (Client, error) {
	c, err := s.repo.FindClientByClientID(ctx, clientID)
	if errors.Is(err, storage.ErrNotFound) {
		return Client{}, ErrInvalidClient
	}
	if err != nil {
		return Client{}, err
	}
	if !c.Enabled {
		return Client{}, ErrInvalidClient
	}
	if c.Type == ClientConfidential {
		if c.ClientSecretHash == nil || clientSecret == "" {
			return Client{}, ErrInvalidClient
		}
		ok, err := s.secrets.Verify(ctx, clientSecret, *c.ClientSecretHash)
		if err != nil {
			return Client{}, err
		}
		if !ok {
			return Client{}, ErrInvalidClient
		}
		if s.clientLimit != nil {
			allowed, err := s.clientLimit(ctx, operation, c.ID.String())
			if err != nil {
				return Client{}, storage.ErrUnavailable
			}
			if !allowed {
				return Client{}, ErrClientLimit
			}
		}
	}
	return c, nil
}
func (s *Service) codeGrant(ctx context.Context, in TokenInput) (TokenResult, error) {
	c, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret, "token")
	if err != nil {
		return TokenResult{}, err
	}
	code, err := s.repo.FindCodeByHash(ctx, hashCode(in.Code))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return TokenResult{}, ErrInvalidGrant
		}
		return TokenResult{}, err
	}
	if code.UsedAt != nil || !time.Now().Before(code.ExpiresAt) {
		return TokenResult{}, ErrInvalidGrant
	}
	if code.ClientID != in.ClientID || code.RedirectURI != in.RedirectURI {
		return TokenResult{}, ErrInvalidGrant
	}
	if err := validateScope(code.Scope, c.AllowedScopes); err != nil {
		return TokenResult{}, err
	}
	if code.CodeChallenge != "" && !VerifyPKCES256(in.CodeVerifier, code.CodeChallenge) {
		return TokenResult{}, ErrInvalidGrant
	}
	u, err := s.users.FindByID(ctx, code.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return TokenResult{}, ErrInvalidGrant
		}
		return TokenResult{}, err
	}
	if u.Status != users.StatusActive || u.AuthVersion != code.AuthVersion {
		return TokenResult{}, ErrInvalidGrant
	}
	return s.issue(ctx, u, c, code.Scope, code.Nonce, code.AuthTime, code.Proof, uuid.New(), in.GrantType, hashCode(in.Code))
}
func (s *Service) refreshGrant(ctx context.Context, in TokenInput) (TokenResult, error) {
	c, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret, "token")
	if err != nil {
		return TokenResult{}, err
	}
	if in.RefreshToken == "" {
		return TokenResult{}, ErrInvalidGrant
	}
	rt, err := s.repo.FindRefreshTokenByHash(ctx, hashCode(in.RefreshToken))
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			return TokenResult{}, err
		}
		return TokenResult{}, ErrInvalidGrant
	}
	if rt.ClientID != c.ClientID {
		return TokenResult{}, ErrInvalidGrant
	}
	if err := validateScope(rt.Scope, c.AllowedScopes); err != nil {
		return TokenResult{}, err
	}
	if rt.RevokedAt != nil || !time.Now().Before(rt.ExpiresAt) {
		return TokenResult{}, ErrInvalidGrant
	}
	u, err := s.users.FindByID(ctx, rt.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return TokenResult{}, ErrInvalidGrant
		}
		return TokenResult{}, err
	}
	if u.Status != users.StatusActive || u.AuthVersion != rt.AuthVersion {
		return TokenResult{}, ErrInvalidGrant
	}
	return s.issue(ctx, u, c, rt.Scope, "", rt.AuthTime, rt.Proof, rt.FamilyID, in.GrantType, hashCode(in.RefreshToken))
}
func (s *Service) issue(ctx context.Context, u users.User, c Client, scope, nonce string, authTime time.Time, proof auth.Proof, family uuid.UUID, grantType, sourceHash string) (TokenResult, error) {
	ctx = auth.WithProof(ctx, proof)
	access, exp, err := s.tokens.IssueOAuthAccessToken(ctx, u, c.ClientID, scope, c.ID)
	if err != nil {
		return TokenResult{}, err
	}
	rawRefresh, refreshHash, err := newCode()
	if err != nil {
		return TokenResult{}, err
	}
	var idt string
	if strings.Contains(" "+scope+" ", " openid ") && s.idTokens != nil {
		idt, err = s.idTokens.IssueIDToken(ctx, u, c.ClientID, nonce, scope, authTime)
		if err != nil {
			return TokenResult{}, err
		}
	}
	// Подпись не удерживает блокировки. Исходный grant потребляется вместе
	// с записью результата только после окончательной проверки в транзакции.
	err = s.repo.ExchangeGrant(ctx, GrantExchange{ClientInstanceID: c.ID, GrantType: grantType, SourceHash: sourceHash, ClientSecretHash: c.ClientSecretHash,
		RefreshToken: RefreshToken{Proof: proof, TokenHash: refreshHash, FamilyID: family, UserID: u.ID, ClientID: c.ClientID, AuthVersion: u.AuthVersion, AuthTime: authTime, Scope: scope, ExpiresAt: time.Now().Add(s.refreshTTL)}})
	if err != nil {
		if errors.Is(err, ErrRefreshReuse) {
			audit.Telemetry(ctx, s.audit, audit.Event{Action: "refresh_token_reuse_detected", TargetType: "oauth_client", TargetID: c.ClientID})
			return TokenResult{}, ErrInvalidGrant
		}
		return TokenResult{}, err
	}
	return TokenResult{AccessToken: access, RefreshToken: rawRefresh, IDToken: idt, TokenType: "Bearer", ExpiresIn: int64(time.Until(exp).Seconds()), Scope: scope}, nil
}

type LogoutInput struct{ IDTokenHint, PostLogoutRedirectURI, State, SessionToken string }

// Logout implements RP-initiated logout: revokes the SSO session and the
// user's refresh tokens, notifies the client via back-channel if configured,
// and validates post_logout_redirect_uri against the client's registered list.
func (s *Service) Logout(ctx context.Context, in LogoutInput) (redirect string, err error) {
	var userID *uuid.UUID
	var sessionHash, cookieSID string
	if in.SessionToken != "" {
		sessionHash = auth.HashSessionToken(in.SessionToken)
		if sess, serr := s.sessions.FindByTokenHash(ctx, sessionHash); serr == nil {
			userID = &sess.UserID
			cookieSID = sess.ID.String()
		} else if !errors.Is(serr, storage.ErrNotFound) {
			return "", serr
		}
	}
	var client *Client
	var sid string
	if in.IDTokenHint != "" {
		if s.idVerifier == nil {
			return "", ErrInvalidLogoutHint
		}
		tokenSub, clientID, hintSID, verr := s.idVerifier.VerifyIDToken(ctx, in.IDTokenHint)
		if verr != nil {
			return "", ErrInvalidLogoutHint
		}
		uid, perr := uuid.Parse(tokenSub)
		if perr != nil || (cookieSID != "" && hintSID != "" && cookieSID != hintSID) || (userID != nil && *userID != uid) {
			return "", ErrInvalidLogoutHint
		}
		c, cerr := s.repo.FindClientByClientID(ctx, clientID)
		if errors.Is(cerr, storage.ErrNotFound) {
			return "", ErrInvalidLogoutHint
		}
		if cerr != nil {
			return "", cerr
		}
		if !c.Enabled {
			return "", ErrInvalidLogoutHint
		}
		sid, userID, client = hintSID, &uid, &c
	}
	// Ошибочный redirect не должен вызывать частичный выход.
	if in.PostLogoutRedirectURI != "" {
		if client == nil || !contains(client.PostLogoutRedirectURIs, in.PostLogoutRedirectURI) {
			return "", ErrInvalidRedirect
		}
		u, perr := url.Parse(in.PostLogoutRedirectURI)
		if perr != nil {
			return "", ErrInvalidRedirect
		}
		if in.State != "" {
			q := u.Query()
			q.Set("state", in.State)
			u.RawQuery = q.Encode()
		}
		redirect = u.String()
	}
	if userID != nil {
		if err := s.repo.RevokeForLogout(ctx, *userID, sessionHash, sid); err != nil {
			return "", err
		}
		audit.Telemetry(ctx, s.audit, audit.Event{ActorUserID: userID, Action: "logout", TargetType: "user", TargetID: userID.String()})
	}
	return redirect, nil
}

type ConsentInfo struct {
	ClientID        string   `json:"client_id"`
	ClientName      string   `json:"client_name"`
	RequestedScopes []string `json:"requested_scopes"`
	GrantedScopes   []string `json:"granted_scopes"`
}

func (s *Service) sessionUser(ctx context.Context, sessionToken string) (uuid.UUID, error) {
	return s.checkedSession(ctx, sessionToken, Requirements{}, time.Time{})
}
func (s *Service) checkedSession(ctx context.Context, sessionToken string, req Requirements, started time.Time) (uuid.UUID, error) {
	hash := auth.HashSessionToken(sessionToken)
	sess, err := s.sessions.FindByTokenHash(ctx, hash)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return uuid.Nil, err
	}
	if err != nil || sess.RevokedAt != nil || time.Now().After(sess.ExpiresAt) {
		return uuid.Nil, ErrLoginRequired
	}
	u, err := s.users.FindByID(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			_ = s.sessions.RevokeByTokenHash(ctx, hash)
			return uuid.Nil, ErrLoginRequired
		}
		return uuid.Nil, err
	}
	if u.Status != users.StatusActive {
		_ = s.sessions.RevokeByTokenHash(ctx, hash)
		return uuid.Nil, ErrLoginRequired
	}
	if err := req.check(sess.AuthTime, started, time.Now(), sess.MFAVersion != nil); err != nil {
		return uuid.Nil, err
	}
	return sess.UserID, nil
}

func (s *Service) consentInfo(ctx context.Context, sessionToken string, req AuthorizationRequest) (ConsentInfo, error) {
	userID, err := s.sessionUser(ctx, sessionToken)
	if err != nil {
		return ConsentInfo{}, err
	}
	c, err := s.repo.FindClientByClientID(ctx, req.ClientID)
	if err != nil || !c.Enabled || c.ID != req.ClientInstanceID {
		return ConsentInfo{}, ErrInvalidClient
	}
	if err := validateScope(req.Scope, c.AllowedScopes); err != nil {
		return ConsentInfo{}, err
	}
	granted := []string{}
	if consent, cerr := s.repo.GetConsent(ctx, userID, c.ClientID); cerr == nil {
		granted = strings.Fields(consent.Scopes)
	}
	return ConsentInfo{ClientID: c.ClientID, ClientName: c.Name, RequestedScopes: strings.Fields(req.Scope), GrantedScopes: granted}, nil
}

func (s *Service) GetAuthorizationConsentInfo(ctx context.Context, sessionToken, raw string) (ConsentInfo, error) {
	req, err := s.repo.FindAuthorizationRequest(ctx, hashCode(raw))
	if errors.Is(err, storage.ErrNotFound) {
		return ConsentInfo{}, ErrAuthorizationRequest
	}
	if err != nil {
		return ConsentInfo{}, err
	}
	return s.consentInfo(ctx, sessionToken, req)
}

func (s *Service) GrantAuthorizationConsent(ctx context.Context, sessionToken, raw string) error {
	userID, err := s.sessionUser(ctx, sessionToken)
	if err != nil {
		return err
	}
	if err := s.repo.GrantRequestConsent(ctx, hashCode(raw), auth.HashSessionToken(sessionToken), userID); err != nil {
		return err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{ActorUserID: &userID, Action: "consent_granted", TargetType: "user", TargetID: userID.String()})
	return nil
}

// DenyAuthorization потребляет одноразовый запрос и возвращает протокольную
// ошибку клиенту, сохраняя исходный state.
func (s *Service) DenyAuthorization(ctx context.Context, sessionToken, raw string) (string, error) {
	hash := hashCode(raw)
	req, err := s.repo.FindAuthorizationRequest(ctx, hash)
	if errors.Is(err, storage.ErrNotFound) {
		return "", ErrAuthorizationRequest
	}
	if err != nil {
		return "", err
	}
	if _, err := s.sessionUser(ctx, sessionToken); err != nil {
		return "", err
	}
	in := authorizationInput(req, "")
	if c, err := s.validateAuthorization(ctx, in); err != nil || c.ID != req.ClientInstanceID {
		return "", ErrInvalidClient
	}
	if _, err := s.repo.ConsumeAuthorizationRequest(ctx, hash); err != nil {
		return "", ErrAuthorizationRequest
	}
	return authorizationErrorURL(in, "access_denied", "the user denied the authorization request"), nil
}

type RevokeInput struct{ Token, ClientID, ClientSecret string }

// Revoke implements RFC 7009: unknown or foreign tokens are ignored (200),
// Ошибка чтения или фиксации отзыва передаётся вызывающему коду.
func (s *Service) Revoke(ctx context.Context, in RevokeInput) error {
	c, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret, "revoke")
	if err != nil {
		return err
	}
	rt, err := s.repo.FindRefreshTokenByHash(ctx, hashCode(in.Token))
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	if err != nil || rt.ClientID != c.ClientID {
		return nil
	}
	if err := s.repo.RevokeRefreshFamily(ctx, rt.FamilyID); err != nil {
		return err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "refresh_token_revoked", TargetType: "oauth_client", TargetID: c.ClientID})
	return nil
}

type IntrospectInput struct{ Token, ClientID, ClientSecret string }

// Introspect implements RFC 7662 for refresh tokens (stored) and access tokens (JWT).
func (s *Service) Introspect(ctx context.Context, in IntrospectInput) (map[string]any, error) {
	c, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret, "introspect")
	if err != nil {
		return nil, err
	}
	inactive := map[string]any{"active": false}
	rt, err := s.repo.FindRefreshTokenByHash(ctx, hashCode(in.Token))
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if err == nil {
		if rt.ClientID != in.ClientID || rt.RevokedAt != nil || rt.RotatedAt != nil || time.Now().After(rt.ExpiresAt) {
			return inactive, nil
		}
		u, err := s.users.FindByID(ctx, rt.UserID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return nil, err
		}
		if err != nil || u.Status != users.StatusActive || u.AuthVersion != rt.AuthVersion || validateScope(rt.Scope, c.AllowedScopes) != nil {
			return inactive, nil
		}
		return map[string]any{"active": true, "token_type": "refresh_token", "client_id": rt.ClientID, "sub": rt.UserID.String(), "scope": rt.Scope, "exp": rt.ExpiresAt.Unix(), "iat": rt.CreatedAt.Unix()}, nil
	}
	if s.verifier != nil {
		claims, err := s.verifier.VerifyOAuthAccessToken(ctx, in.Token, in.ClientID)
		if errors.Is(err, storage.ErrUnavailable) {
			return nil, err
		}
		if err == nil {
			if claims.ClientInstanceID != c.ID.String() || validateScope(claims.Scope, c.AllowedScopes) != nil {
				return inactive, nil
			}
			if claims.TokenType == auth.TokenTypeOAuthAccess {
				userID, parseErr := uuid.Parse(claims.UserID)
				if parseErr != nil {
					return inactive, nil
				}
				active, invalidBefore, stateErr := s.users.AccessState(ctx, userID)
				if stateErr != nil && !errors.Is(stateErr, storage.ErrNotFound) {
					return nil, stateErr
				}
				if stateErr != nil || !active || (invalidBefore != nil && (claims.IssuedAt == nil || !claims.IssuedAt.After(*invalidBefore))) {
					return inactive, nil
				}
			}
			out := map[string]any{"active": true, "token_type": "Bearer", "client_id": claims.ClientID, "sub": claims.UserID, "username": claims.Username, "scope": claims.Scope}
			if claims.ExpiresAt != nil {
				out["exp"] = claims.ExpiresAt.Unix()
			}
			return out, nil
		}
	}
	return inactive, nil
}
func newCode() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	return raw, hashCode(raw), nil
}
func hashCode(code string) string { s := sha256.Sum256([]byte(code)); return hex.EncodeToString(s[:]) }
func validateScope(requested string, allowed []string) error {
	for _, sc := range strings.Fields(requested) {
		if !contains(allowed, sc) {
			return ErrInvalidScope
		}
	}
	return nil
}

// scopeCovered reports whether every requested scope was already granted.
func scopeCovered(requested, granted string) bool {
	have := strings.Fields(granted)
	for _, sc := range strings.Fields(requested) {
		if !contains(have, sc) {
			return false
		}
	}
	return true
}
func mergeScopes(a, b string) string {
	out := strings.Fields(a)
	for _, sc := range strings.Fields(b) {
		if !contains(out, sc) {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " ")
}
func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
