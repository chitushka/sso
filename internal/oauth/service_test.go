package oauth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/page"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type fakeRepo struct {
	sessions  *fakeSessions
	logoutErr error
	clients   map[string]Client
	codes     map[string]AuthorizationCode
	refresh   map[string]RefreshToken
	consents  map[string]UserConsent
	requests  map[string]AuthorizationRequest
}

func (r *fakeRepo) RevokeForLogout(ctx context.Context, userID uuid.UUID, sessionHash, sid string) error {
	if r.logoutErr != nil {
		return r.logoutErr
	}
	if r.sessions.s.UserID == userID && r.sessions.s.TokenHash == sessionHash {
		if err := r.sessions.RevokeByTokenHash(ctx, sessionHash); err != nil {
			return err
		}
	}
	return r.RevokeRefreshTokensByUser(ctx, userID)
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{clients: map[string]Client{}, codes: map[string]AuthorizationCode{}, refresh: map[string]RefreshToken{}, consents: map[string]UserConsent{}, requests: map[string]AuthorizationRequest{}}
}
func (r *fakeRepo) CreateClient(_ context.Context, c Client) (Client, string, error) {
	r.clients[c.ClientID] = c
	return c, "", nil
}
func (r *fakeRepo) ListClients(_ context.Context, _ page.Query) ([]Client, error) { return nil, nil }
func (r *fakeRepo) FindClientByClientID(_ context.Context, clientID string) (Client, error) {
	c, ok := r.clients[clientID]
	if !ok {
		return Client{}, storage.ErrNotFound
	}
	return c, nil
}
func (r *fakeRepo) CreateCode(_ context.Context, c AuthorizationCode) (AuthorizationCode, error) {
	c.CreatedAt = time.Now()
	c.AuthTime = r.sessions.s.AuthTime
	r.codes[c.CodeHash] = c
	return c, nil
}
func (r *fakeRepo) FindCodeByHash(_ context.Context, hash string) (AuthorizationCode, error) {
	c, ok := r.codes[hash]
	if !ok {
		return AuthorizationCode{}, storage.ErrNotFound
	}
	return c, nil
}
func (r *fakeRepo) CreateAuthorizationRequest(_ context.Context, req AuthorizationRequest) error {
	r.requests[req.RequestHash] = req
	return nil
}
func (r *fakeRepo) FindAuthorizationRequest(_ context.Context, hash string) (AuthorizationRequest, error) {
	req, ok := r.requests[hash]
	if !ok || time.Now().After(req.ExpiresAt) {
		return AuthorizationRequest{}, storage.ErrNotFound
	}
	return req, nil
}
func (r *fakeRepo) ConsumeAuthorizationRequest(ctx context.Context, hash string) (AuthorizationRequest, error) {
	req, err := r.FindAuthorizationRequest(ctx, hash)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	delete(r.requests, hash)
	return req, nil
}
func (r *fakeRepo) UpdateClient(_ context.Context, c Client) (Client, error) {
	for id, old := range r.clients {
		if old.ID == c.ID {
			c.ClientID = old.ClientID
			r.clients[id] = c
			return c, nil
		}
	}
	return Client{}, storage.ErrNotFound
}
func (r *fakeRepo) RotateClientSecret(_ context.Context, id uuid.UUID) (Client, string, error) {
	for key, c := range r.clients {
		if c.ID == id && c.Type == ClientConfidential {
			h := "hash:rotated-secret"
			c.ClientSecretHash = &h
			r.clients[key] = c
			return c, "rotated-secret", nil
		}
	}
	return Client{}, "", storage.ErrNotFound
}
func (r *fakeRepo) DeleteClient(_ context.Context, id uuid.UUID) error {
	for key, c := range r.clients {
		if c.ID == id {
			delete(r.clients, key)
			return nil
		}
	}
	return storage.ErrNotFound
}
func (r *fakeRepo) FindRefreshTokenByHash(_ context.Context, hash string) (RefreshToken, error) {
	t, ok := r.refresh[hash]
	if !ok {
		return RefreshToken{}, storage.ErrNotFound
	}
	return t, nil
}
func (r *fakeRepo) ExchangeGrant(ctx context.Context, exchange GrantExchange) error {
	now := time.Now()
	t := exchange.RefreshToken
	c := r.clients[t.ClientID]
	if !c.Enabled {
		return ErrInvalidClient
	}
	switch exchange.GrantType {
	case "authorization_code":
		source, ok := r.codes[exchange.SourceHash]
		if !ok || source.UsedAt != nil || !now.Before(source.ExpiresAt) || source.UserID != t.UserID || source.ClientID != t.ClientID || source.AuthVersion != t.AuthVersion || source.Scope != t.Scope {
			return ErrInvalidGrant
		}
		source.UsedAt = &now
		r.codes[exchange.SourceHash] = source
	case "refresh_token":
		source, ok := r.refresh[exchange.SourceHash]
		if !ok || source.RevokedAt != nil || !now.Before(source.ExpiresAt) || source.UserID != t.UserID || source.ClientID != t.ClientID || source.AuthVersion != t.AuthVersion || source.Scope != t.Scope || source.FamilyID != t.FamilyID {
			return ErrInvalidGrant
		}
		if source.RotatedAt != nil {
			if err := r.RevokeRefreshFamily(ctx, source.FamilyID); err != nil {
				return err
			}
			return ErrRefreshReuse
		}
		source.RotatedAt = &now
		r.refresh[exchange.SourceHash] = source
	default:
		return ErrInvalidGrant
	}
	t.ID = uuid.New()
	t.CreatedAt = now
	r.refresh[t.TokenHash] = t
	return nil
}
func (r *fakeRepo) RevokeRefreshFamily(_ context.Context, familyID uuid.UUID) error {
	now := time.Now()
	for hash, t := range r.refresh {
		if t.FamilyID == familyID && t.RevokedAt == nil {
			t.RevokedAt = &now
			r.refresh[hash] = t
		}
	}
	return nil
}
func (r *fakeRepo) FindClientByID(_ context.Context, id uuid.UUID) (Client, error) {
	for _, c := range r.clients {
		if c.ID == id {
			return c, nil
		}
	}
	return Client{}, storage.ErrNotFound
}
func (r *fakeRepo) RevokeRefreshTokensByUser(_ context.Context, userID uuid.UUID) error {
	now := time.Now()
	for hash, t := range r.refresh {
		if t.UserID == userID && t.RevokedAt == nil {
			t.RevokedAt = &now
			r.refresh[hash] = t
		}
	}
	return nil
}
func (r *fakeRepo) GetConsent(_ context.Context, userID uuid.UUID, clientID string) (UserConsent, error) {
	c, ok := r.consents[userID.String()+"|"+clientID]
	if !ok {
		return UserConsent{}, storage.ErrNotFound
	}
	return c, nil
}
func (r *fakeRepo) GrantRequestConsent(ctx context.Context, hash, sessionHash string, userID uuid.UUID) error {
	req, err := r.FindAuthorizationRequest(ctx, hash)
	if err != nil {
		return err
	}
	c := r.clients[req.ClientID]
	if c.ID != req.ClientInstanceID || !c.Enabled {
		return ErrInvalidClient
	}
	existing := r.consents[userID.String()+"|"+c.ClientID]
	r.consents[userID.String()+"|"+c.ClientID] = UserConsent{UserID: userID, ClientID: c.ClientID, Scopes: mergeScopes(existing.Scopes, req.Scope)}
	return nil
}

type fakeUsers struct {
	u             users.User
	inactive      bool
	invalidBefore *time.Time
}

func (f *fakeUsers) Create(_ context.Context, u users.User) (users.User, error)     { return u, nil }
func (f *fakeUsers) UpsertLDAP(_ context.Context, u users.User) (users.User, error) { return u, nil }
func (f *fakeUsers) FindByID(_ context.Context, id uuid.UUID) (users.User, error) {
	if id != f.u.ID {
		return users.User{}, storage.ErrNotFound
	}
	return f.u, nil
}
func (f *fakeUsers) FindByUsername(_ context.Context, _ string) (users.User, error) {
	return f.u, nil
}
func (f *fakeUsers) List(_ context.Context, _ page.Query) ([]users.User, error)    { return nil, nil }
func (f *fakeUsers) Update(_ context.Context, u users.User) (users.User, error)    { return u, nil }
func (f *fakeUsers) SetMFA(_ context.Context, _ uuid.UUID, _ bool, _ string) error { return nil }
func (f *fakeUsers) ConsumeMFACounter(_ context.Context, _ uuid.UUID, _ int64) (bool, error) {
	return true, nil
}
func (f *fakeUsers) FindByEmail(_ context.Context, _ string) (users.User, error) { return f.u, nil }
func (f *fakeUsers) TouchLastLogin(_ context.Context, _ uuid.UUID) error         { return nil }
func (f *fakeUsers) AccessState(_ context.Context, _ uuid.UUID) (bool, *time.Time, error) {
	return !f.inactive, f.invalidBefore, nil
}

type fakeSessions struct {
	s           auth.Session
	revokedHash string
}

func (f *fakeSessions) Create(_ context.Context, s auth.Session) (auth.Session, error) {
	return s, nil
}
func (f *fakeSessions) FindByTokenHash(_ context.Context, hash string) (auth.Session, error) {
	if hash != f.s.TokenHash {
		return auth.Session{}, storage.ErrNotFound
	}
	return f.s, nil
}
func (f *fakeSessions) RevokeByTokenHash(_ context.Context, hash string) error {
	f.revokedHash = hash
	if hash == f.s.TokenHash {
		now := time.Now()
		f.s.RevokedAt = &now
	}
	return nil
}
func (f *fakeSessions) RevokeAllByUser(_ context.Context, _ uuid.UUID) error { return nil }

type fakeTokens struct{}

func (fakeTokens) IssueOAuthAccessToken(_ context.Context, _ users.User, _, _ string, _ uuid.UUID) (string, time.Time, error) {
	return "access-token", time.Now().Add(15 * time.Minute), nil
}
func (fakeTokens) IssueClientCredentialsToken(_ context.Context, _ users.User, _, _ string) (string, time.Time, error) {
	return "client-token", time.Now().Add(15 * time.Minute), nil
}

type fakeTokenVerifier struct{ claims *auth.Claims }

func (f fakeTokenVerifier) VerifyOAuthAccessToken(_ context.Context, token, audience string) (*auth.Claims, error) {
	if token != "access-token" || f.claims.ClientID != audience {
		return nil, errors.New("invalid token")
	}
	return f.claims, nil
}

type fakeAudit struct{}

func (fakeAudit) Write(_ context.Context, _ audit.Event) error { return nil }

type fakeHasher struct{}

func (fakeHasher) Hash(ctx context.Context, p string) (string, error) { return "hash:" + p, nil }
func (fakeHasher) Verify(ctx context.Context, p, h string) (bool, error) {
	return h == "hash:"+p, nil
}

func setup(t *testing.T, client Client) (*Service, *fakeRepo, users.User, string) {
	t.Helper()
	repo := newFakeRepo()
	repo.clients[client.ClientID] = client
	u := users.User{ID: uuid.New(), Username: "alice", Email: "alice@example.com", Status: users.StatusActive, Source: users.SourceLocal}
	rawSession, sessionHash, err := auth.NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	sessions := &fakeSessions{s: auth.Session{ID: uuid.New(), UserID: u.ID, TokenHash: sessionHash, ExpiresAt: time.Now().Add(time.Hour)}}
	repo.sessions = sessions
	svc := NewService(repo, &fakeUsers{u: u}, sessions, fakeTokens{}, fakeAudit{}, fakeHasher{})
	return svc, repo, u, rawSession
}

func strPtr(s string) *string { return &s }

func confidentialClient() Client {
	return Client{ID: uuid.New(), ClientID: "web-app", ClientSecretHash: strPtr("hash:correct-secret"), Type: ClientConfidential, RedirectURIs: []string{"https://app.example.com/cb"}, AllowedScopes: []string{"openid", "profile", "email"}, PostLogoutRedirectURIs: []string{"https://app.example.com/bye"}, SkipConsent: true, Enabled: true}
}

func authorize(t *testing.T, svc *Service, session, scope string) AuthorizeResult {
	t.Helper()
	res, err := svc.StartAuthorization(context.Background(), AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: scope, SessionToken: session})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	return res
}

func TestTokenRejectsMissingClientSecret(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	res := authorize(t, svc, session, "openid")
	_, err := svc.Token(context.Background(), TokenInput{GrantType: "authorization_code", Code: res.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app"})
	if !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("want ErrInvalidClient, got %v", err)
	}
}

func TestTokenRejectsWrongClientSecret(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	res := authorize(t, svc, session, "openid")
	_, err := svc.Token(context.Background(), TokenInput{GrantType: "authorization_code", Code: res.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app", ClientSecret: "wrong"})
	if !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("want ErrInvalidClient, got %v", err)
	}
}

func TestTokenAcceptsCorrectClientSecret(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	res := authorize(t, svc, session, "profile")
	out, err := svc.Token(context.Background(), TokenInput{GrantType: "authorization_code", Code: res.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if out.AccessToken == "" || out.TokenType != "Bearer" {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestAuthorizeRejectsScopeOutsideAllowed(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	_, err := svc.StartAuthorization(context.Background(), AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "openid admin", SessionToken: session})
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("want ErrInvalidScope, got %v", err)
	}
}

func TestAuthorizationErrorRedirectRequiresRegisteredURI(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	in := AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "admin", State: "client-state", SessionToken: session}
	_, err := svc.StartAuthorization(context.Background(), in)
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("want ErrInvalidScope, got %v", err)
	}
	redirect, ok := svc.AuthorizationErrorRedirect(context.Background(), in, err)
	if !ok {
		t.Fatal("ошибка не перенаправлена на зарегистрированный URI")
	}
	u, _ := url.Parse(redirect)
	if u.Query().Get("error") != "invalid_scope" || u.Query().Get("state") != "client-state" {
		t.Fatalf("неверный redirect ошибки: %q", redirect)
	}
	in.RedirectURI = "https://evil.example/callback"
	if _, ok := svc.AuthorizationErrorRedirect(context.Background(), in, err); ok {
		t.Fatal("ошибка перенаправлена на незарегистрированный URI")
	}
}

func TestAuthorizeAllowsSubsetScope(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	res := authorize(t, svc, session, "openid email")
	if res.Code == "" {
		t.Fatal("expected code")
	}
}

func TestInteractiveAuthorizationPreservesServerSideRequest(t *testing.T) {
	client := confidentialClient()
	client.SkipConsent = false
	svc, repo, _, session := setup(t, client)
	in := AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "openid profile", State: "original-state", CodeChallenge: "challenge", CodeChallengeMethod: "S256", Nonce: "original-nonce"}

	start, err := svc.StartAuthorization(context.Background(), in)
	if err != nil {
		t.Fatalf("start authorization: %v", err)
	}
	loginURL, _ := url.Parse(start.Redirect)
	resumeURL, _ := url.Parse(loginURL.Query().Get("continue"))
	raw := resumeURL.Query().Get("request")
	if loginURL.Path != "/login" || raw == "" || len(repo.requests) != 1 {
		t.Fatalf("неожиданный redirect на вход: %q", start.Redirect)
	}
	stored := repo.requests[hashCode(raw)]
	if stored.State != in.State || stored.Nonce != in.Nonce || stored.CodeChallenge != in.CodeChallenge || stored.RedirectURI != in.RedirectURI {
		t.Fatalf("серверный контекст изменён: %+v", stored)
	}

	consent, err := svc.ResumeAuthorization(context.Background(), raw, session)
	if err != nil {
		t.Fatalf("resume before consent: %v", err)
	}
	if u, _ := url.Parse(consent.Redirect); u.Path != "/consent" || u.Query().Get("request") != raw {
		t.Fatalf("неожиданный redirect на consent: %q", consent.Redirect)
	}
	if err := svc.GrantAuthorizationConsent(context.Background(), session, raw); err != nil {
		t.Fatalf("grant consent: %v", err)
	}
	done, err := svc.ResumeAuthorization(context.Background(), raw, session)
	if err != nil {
		t.Fatalf("resume after consent: %v", err)
	}
	callback, _ := url.Parse(done.Redirect)
	if callback.Query().Get("state") != "original-state" || callback.Query().Get("code") == "" {
		t.Fatalf("неверный callback: %q", done.Redirect)
	}
	if _, err := svc.ResumeAuthorization(context.Background(), raw, session); err == nil {
		t.Fatal("одноразовый запрос авторизации использован повторно")
	}
}

func TestDenyAuthorizationReturnsAccessDeniedWithOriginalState(t *testing.T) {
	client := confidentialClient()
	client.SkipConsent = false
	svc, _, _, session := setup(t, client)
	start, err := svc.StartAuthorization(context.Background(), AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "openid", State: "client-state", SessionToken: session})
	if err != nil {
		t.Fatalf("start authorization: %v", err)
	}
	consentURL, _ := url.Parse(start.Redirect)
	raw := consentURL.Query().Get("request")
	redirect, err := svc.DenyAuthorization(context.Background(), session, raw)
	if err != nil {
		t.Fatalf("deny authorization: %v", err)
	}
	callback, _ := url.Parse(redirect)
	if callback.Query().Get("error") != "access_denied" || callback.Query().Get("state") != "client-state" {
		t.Fatalf("неверная ошибка отказа: %q", redirect)
	}
}

func TestTokenRejectsCodeReuse(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	res := authorize(t, svc, session, "openid")
	in := TokenInput{GrantType: "authorization_code", Code: res.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app", ClientSecret: "correct-secret"}
	if _, err := svc.Token(context.Background(), in); err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	if _, err := svc.Token(context.Background(), in); err == nil {
		t.Fatal("second exchange must fail")
	}
}

func exchangeCode(t *testing.T, svc *Service, session string) TokenResult {
	t.Helper()
	res := authorize(t, svc, session, "profile")
	out, err := svc.Token(context.Background(), TokenInput{GrantType: "authorization_code", Code: res.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("code exchange: %v", err)
	}
	return out
}

func TestTokenIssuesRefreshToken(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	out := exchangeCode(t, svc, session)
	if out.RefreshToken == "" {
		t.Fatal("expected refresh_token in response")
	}
}

func TestRefreshGrantRotatesToken(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	first := exchangeCode(t, svc, session)
	second, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: first.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh must return a new rotated token")
	}
	if second.AccessToken == "" {
		t.Fatal("refresh must return an access token")
	}
}

func TestRefreshReuseRevokesFamily(t *testing.T) {
	svc, repo, _, session := setup(t, confidentialClient())
	first := exchangeCode(t, svc, session)
	second, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: first.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	// Reuse of the already-rotated first token must fail and revoke the family.
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: first.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("want ErrInvalidGrant on reuse, got %v", err)
	}
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: second.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("descendant token must be revoked after reuse, got %v", err)
	}
	_ = repo
}

func TestRefreshGrantRejectsWrongClient(t *testing.T) {
	svc, repo, _, session := setup(t, confidentialClient())
	other := Client{ID: uuid.New(), ClientID: "other-app", ClientSecretHash: strPtr("hash:other-secret"), Type: ClientConfidential, RedirectURIs: []string{"https://other.example.com/cb"}, AllowedScopes: []string{"openid"}, Enabled: true}
	repo.clients[other.ClientID] = other
	first := exchangeCode(t, svc, session)
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: first.RefreshToken, ClientID: "other-app", ClientSecret: "other-secret"}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("want ErrInvalidGrant for foreign token, got %v", err)
	}
}

func TestAuthorizeRequiresConsent(t *testing.T) {
	client := confidentialClient()
	client.SkipConsent = false
	svc, _, _, session := setup(t, client)
	in := AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "openid profile", SessionToken: session}
	first, err := svc.StartAuthorization(context.Background(), in)
	if err != nil || first.Code != "" {
		t.Fatalf("ожидался интерактивный запрос: %v", err)
	}
	parsed, _ := url.Parse(first.Redirect)
	raw := parsed.Query().Get("request")
	if raw == "" {
		t.Fatal("нет серверного контекста согласия")
	}
	if err := svc.GrantAuthorizationConsent(context.Background(), session, raw); err != nil {
		t.Fatal(err)
	}
	granted, err := svc.ResumeAuthorization(context.Background(), raw, session)
	if err != nil || granted.Code == "" {
		t.Fatal("не выдан код после согласия")
	}
	if _, err := svc.ResumeAuthorization(context.Background(), raw, session); err == nil {
		t.Fatal("контекст использован повторно")
	}
	in.Scope = "openid profile email"
	wider, err := svc.StartAuthorization(context.Background(), in)
	if err != nil || wider.Code != "" || !strings.HasPrefix(wider.Redirect, "/consent?request=") {
		t.Fatal("расширение scope обошло согласие")
	}
}

func TestClientCredentialsGrant(t *testing.T) {
	svc, _, _, _ := setup(t, confidentialClient())
	out, err := svc.Token(context.Background(), TokenInput{GrantType: "client_credentials", ClientID: "web-app", ClientSecret: "correct-secret", Scope: "profile"})
	if err != nil {
		t.Fatalf("client_credentials: %v", err)
	}
	if out.AccessToken == "" || out.RefreshToken != "" || out.IDToken != "" {
		t.Fatalf("expected access token only, got %+v", out)
	}
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "client_credentials", ClientID: "web-app", ClientSecret: "wrong", Scope: "profile"}); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("wrong secret must fail, got %v", err)
	}
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "client_credentials", ClientID: "web-app", ClientSecret: "correct-secret", Scope: "admin"}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("scope outside allowed_scopes must fail, got %v", err)
	}
}

type fakeIDVerifier struct{ sub, aud string }

func (f fakeIDVerifier) VerifyIDToken(_ context.Context, raw string) (string, string, string, error) {
	if raw != "valid-hint" {
		return "", "", "", errors.New("invalid id token")
	}
	return f.sub, f.aud, "", nil
}

func TestLogoutRevokesSessionAndTokens(t *testing.T) {
	svc, repo, u, session := setup(t, confidentialClient())
	svc.WithIDTokenVerifier(fakeIDVerifier{sub: u.ID.String(), aud: "web-app"})
	out := exchangeCode(t, svc, session)
	redirect, err := svc.Logout(context.Background(), LogoutInput{SessionToken: session, IDTokenHint: "valid-hint", PostLogoutRedirectURI: "https://app.example.com/bye", State: "xyz"})
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	if redirect != "https://app.example.com/bye?state=xyz" {
		t.Fatalf("unexpected redirect %q", redirect)
	}
	// Refresh token must be revoked.
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: out.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("refresh after logout must fail, got %v", err)
	}
	_ = repo
}

func TestLogoutRejectsUnregisteredRedirect(t *testing.T) {
	svc, _, u, session := setup(t, confidentialClient())
	svc.WithIDTokenVerifier(fakeIDVerifier{sub: u.ID.String(), aud: "web-app"})
	if _, err := svc.Logout(context.Background(), LogoutInput{SessionToken: session, IDTokenHint: "valid-hint", PostLogoutRedirectURI: "https://evil.example.com/"}); !errors.Is(err, ErrInvalidRedirect) {
		t.Fatalf("want ErrInvalidRedirect, got %v", err)
	}
}

func TestRevokeAndIntrospect(t *testing.T) {
	svc, _, _, session := setup(t, confidentialClient())
	out := exchangeCode(t, svc, session)
	res, err := svc.Introspect(context.Background(), IntrospectInput{Token: out.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}
	if res["active"] != true {
		t.Fatalf("token must be active, got %v", res)
	}
	if err := svc.Revoke(context.Background(), RevokeInput{Token: out.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	res, err = svc.Introspect(context.Background(), IntrospectInput{Token: out.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"})
	if err != nil {
		t.Fatalf("introspect after revoke: %v", err)
	}
	if res["active"] != false {
		t.Fatalf("token must be inactive after revoke, got %v", res)
	}
	if _, err := svc.Token(context.Background(), TokenInput{GrantType: "refresh_token", RefreshToken: out.RefreshToken, ClientID: "web-app", ClientSecret: "correct-secret"}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("revoked token must not refresh, got %v", err)
	}
}

func TestIntrospectionRevokesOAuthAccessTokenAtCredentialCutoff(t *testing.T) {
	svc, _, u, _ := setup(t, confidentialClient())
	issuedAt := time.Now().Add(-time.Minute)
	claims := &auth.Claims{
		UserID: u.ID.String(), ClientID: "web-app", ClientInstanceID: svc.repo.(*fakeRepo).clients["web-app"].ID.String(), TokenType: auth.TokenTypeOAuthAccess,
		RegisteredClaims: jwt.RegisteredClaims{IssuedAt: jwt.NewNumericDate(issuedAt), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))},
	}
	svc.WithTokenVerifier(fakeTokenVerifier{claims: claims})
	in := IntrospectInput{Token: "access-token", ClientID: "web-app", ClientSecret: "correct-secret"}
	res, err := svc.Introspect(context.Background(), in)
	if err != nil || res["active"] != true {
		t.Fatalf("fresh access token must be active: result=%v err=%v", res, err)
	}

	cutoff := issuedAt.Add(time.Second)
	svc.users.(*fakeUsers).invalidBefore = &cutoff
	res, err = svc.Introspect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res["active"] != false {
		t.Fatalf("credential cutoff must revoke issued OAuth access token: %v", res)
	}
}

func TestInactiveUserCannotAuthorize(t *testing.T) {
	statuses := []users.Status{users.StatusBlocked, users.StatusPending, users.StatusDeleted}
	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			svc, repo, _, session := setup(t, confidentialClient())
			svc.users.(*fakeUsers).u.Status = status

			out, err := svc.StartAuthorization(context.Background(), AuthorizeInput{ResponseType: "code", ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Scope: "openid", SessionToken: session})
			if err != nil || !strings.HasPrefix(out.Redirect, "/login?continue=") {
				t.Fatalf("want ErrLoginRequired, got %v", err)
			}
			sessions := svc.sessions.(*fakeSessions)
			if sessions.revokedHash != auth.HashSessionToken(session) {
				t.Fatal("inactive user's session was not revoked")
			}
			if len(repo.codes) != 0 {
				t.Fatal("inactive user received an authorization code")
			}
		})
	}
}

func TestInactiveUserCannotUseConsent(t *testing.T) {
	for _, status := range []users.Status{users.StatusBlocked, users.StatusPending, users.StatusDeleted} {
		t.Run(string(status), func(t *testing.T) {
			c := confidentialClient()
			c.SkipConsent = false
			svc, repo, _, session := setup(t, c)
			first, err := svc.StartAuthorization(context.Background(), AuthorizeInput{ResponseType: "code", ClientID: c.ClientID, RedirectURI: c.RedirectURIs[0], Scope: "openid", SessionToken: session})
			if err != nil {
				t.Fatal(err)
			}
			parsed, _ := url.Parse(first.Redirect)
			raw := parsed.Query().Get("request")
			svc.users.(*fakeUsers).u.Status = status
			if _, err := svc.GetAuthorizationConsentInfo(context.Background(), session, raw); !errors.Is(err, ErrLoginRequired) {
				t.Fatal(err)
			}
			if err := svc.GrantAuthorizationConsent(context.Background(), session, raw); !errors.Is(err, ErrLoginRequired) {
				t.Fatal(err)
			}
			if len(repo.consents) != 0 {
				t.Fatal("неактивный пользователь сохранил согласие")
			}
		})
	}
}

func TestAuthorizationCodeExchangeRejectsInactiveUser(t *testing.T) {
	statuses := []users.Status{users.StatusBlocked, users.StatusPending, users.StatusDeleted}
	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			svc, repo, _, session := setup(t, confidentialClient())
			result := authorize(t, svc, session, "openid")
			svc.users.(*fakeUsers).u.Status = status

			_, err := svc.Token(context.Background(), TokenInput{GrantType: "authorization_code", Code: result.Code, RedirectURI: "https://app.example.com/cb", ClientID: "web-app", ClientSecret: "correct-secret"})
			if !errors.Is(err, ErrInvalidGrant) {
				t.Fatalf("want ErrInvalidGrant, got %v", err)
			}
			if len(repo.refresh) != 0 {
				t.Fatal("inactive user received a refresh token")
			}
		})
	}
}
