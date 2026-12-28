//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/broker"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/rbac"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestP2SessionRevocationAcrossInstances(t *testing.T) {
	f := newLoginFixture(t, false)
	login := f.login(t)
	instances := []http.Handler{}
	for range 2 {
		instances = append(instances, auth.ProtectedAuth(auth.NewPostgresSessionRepository(f.pool), users.NewPostgresRepository(f.pool))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })))
	}
	check := func(want int) {
		t.Helper()
		for _, handler := range instances {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			req.AddCookie(&http.Cookie{Name: "sso_session", Value: login.SessionToken})
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != want {
				t.Fatalf("экземпляр вернул %d вместо %d", w.Code, want)
			}
		}
	}
	check(200)
	f.revoke(t, "выход на всех устройствах")
	check(401)
}

type p2FailedTelemetry struct{}

func (p2FailedTelemetry) Write(context.Context, audit.Event) error {
	return errors.New("тестовый отказ дополнительного канала")
}

func TestP2MandatoryAuditHasActorAndDoesNotLeakPoolContext(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := audit.WithRequestContext(context.Background(), f.user.ID, "192.0.2.12", "p2-audit-test")
	cfg, err := pgxpool.ParseConfig(testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := rbac.NewPostgresRepository(pool)
	svc := rbac.NewService(repo, p2FailedTelemetry{})
	role, err := svc.CreateRole(ctx, rbac.CreateRoleInput{Code: "p2-" + uuid.NewString(), Name: "Атрибуция"})
	if err != nil {
		t.Fatal(err)
	}
	var actor uuid.UUID
	var ip, ua string
	if err := f.pool.QueryRow(ctx, `SELECT actor_user_id,ip,user_agent FROM audit_logs WHERE action='security.roles.insert' AND target_id=$1`, role.ID.String()).Scan(&actor, &ip, &ua); err != nil || actor != f.user.ID || ip != "192.0.2.12" || ua != "p2-audit-test" {
		t.Fatalf("неполный обязательный аудит: %v %v %s %s", err, actor, ip, ua)
	}
	next, err := repo.CreateRole(context.Background(), rbac.Role{Code: "p2-" + uuid.NewString(), Name: "Без контекста"})
	if err != nil {
		t.Fatal(err)
	}
	var clear bool
	if err := f.pool.QueryRow(ctx, `SELECT actor_user_id IS NULL AND ip IS NULL AND user_agent IS NULL FROM audit_logs WHERE action='security.roles.insert' AND target_id=$1`, next.ID.String()).Scan(&clear); err != nil || !clear {
		t.Fatal("атрибуция перешла к следующему пользователю пула", err)
	}
	restore := rejectSecurityAudit(t, f.pool, "security.roles.insert")
	_, err = svc.CreateRole(ctx, rbac.CreateRoleInput{Code: "rollback-" + uuid.NewString(), Name: "Откат"})
	restore()
	if err == nil {
		t.Fatal("мутация пережила отказ обязательного аудита")
	}
}

func TestP2GrantKeepsOriginalAuthenticationTime(t *testing.T) {
	f := newOAuthFixture(t, false)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `UPDATE sessions SET auth_time=clock_timestamp()-interval '2 hours' WHERE token_hash=$1`, auth.HashSessionToken(f.session)); err != nil {
		t.Fatal(err)
	}
	session, err := f.sessions.FindByTokenHash(ctx, auth.HashSessionToken(f.session))
	if err != nil {
		t.Fatal(err)
	}
	input := f.codeInput(t)
	for range 4 {
		out, err := f.service.Token(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(out.IDToken, claims); err != nil {
			t.Fatal(err)
		}
		if claims["auth_time"] != float64(session.AuthTime.Unix()) || claims["email"] != nil || claims["preferred_username"] != f.user.Username {
			t.Fatal("ротация изменила время входа или раскрыла лишние claims")
		}
		stored, err := f.repo.FindRefreshTokenByHash(ctx, auth.HashSessionToken(out.RefreshToken))
		if err != nil || !stored.AuthTime.Equal(session.AuthTime) {
			t.Fatal("refresh потерял исходный auth_time", err)
		}
		input = oauth.TokenInput{GrantType: "refresh_token", RefreshToken: out.RefreshToken, ClientID: f.client.ClientID}
	}
	newLogin := f.login(t)
	fresh, err := f.sessions.FindByTokenHash(ctx, auth.HashSessionToken(newLogin.SessionToken))
	if err != nil || !fresh.AuthTime.After(session.AuthTime) {
		t.Fatal("новый вход не установил новое время", err)
	}
}

func TestP2FederatedMFAAndRevocationDuringExternalFlow(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	repo := broker.NewPostgresRepository(f.pool, secrets.NewAESGCM(testEncryptionKey))
	p, err := repo.Create(ctx, broker.Provider{Code: "p2-" + uuid.NewString(), Name: "OIDC", Type: "oidc", ClientID: "sso", ClientSecret: "test-only", Issuer: "https://idp.example", JWKSURL: "https://idp.example/jwks", AuthorizeURL: "https://idp.example/authorize", TokenURL: "https://idp.example/token", UserinfoURL: "https://idp.example/userinfo", Scopes: "openid profile", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO federated_identities(provider_id,external_subject,user_id,email) VALUES($1,'linked',$2,$3)`, p.ID, f.user.ID, f.user.Email); err != nil {
		t.Fatal(err)
	}
	var started time.Time
	if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&started); err != nil {
		t.Fatal(err)
	}
	claims := broker.IdentityClaims{Subject: "linked", StartedAt: started}
	resolution, err := repo.ResolveIdentity(ctx, p, claims)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := f.service.EstablishFederatedSession(ctx, resolution.User, auth.LoginInput{})
	if err != nil || !pending.MFARequired || pending.SessionToken != "" {
		t.Fatal("существующая связь обошла MFA", err)
	}
	assertNoLiveSessions(t, f)
	f.revoke(t, "выход на всех устройствах")
	if _, err := f.service.CompleteMFALogin(ctx, pending.MFAToken, "recovery-one", auth.LoginInput{}); !errors.Is(err, auth.ErrInvalidMFAContext) {
		t.Fatal("отозванный внешний контекст принят", err)
	}
	if _, err := repo.ResolveIdentity(ctx, p, claims); !errors.Is(err, broker.ErrBrokerFailed) {
		t.Fatal("старый внешний первый фактор пережил отзыв", err)
	}
	for _, field := range []string{"issuer", "jwks", "type", "client", "endpoint"} {
		changed := p
		switch field {
		case "issuer":
			changed.Issuer = "https://other.example"
		case "jwks":
			changed.JWKSURL = "https://other.example/jwks"
		case "type":
			changed.Type = "github"
		case "client":
			changed.ClientID = "other"
		case "endpoint":
			changed.TokenURL = "https://other.example/token"
		}
		if _, err := repo.Update(ctx, changed); err == nil {
			t.Fatalf("изменён источник идентичности: %s", field)
		}
	}
	if err := repo.Delete(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	created, err := repo.Create(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	claims.StartedAt = time.Now().Add(time.Second)
	if created.ID == p.ID {
		t.Fatal("повторно использован UUID источника")
	}
	if _, err := repo.ResolveIdentity(ctx, created, claims); !errors.Is(err, broker.ErrVerifiedEmailRequired) {
		t.Fatal("перенесена связь subject на новый источник", err)
	}
}

func TestP2OnlyOneLDAPProviderCanBeEnabled(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var first uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM ldap_providers WHERE enabled`).Scan(&first)
	if err != nil {
		err = tx.QueryRow(ctx, `INSERT INTO ldap_providers(name,host,bind_dn,bind_password,base_dn,enabled) VALUES('p2-first','ldap.example','','','dc=example',true) RETURNING id`).Scan(&first)
	}
	if err != nil {
		t.Fatal(err)
	}
	nested, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = nested.Exec(ctx, `INSERT INTO ldap_providers(name,host,bind_dn,bind_password,base_dn,enabled) VALUES('p2-second','other.example','','','dc=example',true)`)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" || pe.ConstraintName != "ldap_one_enabled" {
		t.Fatal("разрешён неоднозначный выбор LDAP", err)
	}
	if err := nested.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE ldap_providers SET enabled=false WHERE id=$1`, first); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ldap_providers(name,host,bind_dn,bind_password,base_dn,enabled) VALUES('p2-second','other.example','','','dc=example',true)`); err != nil {
		t.Fatal("безопасное переключение запрещено", err)
	}
}

func TestP2EffectivePermissionsIncludeGroupRoles(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	repo := rbac.NewPostgresRepository(f.pool)
	role, err := repo.CreateRole(ctx, rbac.Role{Code: "p2-" + uuid.NewString(), Name: "Только пользователи"})
	if err != nil {
		t.Fatal(err)
	}
	var permission uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT id FROM permissions WHERE code='users:read'`).Scan(&permission); err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignPermissionToRole(ctx, role.ID, permission); err != nil {
		t.Fatal(err)
	}
	group, err := repo.CreateGroup(ctx, rbac.Group{Code: "p2-" + uuid.NewString(), Name: "Группа"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignRoleToGroup(ctx, group.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignGroupToUser(ctx, f.user.ID, group.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	login := f.login(t)
	login, err = f.service.CompleteMFALogin(ctx, login.MFAToken, "recovery-one", auth.LoginInput{})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	rbac.RegisterSessionPermissions(r, repo, auth.ProtectedAuth(f.sessions, f.users))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/permissions", nil)
	req.AddCookie(&http.Cookie{Name: "sso_session", Value: login.SessionToken})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var codes []string
	if err := json.Unmarshal(w.Body.Bytes(), &codes); err != nil || w.Code != 200 || len(codes) != 1 || codes[0] != "users:read" {
		t.Fatal("неверные эффективные права", w.Code, codes, err)
	}
}

func p2ConsentRequest(t *testing.T, f *oauthFixture) string {
	t.Helper()
	out, err := f.service.StartAuthorization(context.Background(), oauth.AuthorizeInput{ResponseType: "code", ClientID: f.client.ClientID, RedirectURI: grantRedirectURI, Scope: "openid profile", CodeChallenge: "challenge", CodeChallengeMethod: "S256"})
	if err != nil {
		t.Fatal(err)
	}
	login, _ := url.Parse(out.Redirect)
	resume, _ := url.Parse(login.Query().Get("continue"))
	raw := resume.Query().Get("request")
	if raw == "" {
		t.Fatal("не создан request")
	}
	return raw
}
func TestP2ConsentRequiresSupportedDecisionAndLiveContext(t *testing.T) {
	f := newOAuthFixture(t, false)
	ctx := context.Background()
	raw := p2ConsentRequest(t, f)
	r := chi.NewRouter()
	identity := func(h http.Handler) http.Handler { return h }
	oauth.RegisterRoutes(r, f.service, auth.ProtectedAuth(f.sessions, f.users), func(string, string) func(http.Handler) http.Handler { return identity })
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth2/consent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://example.com")
		req.Header.Set("X-CSRF-Token", "csrf")
		req.AddCookie(&http.Cookie{Name: "sso_session", Value: f.session})
		req.AddCookie(&http.Cookie{Name: "sso_csrf", Value: "csrf"})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	for _, body := range []string{`{"request":"` + raw + `"}`, `{"request":"` + raw + `","decision":"yes"}`, `{"decision":"allow"}`, `{"client_id":"` + f.client.ClientID + `","scope":"openid","decision":"allow"}`} {
		if w := post(body); w.Code != 400 {
			t.Fatal("прежний или неоднозначный consent принят", w.Code)
		}
	}
	if _, err := f.repo.GetConsent(ctx, f.user.ID, f.client.ClientID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("отклонённое решение создало согласие")
	}
	restore := rejectSecurityAudit(t, f.pool, "security.user_consents.insert")
	w := post(`{"request":"` + raw + `","decision":"allow"}`)
	restore()
	if w.Code != 500 {
		t.Fatal("отказ обязательного аудита неверно обработан", w.Code)
	}
	if _, err := f.repo.GetConsent(ctx, f.user.ID, f.client.ClientID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("согласие пережило отказ аудита")
	}
	if w := post(`{"request":"` + raw + `","decision":"allow"}`); w.Code != 200 {
		t.Fatal("корректное согласие отклонено", w.Code, w.Body.String())
	}
	if _, err := f.pool.Exec(ctx, `UPDATE oauth_authorization_requests SET expires_at=clock_timestamp()-interval '1 second' WHERE request_hash=$1`, auth.HashSessionToken(raw)); err != nil {
		t.Fatal(err)
	}
	if w := post(`{"request":"` + raw + `","decision":"allow"}`); w.Code != 400 {
		t.Fatal("истёкший request принят", w.Code)
	}
}
