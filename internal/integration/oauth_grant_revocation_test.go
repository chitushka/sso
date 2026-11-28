//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/users"
	"github.com/chitushka/sso/migrations"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const grantRedirectURI = "https://grant.example/callback"

var grantVerifier = strings.Repeat("a", 43)

type oauthFixture struct {
	*loginFixture
	repo         *oauth.PostgresRepository
	client       oauth.Client
	clientSecret string
	session      string
	service      *oauth.Service
}

func newOAuthFixture(t *testing.T, confidential bool) *oauthFixture {
	t.Helper()
	f := &oauthFixture{loginFixture: newLoginFixture(t, false)}
	f.repo = oauth.NewPostgresRepository(f.pool, f.hasher)
	kind := oauth.ClientPublic
	if confidential {
		kind = oauth.ClientConfidential
	}
	var err error
	f.client, f.clientSecret, err = f.repo.CreateClient(context.Background(), oauth.Client{ClientID: "grant-" + uuid.NewString(), Name: "Проверка grants", Type: kind,
		RedirectURIs: []string{grantRedirectURI}, AllowedScopes: []string{"openid", "profile"}, PostLogoutRedirectURIs: []string{}, SkipConsent: true, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	f.session = f.login(t).SessionToken
	f.service = f.newOAuthService(f.repo, f.issuer)
	return f
}

func (f *oauthFixture) newOAuthService(repo oauth.Repository, issuer auth.JWTIssuer) *oauth.Service {
	return oauth.NewService(repo, f.users, f.sessions, issuer, f.audit, f.hasher).WithIDTokenIssuer(f.issuer.(oauth.IDTokenIssuer))
}

func (f *oauthFixture) codeInput(t *testing.T) oauth.TokenInput {
	t.Helper()
	digest := sha256.Sum256([]byte(grantVerifier))
	code, err := f.service.Authorize(context.Background(), oauth.AuthorizeInput{ResponseType: "code", ClientID: f.client.ClientID, RedirectURI: grantRedirectURI,
		Scope: "openid profile", SessionToken: f.session, CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "S256"})
	if err != nil {
		t.Fatal(err)
	}
	return oauth.TokenInput{GrantType: "authorization_code", Code: code.Code, RedirectURI: grantRedirectURI, ClientID: f.client.ClientID, ClientSecret: f.clientSecret, CodeVerifier: grantVerifier}
}

func (f *oauthFixture) source(t *testing.T, kind string) oauth.TokenInput {
	t.Helper()
	in := f.codeInput(t)
	if kind == "authorization_code" {
		return in
	}
	result, err := f.service.Token(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return oauth.TokenInput{GrantType: "refresh_token", RefreshToken: result.RefreshToken, ClientID: f.client.ClientID, ClientSecret: f.clientSecret}
}

func sourceHash(in oauth.TokenInput) string {
	if in.GrantType == "authorization_code" {
		return auth.HashSessionToken(in.Code)
	}
	return auth.HashSessionToken(in.RefreshToken)
}

func (f *oauthFixture) refreshCount(t *testing.T, live bool) int {
	t.Helper()
	var count int
	err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM refresh_tokens WHERE user_id=$1 AND (NOT $2 OR revoked_at IS NULL)`, f.user.ID, live).Scan(&count)
	if err != nil {
		t.Fatal(err)
	}
	return count
}

func (f *oauthFixture) assertUnused(t *testing.T, in oauth.TokenInput) {
	t.Helper()
	if in.GrantType == "authorization_code" {
		source, err := f.repo.FindCodeByHash(context.Background(), sourceHash(in))
		if err != nil || source.UsedAt != nil {
			t.Fatalf("код потреблён при неуспешном обмене: %v", err)
		}
	} else {
		source, err := f.repo.FindRefreshTokenByHash(context.Background(), sourceHash(in))
		if err != nil || source.RotatedAt != nil || source.RevokedAt != nil {
			t.Fatalf("refresh-токен изменён при неуспешном обмене: %v", err)
		}
	}
}

type grantReadGate struct {
	oauth.Repository
	reached, release chan struct{}
}

func (g grantReadGate) FindCodeByHash(ctx context.Context, hash string) (oauth.AuthorizationCode, error) {
	c, err := g.Repository.FindCodeByHash(ctx, hash)
	close(g.reached)
	<-g.release
	return c, err
}
func (g grantReadGate) FindRefreshTokenByHash(ctx context.Context, hash string) (oauth.RefreshToken, error) {
	r, err := g.Repository.FindRefreshTokenByHash(ctx, hash)
	close(g.reached)
	<-g.release
	return r, err
}

type grantSigningGate struct {
	auth.JWTIssuer
	reached, release chan struct{}
}

func (g grantSigningGate) IssueOAuthAccessToken(ctx context.Context, u users.User, clientID, scope string) (string, time.Time, error) {
	raw, expiry, err := g.JWTIssuer.IssueOAuthAccessToken(ctx, u, clientID, scope)
	close(g.reached)
	<-g.release
	return raw, expiry, err
}

func TestOAuthGrantCannotSurviveRevocation(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		for _, phase := range []string{"после чтения grant", "после подписи"} {
			for _, action := range []string{"смена пароля", "сброс пароля", "блокировка и разблокировка", "выход на всех устройствах", "удаление"} {
				t.Run(kind+"/"+phase+"/"+action, func(t *testing.T) {
					f := newOAuthFixture(t, false)
					in := f.source(t, kind)
					before := f.refreshCount(t, false)
					reached, release := make(chan struct{}), make(chan struct{})
					var once sync.Once
					unblock := func() { once.Do(func() { close(release) }) }
					t.Cleanup(unblock)
					svc := f.newOAuthService(grantReadGate{f.repo, reached, release}, f.issuer)
					if phase == "после подписи" {
						svc = f.newOAuthService(f.repo, grantSigningGate{f.issuer, reached, release})
					}
					result := make(chan error, 1)
					go func() {
						out, err := svc.Token(context.Background(), in)
						if out.AccessToken != "" || out.RefreshToken != "" {
							err = errors.New("полномочия выданы после отзыва")
						}
						result <- err
					}()
					waitLoginGate(t, reached)
					f.revoke(t, action)
					unblock()
					select {
					case err := <-result:
						if !errors.Is(err, oauth.ErrInvalidGrant) {
							t.Fatalf("незавершённый обмен пережил отзыв: %v", err)
						}
					case <-time.After(10 * time.Second):
						t.Fatal("обмен не завершился")
					}
					if f.refreshCount(t, false) != before || f.refreshCount(t, true) != 0 {
						t.Fatal("после отзыва создан новый refresh-токен")
					}
				})
			}
		}
	}
}

func TestOAuthConcurrentGrantExchange(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		t.Run(kind, func(t *testing.T) {
			f := newOAuthFixture(t, false)
			in := f.source(t, kind)
			start, errs := make(chan struct{}), make(chan error, 2)
			for range 2 {
				go func() { <-start; _, err := f.service.Token(context.Background(), in); errs <- err }()
			}
			close(start)
			successes := 0
			for range 2 {
				if err := <-errs; err == nil {
					successes++
				} else if !errors.Is(err, oauth.ErrInvalidGrant) {
					t.Fatal(err)
				}
			}
			if successes != 1 {
				t.Fatalf("один grant успешно обменян %d раз", successes)
			}
			wantLive := 1
			if kind == "refresh_token" {
				wantLive = 0
			}
			if got := f.refreshCount(t, true); got != wantLive {
				t.Fatalf("живых токенов: %d, ожидалось %d", got, wantLive)
			}
		})
	}
}

func TestOAuthBadPKCEAndRedirectDoNotConsumeCode(t *testing.T) {
	f := newOAuthFixture(t, false)
	in := f.codeInput(t)
	for _, field := range []string{"verifier", "redirect"} {
		bad := in
		if field == "verifier" {
			bad.CodeVerifier = strings.Repeat("b", 43)
		} else {
			bad.RedirectURI += "/"
		}
		if _, err := f.service.Token(context.Background(), bad); !errors.Is(err, oauth.ErrInvalidGrant) {
			t.Fatalf("неверная привязка кода принята: %v", err)
		}
		f.assertUnused(t, in)
	}
	if _, err := f.service.Token(context.Background(), in); err != nil {
		t.Fatalf("правильный запрос после ошибок отклонён: %v", err)
	}
}

func TestOAuthGrantExpiresWhileSigning(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		t.Run(kind, func(t *testing.T) {
			f := newOAuthFixture(t, false)
			in := f.source(t, kind)
			before := f.refreshCount(t, false)
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			svc := f.newOAuthService(f.repo, grantSigningGate{f.issuer, reached, release})
			result := make(chan error, 1)
			go func() { _, err := svc.Token(context.Background(), in); result <- err }()
			waitLoginGate(t, reached)
			query := `UPDATE oauth_authorization_codes SET expires_at=clock_timestamp()-interval '1 second' WHERE code_hash=$1`
			if kind == "refresh_token" {
				query = `UPDATE refresh_tokens SET expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`
			}
			_, err := f.pool.Exec(context.Background(), query, sourceHash(in))
			unblock()
			if err != nil {
				t.Fatal(err)
			}
			if err := <-result; !errors.Is(err, oauth.ErrInvalidGrant) {
				t.Fatalf("истёкший grant принят: %v", err)
			}
			f.assertUnused(t, in)
			if f.refreshCount(t, false) != before {
				t.Fatal("истёкший grant создал токен")
			}
		})
	}
}

func TestOAuthRefreshRevokedWhileSigning(t *testing.T) {
	for _, action := range []string{"семья", "все refresh-токены"} {
		t.Run(action, func(t *testing.T) {
			f := newOAuthFixture(t, false)
			in := f.source(t, "refresh_token")
			before := f.refreshCount(t, false)
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			svc := f.newOAuthService(f.repo, grantSigningGate{f.issuer, reached, release})
			result := make(chan error, 1)
			go func() { _, err := svc.Token(context.Background(), in); result <- err }()
			waitLoginGate(t, reached)
			var err error
			if action == "семья" {
				source, findErr := f.repo.FindRefreshTokenByHash(context.Background(), sourceHash(in))
				if findErr != nil {
					t.Fatal(findErr)
				}
				err = f.repo.RevokeRefreshFamily(context.Background(), source.FamilyID)
			} else {
				err = f.repo.RevokeRefreshTokensByUser(context.Background(), f.user.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			unblock()
			if err := <-result; !errors.Is(err, oauth.ErrInvalidGrant) {
				t.Fatalf("отозванный refresh-токен принят: %v", err)
			}
			if f.refreshCount(t, false) != before || f.refreshCount(t, true) != 0 {
				t.Fatal("отозванный источник создал новый токен")
			}
		})
	}
}

func TestOAuthClientChangesWhileSigning(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		for _, action := range []string{"отключение", "ротация секрета"} {
			t.Run(kind+"/"+action, func(t *testing.T) {
				f := newOAuthFixture(t, true)
				in := f.source(t, kind)
				before := f.refreshCount(t, false)
				reached, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				unblock := func() { once.Do(func() { close(release) }) }
				t.Cleanup(unblock)
				svc := f.newOAuthService(f.repo, grantSigningGate{f.issuer, reached, release})
				result := make(chan error, 1)
				go func() {
					out, err := svc.Token(context.Background(), in)
					if out.AccessToken != "" || out.RefreshToken != "" {
						err = errors.New("полномочия выданы после изменения клиента")
					}
					result <- err
				}()
				waitLoginGate(t, reached)
				if action == "отключение" {
					client := f.client
					client.Enabled = false
					if _, err := f.repo.UpdateClient(context.Background(), client); err != nil {
						t.Fatal(err)
					}
				} else {
					_, secret, err := f.repo.RotateClientSecret(context.Background(), f.client.ID)
					if err != nil {
						t.Fatal(err)
					}
					// Запрос в goroutine использует уже переданную копию TokenInput.
					f.clientSecret = secret
				}
				unblock()
				if err := <-result; !errors.Is(err, oauth.ErrInvalidClient) {
					t.Fatalf("изменённый клиент завершил обмен: %v", err)
				}
				f.assertUnused(t, in)
				if f.refreshCount(t, false) != before {
					t.Fatal("ошибка клиента сохранила новый токен")
				}
				if action == "отключение" {
					if _, err := f.repo.UpdateClient(context.Background(), f.client); err != nil {
						t.Fatal(err)
					}
				} else {
					in.ClientSecret = f.clientSecret
				}
				if _, err := f.service.Token(context.Background(), in); err != nil {
					t.Fatalf("действующий клиент не смог повторить обмен: %v", err)
				}
			})
		}
	}
}

type codeCreationGate struct {
	oauth.Repository
	reached, release chan struct{}
}

func (g codeCreationGate) CreateCode(ctx context.Context, c oauth.AuthorizationCode) (oauth.AuthorizationCode, error) {
	close(g.reached)
	<-g.release
	return g.Repository.CreateCode(ctx, c)
}

func TestOAuthAuthorizationRechecksSession(t *testing.T) {
	for _, action := range []string{"выход на всех устройствах", "блокировка и разблокировка"} {
		t.Run(action, func(t *testing.T) {
			f := newOAuthFixture(t, false)
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			svc := f.newOAuthService(codeCreationGate{f.repo, reached, release}, f.issuer)
			result := make(chan error, 1)
			go func() {
				out, err := svc.Authorize(context.Background(), oauth.AuthorizeInput{ResponseType: "code", ClientID: f.client.ClientID,
					RedirectURI: grantRedirectURI, Scope: "openid", SessionToken: f.session, CodeChallenge: "challenge", CodeChallengeMethod: "S256"})
				if out.Code != "" {
					err = errors.New("код выдан по отозванной сессии")
				}
				result <- err
			}()
			waitLoginGate(t, reached)
			f.revoke(t, action)
			unblock()
			if err := <-result; !errors.Is(err, oauth.ErrLoginRequired) {
				t.Fatalf("отозванная сессия создала authorization code: %v", err)
			}
			var count int
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM oauth_authorization_codes WHERE user_id=$1`, f.user.ID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("код сохранился после отзыва сессии")
			}
		})
	}
}

type failedGrantSigner struct{ auth.JWTIssuer }

func (failedGrantSigner) IssueOAuthAccessToken(context.Context, users.User, string, string) (string, time.Time, error) {
	return "", time.Time{}, errors.New("тестовый отказ подписи")
}

type duplicateRefresh struct {
	oauth.Repository
	hash string
}

func (r duplicateRefresh) ExchangeGrant(ctx context.Context, e oauth.GrantExchange) error {
	e.RefreshToken.TokenHash = r.hash
	return r.Repository.ExchangeGrant(ctx, e)
}

func TestOAuthFailedExchangeDoesNotSpendGrant(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		for _, failure := range []string{"подпись", "хранение", "аудит"} {
			t.Run(kind+"/"+failure, func(t *testing.T) {
				f := newOAuthFixture(t, false)
				seed := f.source(t, "refresh_token")
				in := seed
				if kind == "authorization_code" {
					in = f.codeInput(t)
				}
				before := f.refreshCount(t, false)
				svc := f.service
				removeTrigger := func() {}
				switch failure {
				case "подпись":
					svc = f.newOAuthService(f.repo, failedGrantSigner{f.issuer})
				case "хранение":
					svc = f.newOAuthService(duplicateRefresh{f.repo, sourceHash(seed)}, f.issuer)
				case "аудит":
					_, err := f.pool.Exec(context.Background(), `CREATE FUNCTION reject_grant_audit() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN IF NEW.action='security.refresh_tokens.insert' THEN RAISE EXCEPTION 'PRIVATE_AUDIT_ERROR'; END IF; RETURN NEW; END; $$;
					CREATE TRIGGER reject_grant_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_grant_audit()`)
					if err != nil {
						t.Fatal(err)
					}
					removeTrigger = func() {
						_, _ = f.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS reject_grant_audit ON audit_logs; DROP FUNCTION IF EXISTS reject_grant_audit()`)
					}
					defer removeTrigger()
				}
				if failure == "аудит" {
					r := chi.NewRouter()
					identity := func(h http.Handler) http.Handler { return h }
					oauth.RegisterRoutes(r, svc, identity, func(string, string) func(http.Handler) http.Handler { return identity })
					form := url.Values{"grant_type": {in.GrantType}, "client_id": {in.ClientID}, "code": {in.Code}, "redirect_uri": {in.RedirectURI}, "code_verifier": {in.CodeVerifier}, "refresh_token": {in.RefreshToken}}
					req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					w := httptest.NewRecorder()
					r.ServeHTTP(w, req)
					if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") || strings.Contains(w.Body.String(), "PRIVATE_AUDIT_ERROR") {
						t.Fatal("ответ раскрыл ошибку БД или сообщил успех")
					}
				} else {
					out, err := svc.Token(context.Background(), in)
					if err == nil || out.AccessToken != "" || out.RefreshToken != "" {
						t.Fatal("выданы полномочия при ошибке обмена")
					}
				}
				f.assertUnused(t, in)
				if f.refreshCount(t, false) != before {
					t.Fatal("после ошибки сохранился новый токен")
				}
				removeTrigger()
				if _, err := f.service.Token(context.Background(), in); err != nil {
					t.Fatalf("повтор после исправления ошибки неуспешен: %v", err)
				}
			})
		}
	}
}

func TestOAuthGrantMigrationRejectsLegacyGrants(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	down, err := migrations.FS.ReadFile("000020_oauth_grant_versions.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, err := migrations.FS.ReadFile("000020_oauth_grant_versions.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, string(down)); err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	clientID := "legacy-" + userID.String()
	if _, err := tx.Exec(ctx, `INSERT INTO users(id,username,email,status,source) VALUES($1,$2,$2||'@example.test','active','local')`, userID, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO oauth_clients(client_id,name,type) VALUES($1,'Старые grants','public')`, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO oauth_authorization_codes(code_hash,user_id,client_id,redirect_uri,scope,expires_at) VALUES($1,$2,$3,'https://client.example/cb','openid',now()+interval '1 hour')`, auth.HashSessionToken(clientID), userID, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens(token_hash,user_id,client_id,family_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 hour')`, auth.HashSessionToken(clientID), userID, clientID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, string(up)); err != nil {
		t.Fatal(err)
	}
	var used, revoked bool
	if err := tx.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM oauth_authorization_codes WHERE user_id=$1`, userID).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE user_id=$1`, userID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if !used || !revoked {
		t.Fatal("миграция оставила grants без подтверждённой версии")
	}
	var auditCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_logs a JOIN oauth_authorization_codes c ON a.target_id=c.id::text WHERE a.action='security.oauth_authorization_codes.update' AND c.user_id=$1`, userID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatal("отзыв старого authorization code не записан в аудит")
	}
}
