//go:build integration

package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/middleware"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/oidc"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newSettingsService(f *loginFixture) *account.Service {
	return account.NewService(f.users, f.credentials, account.NewPostgresRecoveryCodeRepository(f.pool), f.hasher,
		secrets.NewAESGCM(testEncryptionKey), &captureMailer{}, f.audit, "http://localhost:8080",
		middleware.NewPostgresTokenBucketLimiter(f.pool, account.MFASettingsRate, account.MFASettingsBurst))
}

func credentialOwner(t *testing.T, f *loginFixture) account.CredentialOwner {
	t.Helper()
	u, err := f.users.FindByID(context.Background(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return account.CredentialOwner{UserID: u.ID, Email: u.Email, AuthVersion: u.AuthVersion}
}

func resetLink(t *testing.T, f *loginFixture) string {
	t.Helper()
	raw := uuid.NewString()
	if err := f.credentials.CreatePasswordReset(context.Background(), credentialOwner(t, f), account.HashToken(raw), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return raw
}

func rejectSecurityAudit(t *testing.T, pool *pgxpool.Pool, action string) func() {
	t.Helper()
	// Имена и аргумент задаются только тестом; секреты в исключение не включаются.
	query := `CREATE FUNCTION reject_p1_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.action=TG_ARGV[0] THEN RAISE EXCEPTION 'тестовый отказ аудита'; END IF;
		RETURN NEW; END; $$;
		CREATE TRIGGER reject_p1_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_p1_audit('` + strings.ReplaceAll(action, "'", "''") + `')`
	if _, err := pool.Exec(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := pool.Exec(context.Background(), `DROP TRIGGER reject_p1_audit ON audit_logs; DROP FUNCTION reject_p1_audit()`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP1ResetLinksRevokedWithCredentials(t *testing.T) {
	for _, action := range []string{"смена пароля", "сброс пароля", "блокировка и разблокировка", "удаление", "выход на всех устройствах"} {
		t.Run(action, func(t *testing.T) {
			f := newLoginFixture(t, false)
			first, second := resetLink(t, f), resetLink(t, f)
			if action == "сброс пароля" {
				if _, err := f.credentials.ResetPassword(context.Background(), account.HashToken(first), "unused-hash"); !errors.Is(err, storage.ErrNotFound) {
					t.Fatal("предыдущая ссылка доступна после повторного запроса")
				}
				if err := f.account.ResetPassword(context.Background(), second, replacementPassword, "", ""); err != nil {
					t.Fatal(err)
				}
			} else {
				f.revoke(t, action)
			}
			for _, raw := range []string{first, second} {
				if _, err := f.credentials.ResetPassword(context.Background(), account.HashToken(raw), "unused-hash"); !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("старая ссылка принята после %s: %v", action, err)
				}
			}
		})
	}
}

func TestP1ResetLinksConcurrencyAndAuditRollback(t *testing.T) {
	t.Run("параллельный сброс", func(t *testing.T) {
		f := newLoginFixture(t, false)
		links := []string{resetLink(t, f), resetLink(t, f)}
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, raw := range links {
			go func() {
				<-start
				_, err := f.credentials.ResetPassword(context.Background(), account.HashToken(raw), "new-hash")
				results <- err
			}()
		}
		close(start)
		success := 0
		for range links {
			err := <-results
			if err == nil {
				success++
			} else if !errors.Is(err, storage.ErrNotFound) {
				t.Fatal(err)
			}
		}
		if success != 1 {
			t.Fatalf("успешных конкурентных сбросов: %d", success)
		}
	})
	t.Run("ошибка обязательного аудита", func(t *testing.T) {
		f := newLoginFixture(t, false)
		raw := resetLink(t, f)
		restore := rejectSecurityAudit(t, f.pool, "security.users.update")
		_, err := f.credentials.ResetPassword(context.Background(), account.HashToken(raw), "new-hash")
		restore()
		if err == nil {
			t.Fatal("сброс пережил отказ аудита")
		}
		u, err := f.users.FindByID(context.Background(), f.user.ID)
		if err != nil || *u.PasswordHash != *f.user.PasswordHash {
			t.Fatal("пароль изменён при откате")
		}
		if _, err := f.credentials.ResetPassword(context.Background(), account.HashToken(raw), "new-hash"); err != nil {
			t.Fatalf("ссылка потеряна после отката: %v", err)
		}
	})
}

func TestP1EmailChangeInvalidatesAddressProofAndLinks(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := context.Background()
	owner := credentialOwner(t, f)
	verify := uuid.NewString()
	reset := resetLink(t, f)
	if err := f.credentials.RotateEmailVerification(ctx, owner, account.HashToken(verify), time.Now().Add(time.Hour), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	u := f.user
	u.Email = "changed-" + u.Email
	if _, err := f.users.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := f.credentials.VerifyEmail(ctx, account.HashToken(verify)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("старая ссылка подтвердила новый адрес: %v", err)
	}
	if _, err := f.credentials.ResetPassword(ctx, account.HashToken(reset), "changed-hash"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("ссылка прежнего адреса изменила пароль")
	}
	if err := f.credentials.CreatePasswordReset(ctx, owner, account.HashToken(uuid.NewString()), time.Now().Add(time.Hour)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("устаревший снимок выпустил новую ссылку")
	}
	current := credentialOwner(t, f)
	fresh := uuid.NewString()
	if err := f.credentials.RotateEmailVerification(ctx, current, account.HashToken(fresh), time.Now().Add(time.Hour), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.credentials.VerifyEmail(ctx, account.HashToken(fresh)); err != nil {
		t.Fatal(err)
	}
	u, err := f.users.FindByID(ctx, f.user.ID)
	if err != nil || !u.EmailVerified {
		t.Fatal("новый адрес не подтверждён")
	}
	u.Email = "next-" + u.Email
	u, err = f.users.Update(ctx, u)
	if err != nil || u.EmailVerified {
		t.Fatal("новый адрес унаследовал подтверждение")
	}
}

func TestP1EmailVerificationRacesAddressChange(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := context.Background()
	raw := uuid.NewString()
	if err := f.credentials.RotateEmailVerification(ctx, credentialOwner(t, f), account.HashToken(raw), time.Now().Add(time.Hour), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-start
		_, err := f.credentials.VerifyEmail(ctx, account.HashToken(raw))
		if errors.Is(err, storage.ErrNotFound) {
			err = nil
		}
		results <- err
	}()
	go func() {
		<-start
		u := f.user
		u.Email = "race-" + u.Email
		_, err := f.users.Update(ctx, u)
		results <- err
	}()
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	u, err := f.users.FindByID(ctx, f.user.ID)
	if err != nil || u.EmailVerified || u.Email == f.user.Email {
		t.Fatal("гонка подтвердила чужой адрес")
	}
}

func TestP1DeletingOAuthClientDoesNotRestoreGrants(t *testing.T) {
	for _, confidential := range []bool{false, true} {
		t.Run(map[bool]string{false: "публичный", true: "конфиденциальный"}[confidential], func(t *testing.T) {
			f := newOAuthFixture(t, confidential)
			ctx := context.Background()
			input := f.source(t, "refresh_token")
			issuer := f.issuer.(*oidc.Service)
			oldAccess, _, err := issuer.IssueOAuthAccessToken(ctx, f.user, f.client.ClientID, "openid profile", f.client.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := func() error {
				_, err := f.pool.Exec(ctx, `INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,'openid profile')`, f.user.ID, f.client.ClientID)
				return err
			}(); err != nil {
				t.Fatal(err)
			}
			if err := f.repo.DeleteClient(ctx, f.client.ID); err != nil {
				t.Fatal(err)
			}
			c := f.client
			c.ID = uuid.Nil
			created, secret, err := f.repo.CreateClient(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			if created.ID == f.client.ID {
				t.Fatal("повторно использован экземпляр клиента")
			}
			input.ClientSecret = secret
			if _, err := f.service.Token(ctx, input); !errors.Is(err, oauth.ErrInvalidGrant) {
				t.Fatalf("старый refresh принят новым клиентом: %v", err)
			}
			if _, err := f.repo.GetConsent(ctx, f.user.ID, c.ClientID); !errors.Is(err, storage.ErrNotFound) {
				t.Fatal("восстановилось прежнее согласие")
			}
			if f.refreshCount(t, false) != 0 {
				t.Fatal("удаление оставило refresh-токены")
			}
			freshAccess, _, err := issuer.IssueOAuthAccessToken(ctx, f.user, created.ClientID, "openid profile", created.ID)
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			oidc.RegisterRoutes(router, issuer, f.users, f.repo)
			f.service.WithTokenVerifier(issuer)
			for _, token := range []struct {
				raw    string
				active bool
			}{{oldAccess, false}, {freshAccess, true}} {
				req := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
				req.Header.Set("Authorization", "Bearer "+token.raw)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				want := http.StatusUnauthorized
				if token.active {
					want = http.StatusOK
				}
				if w.Code != want {
					t.Fatalf("UserInfo: active=%v, статус=%d", token.active, w.Code)
				}
				out, err := f.service.Introspect(ctx, oauth.IntrospectInput{Token: token.raw, ClientID: created.ClientID, ClientSecret: secret})
				if err != nil || out["active"] != token.active {
					t.Fatalf("introspection: active=%v, ответ=%v, ошибка=%v", token.active, out, err)
				}
			}
		})
	}
}

type clientMutationIssuer struct {
	auth.JWTIssuer
	mutate func()
}

func (i clientMutationIssuer) IssueClientCredentialsToken(ctx context.Context, u users.User, clientID, scope string) (string, time.Time, error) {
	raw, expires, err := i.JWTIssuer.IssueClientCredentialsToken(ctx, u, clientID, scope)
	if err == nil {
		i.mutate()
	}
	return raw, expires, err
}

func TestP1ClientCredentialsRechecksClientAfterSigning(t *testing.T) {
	for _, change := range []string{"scopes", "отключение", "удаление", "ротация секрета"} {
		t.Run(change, func(t *testing.T) {
			f := newOAuthFixture(t, true)
			ctx := context.Background()
			var mutationErr error
			issuer := clientMutationIssuer{JWTIssuer: f.issuer, mutate: func() {
				switch change {
				case "scopes":
					c := f.client
					c.AllowedScopes = []string{"openid"}
					_, mutationErr = f.repo.UpdateClient(ctx, c)
				case "отключение":
					c := f.client
					c.Enabled = false
					_, mutationErr = f.repo.UpdateClient(ctx, c)
				case "удаление":
					mutationErr = f.repo.DeleteClient(ctx, f.client.ID)
				case "ротация секрета":
					_, _, mutationErr = f.repo.RotateClientSecret(ctx, f.client.ID)
				}
			}}
			svc := f.newOAuthService(f.repo, issuer)
			_, err := svc.Token(ctx, oauth.TokenInput{GrantType: "client_credentials", ClientID: f.client.ClientID, ClientSecret: f.clientSecret, Scope: "profile"})
			if mutationErr != nil {
				t.Fatal(mutationErr)
			}
			want := oauth.ErrInvalidClient
			if change == "scopes" {
				want = oauth.ErrInvalidScope
			}
			if !errors.Is(err, want) {
				t.Fatalf("сервисный токен выдан после изменения клиента: %v", err)
			}
		})
	}
}

func (i clientMutationIssuer) IssueOAuthAccessToken(ctx context.Context, u users.User, clientID, scope string, clientInstanceID uuid.UUID) (string, time.Time, error) {
	raw, expires, err := i.JWTIssuer.IssueOAuthAccessToken(ctx, u, clientID, scope, clientInstanceID)
	if err == nil {
		i.mutate()
	}
	return raw, expires, err
}

func TestP1GrantRechecksClientAfterSigning(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		for _, mutation := range []string{"scopes", "замена клиента"} {
			t.Run(kind+"/"+mutation, func(t *testing.T) {
				f := newOAuthFixture(t, false)
				in := f.source(t, kind)
				ctx := context.Background()
				var mutationErr error
				issuer := clientMutationIssuer{JWTIssuer: f.issuer, mutate: func() {
					if mutation == "scopes" {
						c := f.client
						c.AllowedScopes = []string{"openid"}
						_, mutationErr = f.repo.UpdateClient(ctx, c)
					} else {
						mutationErr = f.repo.DeleteClient(ctx, f.client.ID)
						if mutationErr == nil {
							_, _, mutationErr = f.repo.CreateClient(ctx, f.client)
						}
					}
				}}
				svc := f.newOAuthService(f.repo, issuer)
				_, err := svc.Token(ctx, in)
				if mutationErr != nil {
					t.Fatal(mutationErr)
				}
				want := oauth.ErrInvalidScope
				if mutation != "scopes" {
					want = oauth.ErrInvalidClient
				}
				if !errors.Is(err, want) {
					t.Fatalf("обмен после изменения клиента: %v", err)
				}
				if mutation == "scopes" {
					if kind == "authorization_code" {
						c, err := f.repo.FindCodeByHash(ctx, sourceHash(in))
						if err != nil || c.UsedAt != nil {
							t.Fatal("отказ израсходовал code")
						}
					} else {
						r, err := f.repo.FindRefreshTokenByHash(ctx, sourceHash(in))
						if err != nil || r.RotatedAt != nil {
							t.Fatal("отказ израсходовал refresh")
						}
					}
				}
			})
		}
	}
}

func TestP1OAuthLogoutRollsBackAndReportsFailure(t *testing.T) {
	f := newOAuthFixture(t, false)
	ctx := context.Background()
	in := f.source(t, "refresh_token")
	r := chi.NewRouter()
	identity := func(h http.Handler) http.Handler { return h }
	oauth.RegisterRoutes(r, f.service, identity, func(string, string) func(http.Handler) http.Handler { return identity })
	logout := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth2/logout", nil)
		req.AddCookie(&http.Cookie{Name: "sso_session", Value: f.session})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	restore := rejectSecurityAudit(t, f.pool, "security.refresh_tokens.update")
	w := logout()
	restore()
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("ошибка отзыва представлена успешным выходом")
	}
	session, err := f.sessions.FindByTokenHash(ctx, auth.HashSessionToken(f.session))
	if err != nil || session.RevokedAt != nil {
		t.Fatal("частично отозвана сессия")
	}
	if f.refreshCount(t, true) != 1 {
		t.Fatal("частично отозван refresh")
	}
	if w := logout(); w.Code != http.StatusOK {
		t.Fatalf("повторный выход не выполнен: %d", w.Code)
	}
	if _, err := f.service.Token(ctx, in); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatal("refresh пережил выход")
	}
	if w := logout(); w.Code != http.StatusOK {
		t.Fatal("выход не идемпотентен")
	}
}

func TestP1MFASettingsBudgetAcrossInstances(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	// Каждый сервис использует свой адаптер общего ограничителя PostgreSQL.
	services := []*account.Service{f.account, newSettingsService(f)}
	start := make(chan struct{})
	results := make(chan error, 20)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- services[i%2].MFADisable(ctx, f.user.ID, "invalid-recovery-code")
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	checked, denied := 0, 0
	for err := range results {
		switch {
		case errors.Is(err, account.ErrInvalidCode):
			checked++
		case errors.Is(err, account.ErrMFARateLimited):
			denied++
		default:
			t.Fatalf("неожиданная ошибка: %v", err)
		}
	}
	if checked != account.MFASettingsBurst || denied != 20-account.MFASettingsBurst {
		t.Fatalf("проверено=%d, отклонено=%d", checked, denied)
	}
	var plainKeys int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM rate_limit_buckets WHERE octet_length(key_hash)<>32`).Scan(&plainKeys); err != nil || plainKeys != 0 {
		t.Fatal("ключи бюджета сохранены без SHA-256")
	}
	// Исчерпание настройки не расходует бюджет завершения MFA-входа.
	if _, err := f.service.CompleteMFALogin(ctx, f.login(t).MFAToken, "recovery-one", auth.LoginInput{}); err != nil {
		t.Fatal(err)
	}
}
