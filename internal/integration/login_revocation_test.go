//go:build integration

package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/middleware"
	"github.com/chitushka/sso/internal/oidc"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const loginPassword = "InitialPassword123!"
const replacementPassword = "ReplacementPassword123!"

type loginFixture struct {
	pool        *pgxpool.Pool
	users       *users.PostgresRepository
	sessions    *auth.PostgresSessionRepository
	credentials *account.PostgresTokenRepository
	account     *account.Service
	hasher      auth.PasswordHasher
	issuer      auth.JWTIssuer
	audit       audit.Repository
	user        users.User
	service     *auth.Service
}

func newLoginFixture(t *testing.T, withMFA bool) *loginFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f := &loginFixture{pool: pool, users: users.NewPostgresRepository(pool), sessions: auth.NewPostgresSessionRepository(pool),
		credentials: account.NewPostgresTokenRepository(pool), hasher: auth.NewArgon2idHasher(), audit: audit.NewPostgresRepository(pool)}
	hash, err := f.hasher.Hash(ctx, loginPassword)
	if err != nil {
		t.Fatal(err)
	}
	name := "login-revocation-" + uuid.NewString()
	f.user, err = f.users.Create(ctx, users.User{Username: name, Email: name + "@example.test", PasswordHash: &hash, Status: users.StatusActive, Source: users.SourceLocal})
	if err != nil {
		t.Fatal(err)
	}
	encryptor := secrets.NewAESGCM(testEncryptionKey)
	f.account = account.NewService(f.users, f.credentials, account.NewPostgresRecoveryCodeRepository(pool), f.hasher, encryptor, &captureMailer{}, f.audit, "http://localhost:8080", middleware.NewPostgresTokenBucketLimiter(pool, account.MFASettingsRate, account.MFASettingsBurst))
	f.issuer = oidc.NewService("http://localhost:8080", oidc.NewPostgresKeyStore(pool, encryptor))
	if withMFA {
		encrypted, err := encryptor.Encrypt("JBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.users.SetMFA(ctx, f.user.ID, false, encrypted); err != nil {
			t.Fatal(err)
		}
		if err := f.credentials.ActivateMFA(ctx, f.user.ID, encrypted, []string{account.HashToken("recovery-one"), account.HashToken("recovery-two")}); err != nil {
			t.Fatal(err)
		}
		f.user, err = f.users.FindByID(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	f.service = f.newService(f.hasher, f.account)
	return f
}

func (f *loginFixture) newService(hasher auth.PasswordHasher, verifier auth.MFAVerifier) *auth.Service {
	svc, err := auth.NewService(f.users, f.sessions, f.audit, hasher, time.Hour, auth.LoginSecurity{MFA: verifier, Pending: f.sessions,
		PasswordLimiter: middleware.NewPostgresTokenBucketLimiter(f.pool, auth.PasswordLoginRate, auth.PasswordLoginBurst),
		MFALimiter:      middleware.NewPostgresTokenBucketLimiter(f.pool, auth.MFALoginRate, auth.MFALoginBurst)})
	if err != nil {
		panic(err)
	}
	return svc
}

func (f *loginFixture) login(t *testing.T) auth.LoginResult {
	t.Helper()
	r, err := f.service.Login(context.Background(), auth.LoginInput{Username: f.user.Username, Password: loginPassword})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *loginFixture) revoke(t *testing.T, action string) {
	t.Helper()
	ctx := context.Background()
	switch action {
	case "смена пароля":
		if err := f.account.ChangePassword(ctx, f.user.ID, loginPassword, replacementPassword); err != nil {
			t.Fatal(err)
		}
	case "сброс пароля":
		resetToken := uuid.NewString()
		current, err := f.users.FindByID(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.credentials.CreatePasswordReset(ctx, account.CredentialOwner{UserID: current.ID, Email: current.Email, AuthVersion: current.AuthVersion}, account.HashToken(resetToken), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := f.account.ResetPassword(ctx, resetToken, replacementPassword, "", ""); err != nil {
			t.Fatal(err)
		}
	case "блокировка и разблокировка":
		for _, status := range []users.Status{users.StatusBlocked, users.StatusActive} {
			u := f.user
			u.Status = status
			if _, err := f.users.Update(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
	case "выход на всех устройствах":
		if err := f.sessions.RevokeAllByUser(ctx, f.user.ID); err != nil {
			t.Fatal(err)
		}
	case "удаление":
		u := f.user
		u.Status = users.StatusDeleted
		if _, err := f.users.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
	case "перенастройка MFA":
		if err := f.users.SetMFA(ctx, f.user.ID, false, ""); err != nil {
			t.Fatal(err)
		}
		if err := f.users.SetMFA(ctx, f.user.ID, true, f.user.MFASecret); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("неизвестное действие")
	}
}

func assertNoLiveSessions(t *testing.T, f *loginFixture) {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL`, f.user.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("после отзыва осталось %d сессий", count)
	}
}

func TestPendingMFALoginRevoked(t *testing.T) {
	for _, action := range []string{"смена пароля", "сброс пароля", "блокировка и разблокировка", "выход на всех устройствах", "удаление", "перенастройка MFA"} {
		t.Run(action, func(t *testing.T) {
			f := newLoginFixture(t, true)
			pending := f.login(t)
			var hash string
			if err := f.pool.QueryRow(context.Background(), `SELECT token_hash FROM mfa_login_challenges WHERE user_id=$1`, f.user.ID).Scan(&hash); err != nil {
				t.Fatal(err)
			}
			if hash != auth.HashSessionToken(pending.MFAToken) || hash == pending.MFAToken {
				t.Fatal("контекст хранится без хеша")
			}
			f.revoke(t, action)
			if _, err := f.service.CompleteMFALogin(context.Background(), pending.MFAToken, "recovery-one", auth.LoginInput{}); !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrInvalidMFAContext) {
				t.Fatalf("отозванный первый фактор принят: %v", err)
			}
			assertNoLiveSessions(t, f)
			if action == "удаление" {
				return
			}
			password := loginPassword
			if action == "смена пароля" || action == "сброс пароля" {
				password = replacementPassword
			}
			fresh, err := f.service.Login(context.Background(), auth.LoginInput{Username: f.user.Username, Password: password})
			if err != nil || !fresh.MFARequired {
				t.Fatalf("новый вход недоступен: %v", err)
			}
			if _, err := f.service.CompleteMFALogin(context.Background(), fresh.MFAToken, "recovery-one", auth.LoginInput{}); err != nil {
				t.Fatalf("свежий контекст не принят: %v", err)
			}
		})
	}
}

type gatedHasher struct {
	auth.PasswordHasher
	reached, release chan struct{}
}

func (h gatedHasher) Verify(ctx context.Context, password, hash string) (bool, error) {
	ok, err := h.PasswordHasher.Verify(ctx, password, hash)
	close(h.reached)
	<-h.release
	return ok, err
}

type gatedVerifier struct {
	auth.MFAVerifier
	reached, release chan struct{}
}

func (v gatedVerifier) VerifyCode(ctx context.Context, u users.User, code string) (bool, error) {
	ok, err := v.MFAVerifier.VerifyCode(ctx, u, code)
	close(v.reached)
	<-v.release
	return ok, err
}

func waitLoginGate(t *testing.T, reached <-chan struct{}) {
	t.Helper()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("вход не достиг проверяемого шага")
	}
}

func TestLoginRevocationDuringVerification(t *testing.T) {
	for _, phase := range []string{"пароль без MFA", "пароль перед MFA", "второй фактор"} {
		for _, action := range []string{"смена пароля", "сброс пароля", "блокировка и разблокировка", "выход на всех устройствах", "удаление"} {
			t.Run(phase+"/"+action, func(t *testing.T) {
				f := newLoginFixture(t, phase != "пароль без MFA")
				reached, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				unblock := func() { once.Do(func() { close(release) }) }
				t.Cleanup(unblock)
				result := make(chan error, 1)
				if phase == "второй фактор" {
					pending := f.login(t)
					svc := f.newService(f.hasher, gatedVerifier{f.account, reached, release})
					go func() {
						_, err := svc.CompleteMFALogin(context.Background(), pending.MFAToken, "recovery-one", auth.LoginInput{})
						result <- err
					}()
				} else {
					svc := f.newService(gatedHasher{f.hasher, reached, release}, f.account)
					go func() {
						_, err := svc.Login(context.Background(), auth.LoginInput{Username: f.user.Username, Password: loginPassword})
						result <- err
					}()
				}
				waitLoginGate(t, reached)
				f.revoke(t, action)
				unblock()
				select {
				case err := <-result:
					if !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrInvalidMFAContext) {
						t.Fatalf("незавершённый вход пережил отзыв: %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("вход не завершился")
				}
				assertNoLiveSessions(t, f)
			})
		}
	}
}

func TestMFALoginSingleUseAndExpiry(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	pending := f.login(t)
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, code := range []string{"recovery-one", "recovery-two"} {
		go func(code string) {
			<-start
			_, err := f.service.CompleteMFALogin(ctx, pending.MFAToken, code, auth.LoginInput{})
			errs <- err
		}(code)
	}
	close(start)
	successes := 0
	for range 2 {
		if err := <-errs; err == nil {
			successes++
		} else if !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrInvalidMFAContext) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("один контекст создал %d сессий", successes)
	}
	pending = f.login(t)
	if _, err := f.pool.Exec(ctx, `UPDATE mfa_login_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, auth.HashSessionToken(pending.MFAToken)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.CompleteMFALogin(ctx, pending.MFAToken, "recovery-one", auth.LoginInput{}); !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrInvalidMFAContext) {
		t.Fatalf("истёкший контекст принят: %v", err)
	}
	if _, err := f.service.CompleteMFALogin(ctx, "eyJhbGciOiJSUzI1NiJ9.legacy.jwt", "recovery-one", auth.LoginInput{}); !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrInvalidMFAContext) {
		t.Fatal("принят старый JWT-контекст")
	}
}

func TestGlobalLogoutRevokesAllCredentialsHTTP(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	first := f.login(t)
	login, err := f.service.CompleteMFALogin(ctx, first.MFAToken, "recovery-one", auth.LoginInput{})
	if err != nil {
		t.Fatal(err)
	}
	pending := f.login(t)
	clientID := "logout-" + uuid.NewString()
	if _, err := f.pool.Exec(ctx, `INSERT INTO oauth_clients(client_id,name,type) VALUES($1,'Проверка отзыва','public')`, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO refresh_tokens(token_hash,family_id,user_id,client_id,expires_at,auth_version,auth_time) VALUES($1,$2,$3,$4,now()+interval '1 hour',$5,clock_timestamp())`, auth.HashSessionToken(clientID), uuid.New(), f.user.ID, clientID, f.user.AuthVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO oauth_authorization_codes(code_hash,client_id,user_id,redirect_uri,scope,expires_at,auth_version,auth_time) VALUES($1,$2,$3,'https://client.example/cb','openid',now()+interval '1 minute',$4,clock_timestamp())`, auth.HashSessionToken(clientID+"-code"), clientID, f.user.ID, f.user.AuthVersion); err != nil {
		t.Fatal(err)
	}
	// Сессия создана до отзыва: после ответа она также должна стать недействительной.
	r := chi.NewRouter()
	protected := auth.ProtectedAuth(f.sessions, f.users)
	auth.RegisterRoutes(r, f.service, f.users, f.sessions, protected)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions", nil)
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("X-CSRF-Token", "csrf")
	req.AddCookie(&http.Cookie{Name: "sso_session", Value: login.SessionToken})
	req.AddCookie(&http.Cookie{Name: "sso_csrf", Value: "csrf"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("выход: HTTP %d %s", w.Code, w.Body)
	}
	assertNoLiveSessions(t, f)
	if _, err := f.sessions.FindMFALogin(ctx, auth.HashSessionToken(pending.MFAToken)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("контекст пережил общий выход: %v", err)
	}
	var revoked, used bool
	if err := f.pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE client_id=$1`, clientID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("refresh-токен не отозван: %v", err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM oauth_authorization_codes WHERE client_id=$1`, clientID).Scan(&used); err != nil || !used {
		t.Fatalf("код авторизации не отозван: %v", err)
	}
	stale := auth.Session{UserID: f.user.ID, AuthVersion: f.user.AuthVersion, TokenHash: auth.HashSessionToken("stale"), ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := f.sessions.Create(ctx, stale); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("старый снимок полномочий принят: %v", err)
	}
}

func TestGlobalLogoutRollsBackOnAuditFailure(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	first := f.login(t)
	login, err := f.service.CompleteMFALogin(ctx, first.MFAToken, "recovery-one", auth.LoginInput{})
	if err != nil {
		t.Fatal(err)
	}
	pending := f.login(t)
	_, err = f.pool.Exec(ctx, `CREATE FUNCTION reject_global_logout_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	 IF NEW.action='security.users.update' THEN RAISE EXCEPTION 'тестовый отказ аудита'; END IF;
	 RETURN NEW;
	END; $$;
	CREATE TRIGGER reject_global_logout_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_global_logout_audit()`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = f.pool.Exec(ctx, `DROP TRIGGER reject_global_logout_audit ON audit_logs; DROP FUNCTION reject_global_logout_audit()`)
	}()
	if err := f.sessions.RevokeAllByUser(ctx, f.user.ID); err == nil {
		t.Fatal("успех при отказе обязательного аудита")
	}
	current, err := f.users.FindByID(ctx, f.user.ID)
	if err != nil || current.AuthVersion != f.user.AuthVersion {
		t.Fatalf("версия изменилась при откате: %v", err)
	}
	if _, err := f.sessions.FindMFALogin(ctx, auth.HashSessionToken(pending.MFAToken)); err != nil {
		t.Fatalf("контекст не восстановлен откатом: %v", err)
	}
	session, err := f.sessions.FindByTokenHash(ctx, auth.HashSessionToken(login.SessionToken))
	if err != nil || session.RevokedAt != nil {
		t.Fatalf("сессия отозвана после отката: %v", err)
	}
}

func TestMFALoginUsesTOTPReplayProtection(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	pending := f.login(t)
	code := currentTOTP("JBSWY3DPEHPK3PXP")
	if _, err := f.service.CompleteMFALogin(ctx, pending.MFAToken, code, auth.LoginInput{}); err != nil {
		t.Fatal(err)
	}
	other := f.login(t)
	if _, err := f.service.CompleteMFALogin(ctx, other.MFAToken, code, auth.LoginInput{}); !errors.Is(err, auth.ErrInvalidMFACode) {
		t.Fatalf("повтор TOTP принят новым контекстом: %v", err)
	}
}

func TestSessionAndRevocationSerialize(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := context.Background()
	// Имитируем перевод часов назад: прежний порог находится в будущем.
	if _, err := f.pool.Exec(ctx, `UPDATE users SET tokens_invalid_before=clock_timestamp()+interval '1 hour' WHERE id=$1`, f.user.ID); err != nil {
		t.Fatal(err)
	}
	u, err := f.users.FindByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sessions.Create(ctx, auth.Session{UserID: u.ID, AuthVersion: u.AuthVersion, TokenHash: auth.HashSessionToken("before-clock-rollback-" + u.ID.String()), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for range 12 {
		u, err := f.users.FindByID(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			_, err := f.sessions.Create(ctx, auth.Session{UserID: u.ID, AuthVersion: u.AuthVersion, TokenHash: auth.HashSessionToken(uuid.NewString()), ExpiresAt: time.Now().Add(time.Hour)})
			if errors.Is(err, storage.ErrNotFound) {
				err = nil
			}
			results <- err
		}()
		go func() { <-start; results <- f.sessions.RevokeAllByUser(ctx, u.ID) }()
		close(start)
		for range 2 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		assertNoLiveSessions(t, f)
	}
}

func TestMFALoginConsumptionRollsBackWithSession(t *testing.T) {
	f := newLoginFixture(t, true)
	ctx := context.Background()
	pending := f.login(t)
	_, err := f.pool.Exec(ctx, `CREATE FUNCTION reject_mfa_session_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	 IF NEW.action='security.sessions.insert' THEN RAISE EXCEPTION 'тестовый отказ аудита'; END IF;
	 RETURN NEW;
	END; $$;
	CREATE TRIGGER reject_mfa_session_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_mfa_session_audit()`)
	if err != nil {
		t.Fatal(err)
	}
	removeTrigger := func() {
		_, _ = f.pool.Exec(ctx, `DROP TRIGGER IF EXISTS reject_mfa_session_audit ON audit_logs; DROP FUNCTION IF EXISTS reject_mfa_session_audit()`)
	}
	defer removeTrigger()
	// Проверка отката сессии не должна зависеть от отдельного потребления recovery-кода.
	_, err = f.sessions.Create(ctx, auth.Session{UserID: f.user.ID, AuthVersion: f.user.AuthVersion, MFALoginHash: auth.HashSessionToken(pending.MFAToken), TokenHash: auth.HashSessionToken("rollback-session"), ExpiresAt: time.Now().Add(time.Hour)})
	if err == nil {
		t.Fatal("сессия создана при отказе обязательного аудита")
	}
	if _, err := f.sessions.FindMFALogin(ctx, auth.HashSessionToken(pending.MFAToken)); err != nil {
		t.Fatalf("контекст потерян при откате: %v", err)
	}
	assertNoLiveSessions(t, f)
	removeTrigger()
	// После отката тот же контекст завершается через настоящий второй фактор.
	svc := f.newService(f.hasher, f.account)
	if _, err := svc.CompleteMFALogin(ctx, pending.MFAToken, "recovery-one", auth.LoginInput{}); err != nil {
		t.Fatal(err)
	}
}
