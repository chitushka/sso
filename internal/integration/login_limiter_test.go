//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/middleware"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func loginLimiterService(pool *pgxpool.Pool) *auth.Service {
	repo := users.NewPostgresRepository(pool)
	hasher := auth.NewArgon2idHasher()
	aud := audit.NewPostgresRepository(pool)
	verifier := account.NewService(repo, account.NewPostgresTokenRepository(pool), account.NewPostgresRecoveryCodeRepository(pool), hasher, secrets.NewAESGCM(testEncryptionKey), &captureMailer{}, aud, "http://localhost:8080", middleware.NewPostgresTokenBucketLimiter(pool, account.MFASettingsRate, account.MFASettingsBurst))
	return loginLimiterMFAService(pool, verifier)
}
func loginLimiterMFAService(pool *pgxpool.Pool, verifier auth.MFAVerifier) *auth.Service {
	svc, err := auth.NewService(users.NewPostgresRepository(pool), auth.NewPostgresSessionRepository(pool), audit.NewPostgresRepository(pool), auth.NewArgon2idHasher(), time.Hour, auth.LoginSecurity{MFA: verifier, Pending: auth.NewPostgresSessionRepository(pool),
		PasswordLimiter: middleware.NewPostgresTokenBucketLimiter(pool, auth.PasswordLoginRate, auth.PasswordLoginBurst), MFALimiter: middleware.NewPostgresTokenBucketLimiter(pool, auth.MFALoginRate, auth.MFALoginBurst)})
	if err != nil {
		panic(err)
	}
	return svc
}

// TestLoginLimiterWorker выполняется только в отдельных процессах теста ниже.
func TestLoginLimiterWorker(t *testing.T) {
	username := os.Getenv("SSO_TEST_LOGIN_LIMITER_WORKER")
	if username == "" {
		t.Skip("вспомогательный процесс")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, os.Getenv("SSO_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	svc := loginLimiterService(pool)
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := username
			if i%2 == 0 {
				name = strings.ToUpper(name)
			}
			_, err := svc.Login(ctx, auth.LoginInput{Username: name, Password: "wrong", IP: fmt.Sprintf("process-%d-ip-%d", os.Getpid(), i)})
			if errors.Is(err, auth.ErrInvalidCredentials) {
				admitted.Add(1)
			} else if !errors.Is(err, auth.ErrLoginLocked) {
				t.Errorf("вход: %v", err)
			}
		}(i)
	}
	wg.Wait()
	fmt.Printf("SSO_LIMITER_ADMITTED=%d\n", admitted.Load())
}

func TestLoginLimiterAcrossProcesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	username := "distributed-" + uuid.NewString()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var commands []*exec.Cmd
	var outputs []*bytes.Buffer
	for i := 0; i < 2; i++ {
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestLoginLimiterWorker$")
		cmd.Env = append(os.Environ(), "SSO_TEST_LOGIN_LIMITER_WORKER="+username)
		output := new(bytes.Buffer)
		cmd.Stdout, cmd.Stderr = output, output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		commands = append(commands, cmd)
		outputs = append(outputs, output)
	}
	total := 0
	for i, cmd := range commands {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("дочерний процесс: %v\n%s", err, outputs[i])
		}
		found := false
		for _, line := range strings.Split(outputs[i].String(), "\n") {
			var count int
			if _, err := fmt.Sscanf(line, "SSO_LIMITER_ADMITTED=%d", &count); err == nil {
				total += count
				found = true
			}
		}
		if !found {
			t.Fatalf("нет результата дочернего процесса: %s", outputs[i])
		}
	}
	if total != auth.PasswordLoginBurst {
		t.Fatalf("разные процессы/IP обошли общий бюджет: %d, ожидалось %d", total, auth.PasswordLoginBurst)
	}
}

func TestLoginLimiterRecoveryAndHTTP(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	username := "budget-" + uuid.NewString()
	digest := sha256.Sum256([]byte("login-account:password:" + username))
	handlers := make([]http.Handler, 2)
	for i := range handlers {
		r := chi.NewRouter()
		auth.RegisterRoutes(r, loginLimiterService(pool), nil, nil, func(h http.Handler) http.Handler { return h })
		handlers[i] = r
	}
	for i := 0; i < auth.PasswordLoginBurst+2; i++ {
		name := username
		if i%2 == 0 {
			name = strings.ToUpper(name)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":"wrong"}`, name)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:12345", i+1)
		resp := httptest.NewRecorder()
		handlers[i%2].ServeHTTP(resp, req)
		want := http.StatusUnauthorized
		if i >= auth.PasswordLoginBurst {
			want = http.StatusTooManyRequests
		}
		if resp.Code != want {
			t.Fatalf("попытка %d: HTTP %d, ожидалось %d", i, resp.Code, want)
		}
		if resp.Code == http.StatusTooManyRequests && resp.Header().Get("Retry-After") == "" {
			t.Fatal("нет Retry-After")
		}
	}
	var updated, expires time.Time
	var hashLength int
	if err := pool.QueryRow(ctx, `SELECT updated_at,expires_at,octet_length(key_hash) FROM rate_limit_buckets WHERE key_hash=$1`, digest[:]).Scan(&updated, &expires, &hashLength); err != nil {
		t.Fatal(err)
	}
	if hashLength != sha256.Size {
		t.Fatalf("ключ не хеширован: %d", hashLength)
	}
	svc := loginLimiterService(pool)
	for i := 0; i < 20; i++ {
		if _, err := svc.Login(ctx, auth.LoginInput{Username: username, Password: "wrong", IP: fmt.Sprint(i)}); !errors.Is(err, auth.ErrLoginLocked) {
			t.Fatal(err)
		}
	}
	var afterUpdated, afterExpires time.Time
	if err := pool.QueryRow(ctx, `SELECT updated_at,expires_at FROM rate_limit_buckets WHERE key_hash=$1`, digest[:]).Scan(&afterUpdated, &afterExpires); err != nil {
		t.Fatal(err)
	}
	if !updated.Equal(afterUpdated) || !expires.Equal(afterExpires) {
		t.Fatal("отклонённые запросы продлили блокировку")
	}
	// Сдвигаем только тестовые часы хранилища: ожидание в реальном времени не нужно.
	if _, err := pool.Exec(ctx, `UPDATE rate_limit_buckets SET updated_at=now()-interval '2 minutes',expires_at=now()-interval '1 second' WHERE key_hash=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < auth.PasswordLoginBurst; i++ {
		if _, err := svc.Login(ctx, auth.LoginInput{Username: username, Password: "wrong", IP: fmt.Sprintf("recovered-%d", i)}); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("бюджет не восстановился: %v", err)
		}
	}
	pool.Close()
	if _, err := svc.Login(ctx, auth.LoginInput{Username: "another", Password: "wrong"}); !errors.Is(err, auth.ErrLoginLimiterUnavailable) {
		t.Fatalf("отказ хранилища не закрыл вход: %v", err)
	}
}

func TestUsernameNormalizationDatabase(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := users.NewPostgresRepository(pool)
	name := "РегистР-" + uuid.NewString()
	u, err := repo.Create(ctx, users.User{Username: name, Email: name + "@example.test", Source: users.SourceLocal, Status: users.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	found, err := repo.FindByUsername(ctx, strings.ToUpper(name))
	if err != nil || found.ID != u.ID {
		t.Fatalf("нормализованный поиск: %+v %v", found, err)
	}
	_, err = repo.Create(ctx, users.User{Username: strings.ToLower(name), Email: "duplicate-" + name + "@example.test", Source: users.SourceLocal, Status: users.StatusActive})
	if !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("БД допустила неоднозначный логин: %v", err)
	}
}

type rejectedMFA struct{ calls atomic.Int64 }

func (v *rejectedMFA) VerifyCode(context.Context, users.User, string) (bool, error) {
	v.calls.Add(1)
	return false, nil
}

func TestMFALimiterAcrossInstances(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := users.NewPostgresRepository(pool)
	name := "mfa-budget-" + uuid.NewString()
	u, err := repo.Create(ctx, users.User{Username: name, Email: name + "@example.test", Source: users.SourceLocal, Status: users.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetMFA(ctx, u.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	verifier := &rejectedMFA{}
	u, err = repo.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	pending := auth.NewPostgresSessionRepository(pool)
	if err := pending.CreateMFALogin(ctx, auth.MFALogin{UserID: u.ID, AuthVersion: u.AuthVersion, TokenHash: auth.HashSessionToken("pending-token")}); err != nil {
		t.Fatal(err)
	}
	services := []*auth.Service{
		loginLimiterMFAService(pool, verifier),
		loginLimiterMFAService(pool, verifier),
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := services[i%2].CompleteMFALogin(ctx, "pending-token", "wrong", auth.LoginInput{Username: "ignored", IP: fmt.Sprintf("mfa-ip-%d", i)})
			if !errors.Is(err, auth.ErrInvalidMFACode) && !errors.Is(err, auth.ErrLoginLocked) {
				t.Errorf("проверка MFA: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if got := verifier.calls.Load(); got != auth.MFALoginBurst {
		t.Fatalf("разные экземпляры/IP обошли бюджет MFA: %d", got)
	}
}
