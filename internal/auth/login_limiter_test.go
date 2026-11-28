package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
)

type loginBudget struct {
	mu        sync.Mutex
	remaining map[string]int
	burst     int
	err       error
}

func (b *loginBudget) Allow(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return false, b.err
	}
	left, ok := b.remaining[key]
	if !ok {
		left = b.burst
	}
	if left == 0 {
		return false, nil
	}
	b.remaining[key] = left - 1
	return true, nil
}

func newLoginBudget(burst int) *loginBudget {
	return &loginBudget{remaining: map[string]int{}, burst: burst}
}

func TestLoginAccountBudgetAcrossIPAndCase(t *testing.T) {
	budget := newLoginBudget(2)
	aud := &memAudit{}
	svc := newLockoutService(newMemAttempts(), aud).WithLoginLimiters(budget, newLoginBudget(1))
	for i, name := range []string{"ALICE", "Alice", "alice"} {
		_, err := svc.Login(context.Background(), LoginInput{Username: name, Password: "wrong", IP: fmt.Sprintf("192.0.2.%d", i+1)})
		want := ErrInvalidCredentials
		if i == 2 {
			want = ErrLoginLocked
		}
		if !errors.Is(err, want) {
			t.Fatalf("попытка %d: %v, ожидалось %v", i, err, want)
		}
	}
	if len(aud.actions) != 2 {
		t.Fatalf("отклонённый запрос дошёл до проверки пароля: %v", aud.actions)
	}
	p, m, e := svc.LoginLimitStats()
	if p != 1 || m != 0 || e != 0 {
		t.Fatalf("неверная статистика: %d %d %d", p, m, e)
	}
}

func TestPasswordBudgetDoesNotResetOrConsumeMFA(t *testing.T) {
	u := newLockoutService(newMemAttempts(), &memAudit{}).users.(*memUsers).u
	u.MFAEnabled = true
	passwordBudget, mfaBudget := newLoginBudget(1), newLoginBudget(2)
	svc := NewService(&memUsers{u: u}, memSessions{}, &memAudit{}, memHasher{}, memTokens{}, time.Hour).
		WithMFA(fakeMFAVerifier{valid: "123456"}, newMemMFALogins()).
		WithLoginLimiters(passwordBudget, mfaBudget)
	pending, err := svc.Login(context.Background(), LoginInput{Username: "ALICE", Password: "correct-password"})
	if err != nil || !pending.MFARequired {
		t.Fatalf("первый фактор: %+v %v", pending, err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Username: "alice", Password: "correct-password"}); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("парольный бюджет должен исчерпаться: %v", err)
	}
	for i := 0; i < 2; i++ {
		_, err := svc.CompleteMFALogin(context.Background(), pending.MFAToken, "000000", LoginInput{IP: fmt.Sprint(i)})
		if !errors.Is(err, ErrInvalidMFACode) {
			t.Fatalf("попытка MFA %d: %v", i, err)
		}
	}
	if _, err := svc.CompleteMFALogin(context.Background(), pending.MFAToken, "123456", LoginInput{IP: "new-ip"}); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("смена IP обошла бюджет MFA: %v", err)
	}
	_, m, _ := svc.LoginLimitStats()
	if m != 1 {
		t.Fatalf("не учтён отказ MFA: %d", m)
	}
}

func TestSuccessfulLoginDoesNotResetAccountBudget(t *testing.T) {
	svc := newLockoutService(newMemAttempts(), &memAudit{}).WithLoginLimiters(newLoginBudget(1), nil)
	in := LoginInput{Username: "alice", Password: "correct-password"}
	if _, err := svc.Login(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(context.Background(), in); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("бюджет сброшен успешным входом: %v", err)
	}
}

func TestLoginLimiterUnavailableHTTP(t *testing.T) {
	budget := newLoginBudget(1)
	budget.err = errors.New("недоступна БД")
	svc := newLockoutService(newMemAttempts(), &memAudit{}).WithLoginLimiters(budget, budget)
	router := chi.NewRouter()
	RegisterRoutes(router, svc, nil, nil, func(h http.Handler) http.Handler { return h }, nil)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"correct-password"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("небезопасный ответ при отказе БД: %d %v", w.Code, w.Header())
	}
	_, _, failures := svc.LoginLimitStats()
	if failures != 1 {
		t.Fatalf("отказ хранилища не учтён: %d", failures)
	}
}

func TestLoginUsesSameNormalizedNameForSearchAuditAndLockout(t *testing.T) {
	attempts := newMemAttempts()
	aud := &memAudit{}
	svc := newLockoutService(attempts, aud)
	if _, err := svc.Login(context.Background(), LoginInput{Username: "ALICE", Password: "correct-password", IP: "ip"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Username: "ALICE", Password: "wrong", IP: "ip"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if attempts.attempts["alice|ip"] != 1 {
		t.Fatal("lockout использует другой регистр")
	}
	if aud.events[len(aud.events)-1].TargetID != "alice" {
		t.Fatal("аудит использует другой регистр")
	}
	if users.NormalizeUsername("ПОЛЬЗОВАТЕЛЬ") != "пользователь" {
		t.Fatal("не нормализуется кириллица")
	}
}
