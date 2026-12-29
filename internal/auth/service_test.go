package auth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/page"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type memUsers struct{ u users.User }

func (m *memUsers) Create(_ context.Context, u users.User) (users.User, error)     { return u, nil }
func (m *memUsers) UpsertLDAP(_ context.Context, u users.User) (users.User, error) { return u, nil }
func (m *memUsers) FindByID(_ context.Context, _ uuid.UUID) (users.User, error)    { return m.u, nil }
func (m *memUsers) FindByUsername(_ context.Context, username string) (users.User, error) {
	if users.NormalizeUsername(username) != users.NormalizeUsername(m.u.Username) {
		return users.User{}, storage.ErrNotFound
	}
	return m.u, nil
}
func (m *memUsers) List(_ context.Context, _ page.Query) ([]users.User, error)    { return nil, nil }
func (m *memUsers) Update(_ context.Context, u users.User) (users.User, error)    { return u, nil }
func (m *memUsers) SetMFA(_ context.Context, _ uuid.UUID, _ bool, _ string) error { return nil }
func (m *memUsers) ConsumeMFACounter(_ context.Context, _ uuid.UUID, _ int64) (bool, error) {
	return true, nil
}
func (m *memUsers) FindByEmail(_ context.Context, _ string) (users.User, error) { return m.u, nil }
func (m *memUsers) TouchLastLogin(_ context.Context, _ uuid.UUID) error         { return nil }
func (m *memUsers) AccessState(_ context.Context, _ uuid.UUID) (bool, *time.Time, error) {
	return true, nil, nil
}

type memSessions struct{}

func (memSessions) Create(_ context.Context, s Session) (Session, error) { return s, nil }
func (memSessions) FindByTokenHash(_ context.Context, _ string) (Session, error) {
	return Session{}, storage.ErrNotFound
}
func (memSessions) RevokeByTokenHash(_ context.Context, _ string) error  { return nil }
func (memSessions) RevokeAllByUser(_ context.Context, _ uuid.UUID) error { return nil }

type memAudit struct {
	actions []string
	events  []audit.Event
}

func (m *memAudit) Write(_ context.Context, e audit.Event) error {
	m.actions = append(m.actions, e.Action)
	m.events = append(m.events, e)
	return nil
}

type memHasher struct{}

func (memHasher) Hash(ctx context.Context, p string) (string, error) { return "hash:" + p, nil }
func (memHasher) Verify(ctx context.Context, p, h string) (bool, error) {
	return h == "hash:"+p, nil
}

func newTestService(aud *memAudit) *Service {
	hash := "hash:correct-password"
	u := users.User{ID: uuid.New(), Username: "alice", Status: users.StatusActive, Source: users.SourceLocal, PasswordHash: &hash}
	svc, err := NewService(&memUsers{u: u}, memSessions{}, aud, memHasher{}, time.Hour, LoginSecurity{MFA: fakeMFAVerifier{valid: "123456"}, Pending: newMemMFALogins(), PasswordLimiter: newLoginBudget(100), MFALimiter: newLoginBudget(100)})
	if err != nil {
		panic(err)
	}
	return svc
}

func TestLoginRejectsEmptyPassword(t *testing.T) {
	aud := &memAudit{}
	svc := newTestService(aud)
	if _, err := svc.Login(context.Background(), LoginInput{Username: "ALICE"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if len(aud.events) != 1 || aud.events[0].TargetID != "alice" {
		t.Fatal("неверная атрибуция неудачного входа")
	}
}

type fakeMFAVerifier struct{ valid string }

func (f fakeMFAVerifier) VerifyCode(_ context.Context, _ users.User, code string) (bool, error) {
	return code == f.valid, nil
}

type memMFALogins struct{ pending map[string]MFALogin }

func newMemMFALogins() *memMFALogins { return &memMFALogins{pending: map[string]MFALogin{}} }
func (r *memMFALogins) CreateMFALogin(_ context.Context, pending MFALogin) error {
	r.pending[pending.TokenHash] = pending
	return nil
}
func (r *memMFALogins) FindMFALogin(_ context.Context, hash string) (MFALogin, error) {
	p, ok := r.pending[hash]
	if !ok {
		return MFALogin{}, storage.ErrNotFound
	}
	return p, nil
}

func TestMFALoginFlow(t *testing.T) {
	hash := "hash:correct-password"
	u := users.User{ID: uuid.New(), Username: "alice", Status: users.StatusActive, Source: users.SourceLocal, PasswordHash: &hash, MFAEnabled: true}
	mfaTokens := newMemMFALogins()
	svc, err := NewService(&memUsers{u: u}, memSessions{}, &memAudit{}, memHasher{}, time.Hour, LoginSecurity{MFA: fakeMFAVerifier{valid: "123456"}, Pending: mfaTokens, PasswordLimiter: newLoginBudget(10), MFALimiter: newLoginBudget(5)})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Login(context.Background(), LoginInput{Username: "alice", Password: "correct-password", IP: "1.2.3.4"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if !res.MFARequired || res.MFAToken == "" {
		t.Fatalf("expected mfa_required, got %+v", res)
	}
	if res.SessionToken != "" {
		t.Fatal("no session may be issued before the second factor")
	}
	if pending, err := mfaTokens.FindMFALogin(context.Background(), HashSessionToken(res.MFAToken)); err != nil || pending.UserID != u.ID {
		t.Fatalf("контекст MFA не связан с пользователем: %v", err)
	}
	// Wrong code fails.
	if _, err := svc.CompleteMFALogin(context.Background(), res.MFAToken, "000000", LoginInput{IP: "1.2.3.4"}); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("want ErrInvalidMFACode, got %v", err)
	}
	// Correct code completes the login.
	final, err := svc.CompleteMFALogin(context.Background(), res.MFAToken, "123456", LoginInput{IP: "1.2.3.4"})
	if err != nil {
		t.Fatalf("complete mfa: %v", err)
	}
	if final.SessionToken == "" {
		t.Fatalf("expected full session after second factor, got %+v", final)
	}
	// A regular access token must not work as an mfa token.
	if _, err := svc.CompleteMFALogin(context.Background(), final.SessionToken, "123456", LoginInput{IP: "1.2.3.4"}); err == nil {
		t.Fatal("access token must not be accepted as mfa token")
	}
}

func TestLoginRequiresCompleteSecurity(t *testing.T) {
	good := newTestService(&memAudit{})
	security := LoginSecurity{MFA: good.mfa, Pending: good.pending, PasswordLimiter: good.passwordLimiter, MFALimiter: good.mfaLimiter}
	var typedNil *memMFALogins
	brokenTyped := security
	brokenTyped.Pending = typedNil
	if svc, err := NewService(good.users, good.sessions, good.audit, good.passwords, time.Hour, brokenTyped); err == nil || svc != nil {
		t.Fatal("типизированный nil принят обязательным портом")
	}
	for _, field := range []string{"mfa", "pending", "password", "mfa_budget"} {
		broken := security
		switch field {
		case "mfa":
			broken.MFA = nil
		case "pending":
			broken.Pending = nil
		case "password":
			broken.PasswordLimiter = nil
		case "mfa_budget":
			broken.MFALimiter = nil
		}
		if svc, err := NewService(good.users, good.sessions, good.audit, good.passwords, time.Hour, broken); err == nil || svc != nil {
			t.Fatalf("неполная защита принята: %s", field)
		}
	}
}
