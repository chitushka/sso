package auth

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type LDAPAuthenticator interface {
	Authenticate(ctx context.Context, username, password string) (users.User, error)
}

// MFAVerifier проверяет TOTP или код восстановления.
type MFAVerifier interface {
	VerifyCode(ctx context.Context, u users.User, code string) (bool, error)
}

type Service struct {
	users           users.Repository
	sessions        SessionRepository
	audit           audit.Repository
	passwords       PasswordHasher
	sessionTTL      time.Duration
	ldap            LDAPAuthenticator
	mfa             MFAVerifier
	keys            KeyVerifier
	pending         MFALoginRepository
	passwordLimiter LoginLimiter
	mfaLimiter      LoginLimiter
	passwordLimited atomic.Uint64
	mfaLimited      atomic.Uint64
	limiterErrors   atomic.Uint64
}

type LoginSecurity struct {
	MFA             MFAVerifier
	Pending         MFALoginRepository
	PasswordLimiter LoginLimiter
	MFALimiter      LoginLimiter
}

func NewService(users users.Repository, sessions SessionRepository, aud audit.Repository, passwords PasswordHasher, sessionTTL time.Duration, security LoginSecurity) (*Service, error) {
	if dependencyMissing(users) || dependencyMissing(sessions) || dependencyMissing(aud) || dependencyMissing(passwords) || sessionTTL <= 0 || dependencyMissing(security.MFA) || dependencyMissing(security.Pending) || dependencyMissing(security.PasswordLimiter) || dependencyMissing(security.MFALimiter) {
		return nil, errors.New("вход требует репозитории, аудит, проверку пароля и MFA и независимые ограничители")
	}
	return &Service{users: users, sessions: sessions, audit: aud, passwords: passwords, sessionTTL: sessionTTL, mfa: security.MFA, pending: security.Pending, passwordLimiter: security.PasswordLimiter, mfaLimiter: security.MFALimiter}, nil
}
func dependencyMissing(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}
func (s *Service) WithLDAP(a LDAPAuthenticator) *Service { s.ldap = a; return s }

type LoginInput struct {
	Username  string
	Password  string
	IP        string
	UserAgent string
}
type LoginResult struct {
	User             users.User `json:"user"`
	SessionToken     string     `json:"-"`
	SessionExpiresAt time.Time  `json:"session_expires_at"`
	MFARequired      bool       `json:"mfa_required,omitempty"`
	MFAToken         string     `json:"mfa_token,omitempty"`
}

var ErrInvalidCredentials = errors.New("invalid credentials")
var ErrUserBlocked = errors.New("user is not active")
var ErrInvalidMFACode = errors.New("invalid mfa code")
var ErrInvalidMFAContext = errors.New("invalid mfa context")
var ErrExternalAuthenticationUnavailable = errors.New("external authentication unavailable")

func (s *Service) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	ctx = audit.WithRequestContext(ctx, uuid.Nil, in.IP, in.UserAgent)
	in.Username = users.NormalizeUsername(in.Username)
	if err := s.limitLogin(ctx, in.Username, false); err != nil {
		return LoginResult{}, err
	}
	// Пустой пароль отклоняется до LDAP bind и проверки локального хеша.
	if in.Password == "" {
		return LoginResult{}, s.registerFailure(ctx, in)
	}
	u, err := s.users.FindByUsername(ctx, in.Username)
	if err == nil && u.Source == users.SourceLocal {
		if u.Status != users.StatusActive {
			return LoginResult{}, ErrUserBlocked
		}
		if u.PasswordHash == nil {
			return LoginResult{}, ErrInvalidCredentials
		}
		ok, verr := s.passwords.Verify(ctx, in.Password, *u.PasswordHash)
		if verr != nil {
			return LoginResult{}, ErrLoginLimiterUnavailable
		}
		if !ok {
			return LoginResult{}, s.registerFailure(ctx, in)
		}
		return s.finishLogin(ctx, u, in)
	}
	if s.ldap != nil {
		lu, lerr := s.ldap.Authenticate(ctx, in.Username, in.Password)
		if lerr == nil {
			// Для известной LDAP-записи сохраняем версию до сетевой проверки.
			if err == nil && u.ID == lu.ID {
				lu.AuthVersion = u.AuthVersion
			}
			return s.finishLogin(ctx, lu, in)
		}
		if errors.Is(lerr, ErrExternalAuthenticationUnavailable) {
			return LoginResult{}, lerr
		}
	}
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return LoginResult{}, err
	}
	return LoginResult{}, s.registerFailure(ctx, in)
}
func (s *Service) registerFailure(ctx context.Context, in LoginInput) error {
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "login_failed", TargetType: "user", TargetID: in.Username, IP: in.IP, UserAgent: in.UserAgent})
	return ErrInvalidCredentials
}
func (s *Service) finishLogin(ctx context.Context, u users.User, in LoginInput) (LoginResult, error) {
	ctx = audit.WithRequestContext(ctx, u.ID, in.IP, in.UserAgent)
	if u.MFAEnabled {
		if s.pending == nil || s.mfa == nil {
			return LoginResult{}, errors.New("mfa is not configured")
		}
		t, hash, err := NewSessionToken()
		if err != nil {
			return LoginResult{}, err
		}
		if err := s.pending.CreateMFALogin(ctx, MFALogin{TokenHash: hash, UserID: u.ID, AuthVersion: u.AuthVersion}); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return LoginResult{}, ErrInvalidCredentials
			}
			return LoginResult{}, err
		}
		return LoginResult{MFARequired: true, MFAToken: t}, nil
	}
	return s.establishSession(ctx, u, in, "")
}

// CompleteMFALogin завершает одноразовый контекст первым действующим вторым
// фактором. Неверные коды учитываются защитой от перебора.
func (s *Service) CompleteMFALogin(ctx context.Context, mfaToken, code string, in LoginInput) (LoginResult, error) {
	if s.pending == nil || s.mfa == nil {
		return LoginResult{}, errors.New("mfa is not configured")
	}
	return s.complete(ctx, mfaToken, code, nil, in)
}

type KeyVerifier interface {
	Verify(context.Context, MFALogin, []byte) (bool, error)
}

func (s *Service) WithKeys(k KeyVerifier) { s.keys = k }
func (s *Service) CompleteKeyLogin(ctx context.Context, token string, response []byte, in LoginInput) (LoginResult, error) {
	if s.keys == nil || len(response) == 0 {
		return LoginResult{}, ErrInvalidMFACode
	}
	return s.complete(ctx, token, "", response, in)
}
func (s *Service) complete(ctx context.Context, mfaToken, code string, response []byte, in LoginInput) (LoginResult, error) {
	pending, err := s.pending.FindMFALogin(ctx, HashSessionToken(mfaToken))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return LoginResult{}, ErrInvalidMFAContext
		}
		return LoginResult{}, ErrLoginLimiterUnavailable
	}
	u, err := s.users.FindByID(ctx, pending.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return LoginResult{}, ErrInvalidMFAContext
		}
		return LoginResult{}, ErrLoginLimiterUnavailable
	}
	if !u.MFAEnabled || u.Status != users.StatusActive || u.AuthVersion != pending.AuthVersion {
		return LoginResult{}, ErrInvalidMFAContext
	}
	ctx = audit.WithActor(ctx, u.ID)
	in.Username = users.NormalizeUsername(u.Username)
	if err := s.limitLogin(ctx, in.Username, true); err != nil {
		return LoginResult{}, err
	}
	var ok bool
	if response == nil {
		ok, err = s.mfa.VerifyCode(ctx, u, code)
	} else {
		ok, err = s.keys.Verify(audit.WithRequestContext(ctx, u.ID, in.IP, in.UserAgent), pending, response)
	}
	if err != nil {
		return LoginResult{}, ErrLoginLimiterUnavailable
	}
	if !ok {
		_ = s.registerFailure(ctx, in)
		return LoginResult{}, ErrInvalidMFACode
	}
	return s.establishSession(ctx, u, in, pending.TokenHash)
}

// Внешний первый фактор не заменяет включённую в SSO локальную MFA.
func (s *Service) EstablishFederatedSession(ctx context.Context, u users.User, in LoginInput) (LoginResult, error) {
	if u.Status != users.StatusActive {
		return LoginResult{}, ErrUserBlocked
	}
	return s.finishLogin(ctx, u, in)
}

func (s *Service) establishSession(ctx context.Context, u users.User, in LoginInput, mfaLoginHash string) (LoginResult, error) {
	ctx = audit.WithRequestContext(ctx, u.ID, in.IP, in.UserAgent)
	raw, hash, err := NewSessionToken()
	if err != nil {
		return LoginResult{}, err
	}
	exp := time.Now().Add(s.sessionTTL)
	if _, err = s.sessions.Create(ctx, Session{UserID: u.ID, TokenHash: hash, IP: in.IP, UserAgent: in.UserAgent, ExpiresAt: exp, AuthVersion: u.AuthVersion, MFALoginHash: mfaLoginHash}); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, err
	}
	_ = s.users.TouchLastLogin(ctx, u.ID)
	audit.Telemetry(ctx, s.audit, audit.Event{ActorUserID: &u.ID, Action: "login_success", TargetType: "user", TargetID: u.ID.String(), IP: in.IP, UserAgent: in.UserAgent})
	return LoginResult{User: u, SessionToken: raw, SessionExpiresAt: exp}, nil
}
func (s *Service) Logout(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	return s.sessions.RevokeByTokenHash(ctx, HashSessionToken(raw))
}
