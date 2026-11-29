package auth

import (
	"context"
	"errors"
)

// LoginLimiter атомарно расходует общий для всех экземпляров бюджет логина.
// Адаптер хранит только хеш ключа; IP не входит в ключ учётной записи.
type LoginLimiter interface {
	Allow(ctx context.Context, key string) (bool, error)
}

var ErrLoginLimiterUnavailable = errors.New("login limiter unavailable")
var ErrLoginLocked = errors.New("login budget exhausted")

// Независимые бюджеты не позволяют перебору пароля исчерпать бюджет MFA.
// Отклонённые запросы не продлевают период восстановления token bucket.
const (
	PasswordLoginRate  = 5
	PasswordLoginBurst = 10
	MFALoginRate       = 5
	MFALoginBurst      = 5
)

func (s *Service) limitLogin(ctx context.Context, username string, mfa bool) error {
	limiter := s.passwordLimiter
	stage := "password"
	if mfa {
		stage = "mfa"
		limiter = s.mfaLimiter
	}
	if limiter == nil {
		return ErrLoginLimiterUnavailable
	}
	allowed, err := limiter.Allow(ctx, "login-account:"+stage+":"+username)
	if err != nil {
		s.limiterErrors.Add(1)
		return ErrLoginLimiterUnavailable
	}
	if !allowed {
		if mfa {
			s.mfaLimited.Add(1)
		} else {
			s.passwordLimited.Add(1)
		}
		return ErrLoginLocked
	}
	return nil
}

// LoginLimitStats не содержит логинов и не создаёт меток на каждого пользователя.
func (s *Service) LoginLimitStats() (passwordDenied, mfaDenied, storageErrors uint64) {
	return s.passwordLimited.Load(), s.mfaLimited.Load(), s.limiterErrors.Load()
}
