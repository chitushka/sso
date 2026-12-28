package bootstrap

import (
	"context"
	"errors"
	"strings"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/users"
)

type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
}

// Repository создаёт первого администратора вместе с ролью одной транзакцией.
type Repository interface {
	Count(ctx context.Context) (int64, error)
	CreateFirstAdmin(ctx context.Context, username, email, passwordHash string) (users.User, error)
}

type Service struct {
	repo      Repository
	passwords PasswordHasher
	audit     audit.Repository
}

func NewService(repo Repository, passwords PasswordHasher, audit audit.Repository) *Service {
	return &Service{repo: repo, passwords: passwords, audit: audit}
}

type Status struct {
	Initialized bool `json:"initialized"`
}
type CreateAdminInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

var ErrAlreadyInitialized = errors.New("system already initialized")

func (s *Service) Status(ctx context.Context) (Status, error) {
	c, err := s.repo.Count(ctx)
	return Status{Initialized: c > 0}, err
}
func (s *Service) CreateAdmin(ctx context.Context, in CreateAdminInput, ip, ua string) (users.User, error) {
	st, err := s.Status(ctx)
	if err != nil {
		return users.User{}, err
	}
	if st.Initialized {
		return users.User{}, ErrAlreadyInitialized
	}
	if strings.TrimSpace(in.Username) == "" || strings.TrimSpace(in.Email) == "" {
		return users.User{}, errors.New("username and email are required")
	}
	if err := users.ValidatePassword(in.Password); err != nil {
		return users.User{}, err
	}
	h, err := s.passwords.Hash(ctx, in.Password)
	if err != nil {
		return users.User{}, err
	}
	u, err := s.repo.CreateFirstAdmin(ctx, in.Username, in.Email, h)
	if err != nil {
		audit.Telemetry(ctx, s.audit, audit.Event{Action: "bootstrap_failed", TargetType: "user", TargetID: in.Username, IP: ip, UserAgent: ua})
		return users.User{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{ActorUserID: &u.ID, Action: "bootstrap_completed", TargetType: "user", TargetID: u.ID.String(), IP: ip, UserAgent: ua})
	return u, nil
}
