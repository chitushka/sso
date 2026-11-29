package account

import (
	"context"
	"errors"
	"testing"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
)

type accountCredentials struct {
	CredentialRepository
	userID       uuid.UUID
	resetErr     error
	receivedHash string
}

func (r *accountCredentials) ResetPassword(_ context.Context, _ string, passwordHash string) (uuid.UUID, error) {
	r.receivedHash = passwordHash
	return r.userID, r.resetErr
}

type accountHasher struct{}

func (accountHasher) Hash(password string) (string, error) { return "hash:" + password, nil }
func (accountHasher) Verify(string, string) (bool, error)  { return true, nil }

type accountAudit struct{}

func (accountAudit) Write(context.Context, audit.Event) error { return nil }

func TestResetPasswordMapsMissingToken(t *testing.T) {
	repo := &accountCredentials{resetErr: storage.ErrNotFound}
	svc := NewService(nil, repo, nil, accountHasher{}, nil, nil, accountAudit{}, "https://sso.example.org", nil)
	if err := svc.ResetPassword(context.Background(), "expired", "NewPassword123!", "", ""); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ожидалась ErrInvalidToken, получено: %v", err)
	}
}

func TestResetPasswordPersistsHash(t *testing.T) {
	userID := uuid.New()
	repo := &accountCredentials{userID: userID}
	svc := NewService(nil, repo, nil, accountHasher{}, nil, nil, accountAudit{}, "https://sso.example.org", nil)
	if err := svc.ResetPassword(context.Background(), "valid", "NewPassword123!", "", ""); err != nil {
		t.Fatal(err)
	}
	if repo.receivedHash != "hash:NewPassword123!" {
		t.Fatalf("неверный хеш пароля: %q", repo.receivedHash)
	}
}
