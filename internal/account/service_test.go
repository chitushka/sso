package account

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type accountCredentials struct {
	CredentialRepository
	userID       uuid.UUID
	resetErr     error
	receivedHash string
}

type mailUsers struct {
	users.Repository
	user users.User
}

func (r mailUsers) FindByUsername(context.Context, string) (users.User, error) { return r.user, nil }
func (r mailUsers) FindByID(context.Context, uuid.UUID) (users.User, error)    { return r.user, nil }

type mailCredentials struct {
	CredentialRepository
	hash string
}

func (r *mailCredentials) CreatePasswordReset(_ context.Context, _ CredentialOwner, hash string, _ time.Time) error {
	r.hash = hash
	return nil
}

func (r *mailCredentials) RotateEmailVerification(_ context.Context, _ CredentialOwner, hash string, _, _ time.Time) error {
	r.hash = hash
	return nil
}

type capturedMail struct{ to, subject, body string }

func (m *capturedMail) Send(_ context.Context, to, subject, body string) error {
	m.to, m.subject, m.body = to, subject, body
	return nil
}

func TestCredentialEmailsInRussianPreserveUsableLinks(t *testing.T) {
	for _, reset := range []bool{true, false} {
		u := users.User{ID: uuid.New(), Username: "Иван", Email: "ivan@example.org", Source: users.SourceLocal, Status: users.StatusActive}
		mail := &capturedMail{}
		tokens := &mailCredentials{}
		svc := NewService(mailUsers{user: u}, tokens, nil, nil, nil, mail, nil, "https://sso.example.org", nil)
		path, lifetime, subject := "/verify-email", "24 часов", "Подтверждение электронной почты"
		if reset {
			svc.ForgotPassword(context.Background(), u.Username, "", "")
			path, lifetime, subject = "/reset-password", "1 часа", "Сброс пароля"
		} else if err := svc.RequestEmailVerification(context.Background(), u.ID); err != nil {
			t.Fatal(err)
		}
		if mail.to != u.Email || mail.subject != subject || !strings.Contains(mail.body, "Здравствуйте, Иван!") || !strings.Contains(mail.body, lifetime) {
			t.Fatal("письмо должно содержать русскую тему, обращение и срок действия")
		}
		var link *url.URL
		for _, word := range strings.Fields(mail.body) {
			if strings.HasPrefix(word, "https://") {
				link, _ = url.Parse(word)
			}
		}
		if link == nil || link.Scheme != "https" || link.Host != "sso.example.org" || link.Path != path || link.Query().Get("token") == "" || HashToken(link.Query().Get("token")) != tokens.hash {
			t.Fatal("ссылка в переведённом письме не соответствует сохранённому хешу")
		}
	}
}

func (r *accountCredentials) ResetPassword(_ context.Context, _ string, passwordHash string) (uuid.UUID, error) {
	r.receivedHash = passwordHash
	return r.userID, r.resetErr
}

type accountHasher struct{}

func (accountHasher) Hash(ctx context.Context, password string) (string, error) {
	return "hash:" + password, nil
}
func (accountHasher) Verify(context.Context, string, string) (bool, error) { return true, nil }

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
