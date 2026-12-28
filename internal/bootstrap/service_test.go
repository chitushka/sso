package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type fakeHasher struct{}

func (fakeHasher) Hash(ctx context.Context, password string) (string, error) {
	return "hash:" + password, nil
}

type fakeAudit struct{ events []audit.Event }

func (f *fakeAudit) Write(_ context.Context, e audit.Event) error {
	f.events = append(f.events, e)
	return nil
}

type fakeRepository struct {
	items       []users.User
	createCalls int
	err         error
}

func (f *fakeRepository) Count(context.Context) (int64, error) { return int64(len(f.items)), nil }
func (f *fakeRepository) CreateFirstAdmin(_ context.Context, username, email, hash string) (users.User, error) {
	f.createCalls++
	if f.err != nil {
		return users.User{}, f.err
	}
	if len(f.items) != 0 {
		return users.User{}, ErrAlreadyInitialized
	}
	u := users.User{ID: uuid.New(), Username: username, Email: email, PasswordHash: &hash, Source: users.SourceLocal, Status: users.StatusActive}
	f.items = append(f.items, u)
	return u, nil
}

func TestStatusBeforeBootstrap(t *testing.T) {
	svc := NewService(&fakeRepository{}, fakeHasher{}, &fakeAudit{})
	status, err := svc.Status(context.Background())
	if err != nil || status.Initialized {
		t.Fatalf("пустая система не должна быть инициализирована: %v", err)
	}
}

func TestCreateAdmin(t *testing.T) {
	repo, auditRepo := &fakeRepository{}, &fakeAudit{}
	svc := NewService(repo, fakeHasher{}, auditRepo)
	u, err := svc.CreateAdmin(context.Background(), CreateAdminInput{Username: "admin", Email: "admin@example.com", Password: "StrongPassword123"}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "admin" || u.Source != users.SourceLocal || u.Status != users.StatusActive || repo.createCalls != 1 {
		t.Fatal("первый администратор не создан через транзакционный порт")
	}
	if len(auditRepo.events) != 1 || auditRepo.events[0].Action != "bootstrap_completed" {
		t.Fatal("успешный bootstrap не записан в аудит")
	}
}

func TestCreateAdminAlreadyInitialized(t *testing.T) {
	repo := &fakeRepository{items: []users.User{{ID: uuid.New(), Username: "admin"}}}
	svc := NewService(repo, fakeHasher{}, &fakeAudit{})
	_, err := svc.CreateAdmin(context.Background(), CreateAdminInput{Username: "other", Email: "other@example.com", Password: "StrongPassword123"}, "127.0.0.1", "test")
	if !errors.Is(err, ErrAlreadyInitialized) || repo.createCalls != 0 {
		t.Fatalf("повторный bootstrap не отклонён до записи: %v", err)
	}
}

func TestCreateAdminDoesNotBypassRepositoryFailure(t *testing.T) {
	failure := errors.New("тестовый отказ транзакции")
	repo, auditRepo := &fakeRepository{err: failure}, &fakeAudit{}
	svc := NewService(repo, fakeHasher{}, auditRepo)
	_, err := svc.CreateAdmin(context.Background(), CreateAdminInput{Username: "admin", Email: "admin@example.com", Password: "StrongPassword123"}, "127.0.0.1", "test")
	if !errors.Is(err, failure) || len(repo.items) != 0 || repo.createCalls != 1 {
		t.Fatal("после отказа выполнено создание пользователя в обход транзакции")
	}
	if len(auditRepo.events) != 1 || auditRepo.events[0].Action != "bootstrap_failed" {
		t.Fatal("отказ bootstrap не записан в аудит")
	}
}
