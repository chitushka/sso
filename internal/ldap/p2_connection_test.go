package ldap

import (
	"context"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
	"testing"
)

type inspectedDirectory struct{ tested Provider }

func (d *inspectedDirectory) TestConnection(_ context.Context, p Provider) error {
	d.tested = p
	return nil
}
func (d *inspectedDirectory) Authenticate(context.Context, Provider, string, string) (Identity, error) {
	return Identity{}, nil
}

func TestSavedLDAPConnectionDoesNotMixUntrustedTargetWithStoredSecret(t *testing.T) {
	p := Provider{ID: uuid.New(), Host: "directory.example", Port: 636, UseTLS: true, BindDN: "cn=reader", BindPassword: "stored-secret"}
	repo := &handlerRepository{provider: p}
	directory := &inspectedDirectory{}
	svc := NewService(repo, directory, handlerAuditRepository{}).WithTLSRequired(true)
	if err := svc.TestSaved(context.Background(), p.ID); err != nil || directory.tested.BindPassword != p.BindPassword || directory.tested.Host != p.Host {
		t.Fatal("сохранённое подключение проверено неверно", err)
	}
	changed := p
	changed.Host = "other.example"
	changed.BindPassword = ""
	if err := svc.Test(context.Background(), changed); err == nil {
		t.Fatal("произвольная конфигурация с ID принята")
	}
	if _, err := svc.Update(context.Background(), changed); err == nil {
		t.Fatal("пароль перенесён на другой host")
	}
	changed.ID = uuid.Nil
	if err := svc.Test(context.Background(), changed); err != nil || directory.tested.BindPassword != "" {
		t.Fatal("новый target получил сохранённый секрет")
	}
	changed.UseTLS = false
	if err := svc.Test(context.Background(), changed); err == nil {
		t.Fatal("production разрешил LDAP без TLS")
	}
}

type knownLDAPUsers struct {
	users.Repository
	user users.User
}

func (r knownLDAPUsers) FindByUsername(context.Context, string) (users.User, error) {
	return r.user, nil
}
func TestLDAPKnownUserKeepsProviderBinding(t *testing.T) {
	p := Provider{ID: uuid.New(), Enabled: true}
	original := uuid.New()
	a := NewAuthenticator(&handlerRepository{provider: p}, &inspectedDirectory{}, knownLDAPUsers{user: users.User{Source: users.SourceLDAP, LDAPProviderID: &original}}, handlerAuditRepository{}, nil)
	if _, err := a.Authenticate(context.Background(), "user", "password"); err == nil {
		t.Fatal("вход перенёс запись на другой LDAP-провайдер")
	}
}
