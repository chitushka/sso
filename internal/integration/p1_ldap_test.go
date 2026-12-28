//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/ldap"
	"github.com/chitushka/sso/internal/rbac"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type p1Directory struct {
	identity ldap.Identity
	err      error
}

func (d p1Directory) Authenticate(context.Context, ldap.Provider, string, string) (ldap.Identity, error) {
	return d.identity, d.err
}
func (d p1Directory) TestConnection(context.Context, ldap.Provider) error { return d.err }

type p1FailedGroups struct{}

func (p1FailedGroups) SyncLDAPGroups(context.Context, uuid.UUID, uuid.UUID, []string) error {
	return errors.New("отказ синхронизации")
}

type p1Provider struct {
	ldap.Repository
	provider ldap.Provider
}

func (p p1Provider) EnabledProvider(context.Context) (ldap.Provider, error) { return p.provider, nil }

func TestP1LDAPGroupSyncFailurePreventsSession(t *testing.T) {
	f := newLoginFixture(t, false)
	ctx := context.Background()
	ldapRepo := ldap.NewPostgresRepository(f.pool, secrets.NewAESGCM(testEncryptionKey))
	p, err := ldapRepo.Create(ctx, ldap.Provider{Name: "p1-" + uuid.NewString(), Host: "ldap.example.org", Port: 636, UseTLS: true, BindDN: "cn=reader", BindPassword: "test-password", BaseDN: "dc=example", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ldapRepo.Delete(context.Background(), p.ID) })
	name := "directory-" + uuid.NewString()
	dn := "uid=" + name + ",dc=example"
	objectID := "uuid:" + uuid.NewString()
	u, err := f.users.UpsertLDAP(ctx, users.User{Username: name, Email: name + "@example.org", Source: users.SourceLDAP, Status: users.StatusActive, LDAPProviderID: &p.ID, LDAPDN: &dn, LDAPObjectID: objectID})
	if err != nil {
		t.Fatal(err)
	}
	groups := rbac.NewPostgresRepository(f.pool)
	g, err := groups.CreateGroup(ctx, rbac.Group{Code: name, Name: "LDAP-группа"})
	if err != nil {
		t.Fatal(err)
	}
	if err := groups.AssignGroupToUser(ctx, u.ID, g.ID, "ldap"); err != nil {
		t.Fatal(err)
	}
	var adminRole uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT id FROM roles WHERE code='admin'`).Scan(&adminRole); err != nil {
		t.Fatal(err)
	}
	if err := groups.AssignRoleToGroup(ctx, g.ID, adminRole); err != nil {
		t.Fatal(err)
	}
	directory := p1Directory{identity: ldap.Identity{Username: u.Username, Email: u.Email, ProviderID: p.ID, DN: dn, Groups: []string{}, ObjectID: objectID}}
	login := func(syncer ldap.GroupSyncer, client ldap.DirectoryClient) (auth.LoginResult, error) {
		a := ldap.NewAuthenticator(p1Provider{provider: p}, client, f.users, f.audit, syncer)
		svc := f.newService(f.hasher, f.account).WithLDAP(a)
		return svc.Login(ctx, auth.LoginInput{Username: u.Username, Password: "directory-password"})
	}
	if _, err := login(p1FailedGroups{}, directory); !errors.Is(err, auth.ErrExternalAuthenticationUnavailable) {
		t.Fatalf("ошибка групп не запретила вход: %v", err)
	}
	var sessions int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, u.ID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatal("выдана сессия с устаревшими группами")
	}
	var failures int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='ldap_group_sync_failed' AND actor_user_id=$1`, u.ID).Scan(&failures); err != nil || failures != 1 {
		t.Fatal("нет безопасной диагностики отказа групп")
	}
	if _, err := login(groups, p1Directory{err: ldap.ErrInvalidCredentials}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal("неверный пароль перепутан со сбоем инфраструктуры")
	}
	if _, err := login(groups, directory); err != nil {
		t.Fatal(err)
	}
	allowed, err := groups.HasPermission(ctx, u.ID, "users", "delete")
	if err != nil || allowed {
		t.Fatal("удалённая привилегированная LDAP-группа сохранила права")
	}
}
