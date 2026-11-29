package ldap

import (
	"context"
	"errors"
	"fmt"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
)

type Service struct {
	repo       Repository
	client     DirectoryClient
	audit      audit.Repository
	requireTLS bool
}

func NewService(repo Repository, client DirectoryClient, audit audit.Repository) *Service {
	return &Service{repo: repo, client: client, audit: audit}
}
func (s *Service) WithTLSRequired(required bool) *Service {
	s.requireTLS = required
	return s
}
func (s *Service) Create(ctx context.Context, p Provider) (Provider, error) {
	if p.Port == 0 {
		if p.UseTLS {
			p.Port = 636
		} else {
			p.Port = 389
		}
	}
	if p.UserFilter == "" {
		p.UserFilter = "(&(objectClass=user)(sAMAccountName={username}))"
	}
	if p.UsernameAttribute == "" {
		p.UsernameAttribute = "sAMAccountName"
	}
	if p.EmailAttribute == "" {
		p.EmailAttribute = "mail"
	}
	if p.DisplayNameAttribute == "" {
		p.DisplayNameAttribute = "displayName"
	}
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return Provider{}, err
	}
	out, err := s.repo.Create(ctx, p)
	if err != nil {
		return Provider{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "ldap_provider_created", TargetType: "ldap_provider", TargetID: out.ID.String()})
	return out, nil
}
func (s *Service) List(ctx context.Context) ([]Provider, error) { return s.repo.List(ctx) }
func (s *Service) Test(ctx context.Context, p Provider) error {
	if p.ID != uuid.Nil {
		return errors.New("для сохранённого провайдера используйте проверку по ID")
	}
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return err
	}
	return s.client.TestConnection(ctx, p)
}
func (s *Service) TestSaved(ctx context.Context, id uuid.UUID) error {
	p, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return err
	}
	return s.client.TestConnection(ctx, p)
}
func (s *Service) Update(ctx context.Context, p Provider) (Provider, error) {
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return Provider{}, err
	}
	// Сохранённый секрет не переносится на другой адрес подключения.
	if p.BindPassword == "" {
		current, err := s.repo.FindByID(ctx, p.ID)
		if err != nil {
			return Provider{}, err
		}
		if current.Host != p.Host || current.Port != p.Port || current.UseTLS != p.UseTLS || current.StartTLS != p.StartTLS || current.BindDN != p.BindDN {
			return Provider{}, errors.New("при изменении подключения требуется новый bind password")
		}
		p.BindPassword = current.BindPassword
	}
	out, err := s.repo.Update(ctx, p)
	if err != nil {
		return Provider{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "ldap_provider_updated", TargetType: "ldap_provider", TargetID: out.ID.String()})
	return out, nil
}
func (s *Service) ListGroupMappings(ctx context.Context, providerID uuid.UUID) ([]GroupMapping, error) {
	return s.repo.ListGroupMappings(ctx, providerID)
}
func (s *Service) CreateGroupMapping(ctx context.Context, m GroupMapping) (GroupMapping, error) {
	out, err := s.repo.CreateGroupMapping(ctx, m)
	if err != nil {
		return GroupMapping{}, err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "ldap_group_mapping_created", TargetType: "ldap_provider", TargetID: m.ProviderID.String()})
	return out, nil
}
func (s *Service) DeleteGroupMapping(ctx context.Context, id uuid.UUID) error {
	if err := s.repo.DeleteGroupMapping(ctx, id); err != nil {
		return err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "ldap_group_mapping_deleted", TargetType: "ldap_group_mapping", TargetID: id.String()})
	return nil
}
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	audit.Telemetry(ctx, s.audit, audit.Event{Action: "ldap_provider_deleted", TargetType: "ldap_provider", TargetID: id.String()})
	return nil
}

// GroupSyncer синхронизирует внешние группы с группами SSO при входе.
type GroupSyncer interface {
	SyncLDAPGroups(ctx context.Context, userID, providerID uuid.UUID, ldapGroups []string) error
}

type Authenticator struct {
	repo   Repository
	client DirectoryClient
	users  users.Repository
	audit  audit.Repository
	groups GroupSyncer
}

func NewAuthenticator(repo Repository, client DirectoryClient, users users.Repository, audit audit.Repository, groups GroupSyncer) *Authenticator {
	return &Authenticator{repo: repo, client: client, users: users, audit: audit, groups: groups}
}
func (a *Authenticator) Authenticate(ctx context.Context, username, password string) (users.User, error) {
	username = users.NormalizeUsername(username)
	p, err := a.repo.EnabledProvider(ctx)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return users.User{}, auth.ErrInvalidCredentials
		}
		return users.User{}, fmt.Errorf("%w: LDAP provider lookup", auth.ErrExternalAuthenticationUnavailable)
	}
	known, lookupErr := a.users.FindByUsername(ctx, username)
	if lookupErr != nil && !errors.Is(lookupErr, storage.ErrNotFound) {
		return users.User{}, auth.ErrExternalAuthenticationUnavailable
	}
	if lookupErr == nil && (known.Source != users.SourceLDAP || known.LDAPProviderID == nil || *known.LDAPProviderID != p.ID) {
		return users.User{}, auth.ErrInvalidCredentials
	}
	id, err := a.client.Authenticate(ctx, p, username, password)
	if err != nil {
		audit.Telemetry(ctx, a.audit, audit.Event{Action: "ldap_login_failed", TargetType: "user", TargetID: username})
		if errors.Is(err, ErrInvalidCredentials) {
			return users.User{}, auth.ErrInvalidCredentials
		}
		return users.User{}, fmt.Errorf("%w: LDAP directory", auth.ErrExternalAuthenticationUnavailable)
	}
	dn := id.DN
	u, err := a.users.UpsertLDAP(ctx, users.User{Username: id.Username, Email: id.Email, Status: users.StatusActive, Source: users.SourceLDAP, LDAPProviderID: &id.ProviderID, LDAPDN: &dn})
	if err != nil {
		return users.User{}, fmt.Errorf("%w: LDAP user synchronization", auth.ErrExternalAuthenticationUnavailable)
	}
	if a.groups == nil {
		return users.User{}, fmt.Errorf("%w: LDAP group synchronization is required", auth.ErrExternalAuthenticationUnavailable)
	}
	ctx = audit.WithActor(ctx, u.ID)
	if err := a.groups.SyncLDAPGroups(ctx, u.ID, p.ID, id.Groups); err != nil {
		audit.Telemetry(ctx, a.audit, audit.Event{ActorUserID: &u.ID, Action: "ldap_group_sync_failed", TargetType: "ldap_provider", TargetID: p.ID.String()})
		return users.User{}, fmt.Errorf("%w: LDAP group synchronization", auth.ErrExternalAuthenticationUnavailable)
	}
	audit.Telemetry(ctx, a.audit, audit.Event{ActorUserID: &u.ID, Action: "ldap_login_success", TargetType: "user", TargetID: u.ID.String()})
	return u, nil
}
