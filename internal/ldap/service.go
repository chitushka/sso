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
	if err := audit.Write(ctx, s.audit, audit.Event{Action: "ldap_provider_created", TargetType: "ldap_provider", TargetID: out.ID.String()}); err != nil {
		return Provider{}, err
	}
	return out, nil
}
func (s *Service) List(ctx context.Context) ([]Provider, error) { return s.repo.List(ctx) }
func (s *Service) Test(ctx context.Context, p Provider) error {
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return err
	}
	return s.client.TestConnection(ctx, p)
}
func (s *Service) Update(ctx context.Context, p Provider) (Provider, error) {
	if err := validateProviderTransport(p, s.requireTLS); err != nil {
		return Provider{}, err
	}
	// An empty bind password keeps the stored one so admins can update
	// connection settings without re-entering the secret.
	if p.BindPassword == "" {
		current, err := s.repo.FindByID(ctx, p.ID)
		if err != nil {
			return Provider{}, err
		}
		p.BindPassword = current.BindPassword
	}
	out, err := s.repo.Update(ctx, p)
	if err != nil {
		return Provider{}, err
	}
	if err := audit.Write(ctx, s.audit, audit.Event{Action: "ldap_provider_updated", TargetType: "ldap_provider", TargetID: out.ID.String()}); err != nil {
		return Provider{}, err
	}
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
	if err := audit.Write(ctx, s.audit, audit.Event{Action: "ldap_group_mapping_created", TargetType: "ldap_provider", TargetID: m.ProviderID.String()}); err != nil {
		return GroupMapping{}, err
	}
	return out, nil
}
func (s *Service) DeleteGroupMapping(ctx context.Context, id uuid.UUID) error {
	if err := s.repo.DeleteGroupMapping(ctx, id); err != nil {
		return err
	}
	return audit.Write(ctx, s.audit, audit.Event{Action: "ldap_group_mapping_deleted", TargetType: "ldap_group_mapping", TargetID: id.String()})
}
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	return audit.Write(ctx, s.audit, audit.Event{Action: "ldap_provider_deleted", TargetType: "ldap_provider", TargetID: id.String()})
}

// GroupSyncer maps directory groups seen at login onto SSO groups
// (implemented by rbac.PostgresRepository).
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
	p, err := a.repo.FirstEnabled(ctx)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return users.User{}, auth.ErrInvalidCredentials
		}
		return users.User{}, fmt.Errorf("%w: LDAP provider lookup", auth.ErrExternalAuthenticationUnavailable)
	}
	id, err := a.client.Authenticate(ctx, p, username, password)
	if err != nil {
		_ = a.audit.Write(ctx, audit.Event{Action: "ldap_login_failed", TargetType: "user", TargetID: username})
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
	if err := a.groups.SyncLDAPGroups(ctx, u.ID, p.ID, id.Groups); err != nil {
		_ = a.audit.Write(ctx, audit.Event{ActorUserID: &u.ID, Action: "ldap_group_sync_failed", TargetType: "ldap_provider", TargetID: p.ID.String()})
		return users.User{}, fmt.Errorf("%w: LDAP group synchronization", auth.ErrExternalAuthenticationUnavailable)
	}
	_ = a.audit.Write(ctx, audit.Event{ActorUserID: &u.ID, Action: "ldap_login_success", TargetType: "user", TargetID: u.ID.String()})
	return u, nil
}
