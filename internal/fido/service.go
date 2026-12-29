package fido

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"net/url"
	"time"
)

type owner struct {
	ID          uuid.UUID
	Name        string
	Credentials []webauthn.Credential
}

func (u owner) WebAuthnID() []byte                         { return u.ID[:] }
func (u owner) WebAuthnName() string                       { return u.Name }
func (u owner) WebAuthnDisplayName() string                { return u.Name }
func (u owner) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

type Key struct {
	ID      uuid.UUID `json:"id"`
	Created time.Time `json:"created_at"`
}
type binding struct {
	User     uuid.UUID
	Version  int64
	Hash     string
	Register bool
}
type repository interface {
	load(context.Context, binding) (owner, []Key, error)
	begin(context.Context, binding, *webauthn.SessionData) error
	consume(context.Context, binding) (webauthn.SessionData, error)
	save(context.Context, binding, *webauthn.Credential, uint32) error
	remove(context.Context, binding, uuid.UUID) error
}
type Service struct {
	rp      *webauthn.WebAuthn
	store   repository
	pending auth.MFALoginRepository
}

func New(issuer string, store repository, pending auth.MFALoginRepository) (*Service, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	rp, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPOrigins: []string{u.Scheme + "://" + u.Host}, RPDisplayName: "SSO", AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}})
	if err != nil {
		return nil, err
	}
	return &Service{rp, store, pending}, nil
}
func (s *Service) loginBinding(ctx context.Context, raw string) (binding, error) {
	p, err := s.pending.FindMFALogin(ctx, auth.HashSessionToken(raw))
	return binding{p.UserID, p.AuthVersion, p.TokenHash, false}, err
}
func (s *Service) begin(ctx context.Context, b binding) (any, error) {
	u, _, err := s.store.load(ctx, b)
	if err != nil {
		return nil, err
	}
	var options any
	var data *webauthn.SessionData
	if b.Register {
		if len(u.Credentials) >= 10 {
			return nil, errors.New("лимит ключей")
		}
		options, data, err = s.rp.BeginRegistration(u, webauthn.WithExclusions(webauthn.Credentials(u.Credentials).CredentialDescriptors()))
	} else {
		options, data, err = s.rp.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return nil, err
	}
	return options, s.store.begin(ctx, b, data)
}
func (s *Service) register(ctx context.Context, b binding, response []byte) error {
	data, err := s.store.consume(ctx, b)
	if err != nil {
		return err
	}
	u, _, err := s.store.load(ctx, b)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return err
	}
	cred, err := s.rp.CreateCredential(u, data, parsed)
	if err != nil {
		return err
	}
	return s.store.save(ctx, b, cred, 0)
}
func (s *Service) Verify(ctx context.Context, p auth.MFALogin, response []byte) (bool, error) {
	b := binding{p.UserID, p.AuthVersion, p.TokenHash, false}
	data, err := s.store.consume(ctx, b)
	if err != nil {
		return false, err
	}
	u, _, err := s.store.load(ctx, b)
	if err != nil {
		return false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return false, nil
	}
	cred, err := s.rp.ValidateLogin(u, data, parsed)
	if err != nil || cred.Authenticator.CloneWarning {
		return false, nil
	}
	for _, old := range u.Credentials {
		if string(old.ID) == string(cred.ID) {
			n := old.Authenticator.SignCount
			if n > 0 && cred.Authenticator.SignCount <= n {
				return false, nil
			}
			err = s.store.save(ctx, b, cred, n)
			return err == nil, err
		}
	}
	return false, nil
}
