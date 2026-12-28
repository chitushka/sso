package broker

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type p2Transport func(*http.Request) (*http.Response, error)

func (f p2Transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func p2JSON(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Content-Type": []string{"application/json"}}}
}
func p2JWKS(key *rsa.PrivateKey) string {
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "key", "alg": "RS256", "use": "sig", "n": n, "e": e}}})
	return string(b)
}
func p2Sign(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "key"
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestExternalOIDCChecksSignatureClaimsNonceAndUserInfoSubject(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{ID: uuid.New(), Code: "oidc", Type: "oidc", ClientID: "sso", Issuer: "https://idp.example", TokenURL: "https://idp.example/token", UserinfoURL: "https://idp.example/userinfo", JWKSURL: "https://idp.example/jwks"}
	for _, name := range []string{"действующий", "issuer", "audience", "nonce", "истёкший", "нет iat", "чужая подпись", "subject UserInfo", "нет ID Token"} {
		t.Run(name, func(t *testing.T) {
			claims := jwt.MapClaims{"iss": p.Issuer, "sub": "subject", "aud": p.ClientID, "iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": "nonce"}
			switch name {
			case "issuer":
				claims["iss"] = "https://other.example"
			case "audience":
				claims["aud"] = "other"
			case "nonce":
				claims["nonce"] = "other"
			case "истёкший":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "нет iat":
				delete(claims, "iat")
			}
			signingKey := key
			if name == "чужая подпись" {
				signingKey, err = rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw := p2Sign(t, signingKey, claims)
			if name == "нет ID Token" {
				raw = ""
			}
			sub := "subject"
			if name == "subject UserInfo" {
				sub = "attacker"
			}
			svc := NewService(nil, nil, nil, "https://sso.example")
			svc.client = &http.Client{Transport: p2Transport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/token":
					b, _ := json.Marshal(map[string]string{"access_token": "access", "id_token": raw})
					return p2JSON(string(b)), nil
				case "/jwks":
					return p2JSON(p2JWKS(key)), nil
				default:
					return p2JSON(`{"sub":"` + sub + `","email":"user@example.org","email_verified":true}`), nil
				}
			})}
			identity, err := svc.fetchIdentity(context.Background(), p, "code", hashLoginState("nonce"))
			if (err == nil) != (name == "действующий") {
				t.Fatalf("неверный результат проверки %s: %v", name, err)
			}
			if err == nil && identity.Subject != "subject" {
				t.Fatal("неверная идентичность")
			}
		})
	}
}

type p2Users struct {
	users.Repository
	user users.User
}

func (r p2Users) FindByID(context.Context, uuid.UUID) (users.User, error) { return r.user, nil }
func (p2Users) TouchLastLogin(context.Context, uuid.UUID) error           { return nil }

type p2Sessions struct {
	auth.SessionRepository
	created int
}

func (s *p2Sessions) Create(_ context.Context, v auth.Session) (auth.Session, error) {
	s.created++
	return v, nil
}

type p2Challenges struct{ value auth.MFALogin }

func (c *p2Challenges) CreateMFALogin(_ context.Context, v auth.MFALogin) error {
	c.value = v
	return nil
}
func (c *p2Challenges) FindMFALogin(_ context.Context, hash string) (auth.MFALogin, error) {
	if c.value.TokenHash != hash {
		return auth.MFALogin{}, storage.ErrNotFound
	}
	return c.value, nil
}

type p2MFA struct{}

func (p2MFA) VerifyCode(context.Context, users.User, string) (bool, error) { return true, nil }

type p2Limiter struct{}

func (p2Limiter) Allow(context.Context, string) (bool, error) { return true, nil }

type p2Passwords struct{}

func (p2Passwords) Hash(context.Context, string) (string, error)         { return "unused", nil }
func (p2Passwords) Verify(context.Context, string, string) (bool, error) { return false, nil }

type p2Audit struct{}

func (p2Audit) Write(context.Context, audit.Event) error { return nil }

type p2LinkedRepository struct {
	*handlerRepository
	user users.User
}

func (r p2LinkedRepository) ResolveIdentity(context.Context, Provider, IdentityClaims) (IdentityResolution, error) {
	return IdentityResolution{User: r.user}, nil
}

func TestLinkedExternalLoginRequiresLocalMFAWithoutSessionCookie(t *testing.T) {
	u := users.User{ID: uuid.New(), Status: users.StatusActive, MFAEnabled: true, AuthVersion: 2}
	sessions := &p2Sessions{}
	pending := &p2Challenges{}
	login, err := auth.NewService(p2Users{user: u}, sessions, p2Audit{}, p2Passwords{}, time.Hour, auth.LoginSecurity{MFA: p2MFA{}, Pending: pending, PasswordLimiter: p2Limiter{}, MFALimiter: p2Limiter{}})
	if err != nil {
		t.Fatal(err)
	}
	repo := p2LinkedRepository{handlerRepository: &handlerRepository{provider: Provider{ID: uuid.New(), Code: "github", Type: "github", Enabled: true, ClientID: "sso"}}, user: u}
	svc := NewService(repo, login, p2Audit{}, "https://sso.example")
	svc.client = &http.Client{Transport: p2Transport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			return p2JSON(`{"access_token":"access"}`), nil
		case "/user":
			return p2JSON(`{"id":123,"login":"user"}`), nil
		default:
			return p2JSON(`[{"email":"user@example.org","primary":true,"verified":true}]`), nil
		}
	})}
	start, err := svc.Start(context.Background(), "github", "/users")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://sso.example/oauth2/broker/github/callback?state="+url.QueryEscape(start.State)+"&code=code", nil)
	request.AddCookie(&http.Cookie{Name: brokerStateCookieName, Value: start.State})
	w := httptest.NewRecorder()
	testRouter(svc).ServeHTTP(w, request)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/login?mfa=1&continue=") || sessions.created != 0 {
		t.Fatal("внешний вход обошёл локальную MFA")
	}
	found := false
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.MFACookieName {
			found = c.HttpOnly && c.Secure && c.Value != ""
		}
		if c.Name == "sso_session" {
			t.Fatal("сессия выдана до MFA")
		}
	}
	if !found || pending.value.UserID != u.ID || pending.value.AuthVersion != u.AuthVersion {
		t.Fatal("контекст MFA не привязан к актуальной записи")
	}
}
