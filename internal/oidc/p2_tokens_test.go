package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/users"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestIDTokenScopesAndLogoutPurpose(t *testing.T) {
	ctx := context.Background()
	keys := &fakeKeyStore{}
	svc := NewService("https://sso.example", keys)
	if err := svc.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	u := users.User{ID: uuid.New(), Username: "profile", Email: "private@example.org", EmailVerified: true}
	for _, scope := range []string{"openid", "openid profile", "openid email", "openid profile email"} {
		t.Run(scope, func(t *testing.T) {
			raw, err := svc.IssueIDToken(ctx, u, "client", "nonce", scope, time.Now().Add(-time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			claims := jwt.MapClaims{}
			if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
				t.Fatal(err)
			}
			wantEmail := scope == "openid email" || scope == "openid profile email"
			wantProfile := scope == "openid profile" || scope == "openid profile email"
			if (claims["email"] != nil) != wantEmail || (claims["email_verified"] != nil) != wantEmail || (claims["preferred_username"] != nil) != wantProfile {
				t.Fatal("ID Token раскрыл claims вне scopes")
			}
			if sub, client, _, err := svc.VerifyIDToken(ctx, raw); err != nil || sub != u.ID.String() || client != "client" {
				t.Fatal("действующий hint отклонён", err)
			}
		})
	}
	logout, err := svc.IssueLogoutToken(ctx, u.ID.String(), "client", "sid")
	if err != nil {
		t.Fatal(err)
	}
	access, _, err := svc.IssueOAuthAccessToken(ctx, u, "client", "openid", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{logout, access} {
		if _, _, _, err := svc.VerifyIDToken(ctx, raw); err == nil {
			t.Fatal("подмена назначения hint принята")
		}
	}
	k, _ := keys.ActiveKey(ctx)
	priv, err := parsePrivateKey(k.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	base := func() jwt.MapClaims {
		return jwt.MapClaims{"iss": "https://sso.example", "sub": u.ID.String(), "aud": "client", "iat": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-time.Minute).Unix(), "token_use": "id"}
	}
	for _, name := range []string{"истёкший допустимый", "нет iat", "будущий iat", "слишком старый", "чужой issuer", "нет exp", "exp до iat", "events", "чужой typ", "неоднозначная аудитория"} {
		t.Run(name, func(t *testing.T) {
			c := base()
			typ := "JWT"
			switch name {
			case "нет iat":
				delete(c, "iat")
			case "будущий iat":
				c["iat"] = time.Now().Add(time.Hour).Unix()
				c["exp"] = time.Now().Add(2 * time.Hour).Unix()
			case "слишком старый":
				c["iat"] = time.Now().Add(-maxLogoutHintAge - time.Hour).Unix()
			case "чужой issuer":
				c["iss"] = "https://other.example"
			case "нет exp":
				delete(c, "exp")
			case "exp до iat":
				c["exp"] = time.Now().Add(-2 * time.Hour).Unix()
			case "events":
				c["events"] = map[string]any{"logout": map[string]any{}}
			case "чужой typ":
				typ = "logout+jwt"
			case "неоднозначная аудитория":
				c["aud"] = []string{"client", "other"}
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
			token.Header["kid"] = k.Kid
			token.Header["typ"] = typ
			raw, err := token.SignedString(priv)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, err = svc.VerifyIDToken(ctx, raw)
			if (err == nil) != (name == "истёкший допустимый") {
				t.Fatalf("неверная проверка hint: %v", err)
			}
		})
	}
}

func TestIndividualClaims(t *testing.T) {
	proof := auth.Proof{SID: uuid.NewString(), MFA: true, ID: map[string]bool{"email_verified": true}, Info: map[string]bool{"preferred_username": true}}
	ctx := auth.WithProof(context.Background(), proof)
	svc := NewService("https://sso.example", &fakeKeyStore{})
	if err := svc.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	u := users.User{ID: uuid.New(), Username: "login", Email: "a@example.org", EmailVerified: true}
	raw, err := svc.IssueIDToken(ctx, u, "client", "nonce", "openid profile email", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		t.Fatal(err)
	}
	if claims["email_verified"] != true || claims["email"] != nil || claims["preferred_username"] != nil || claims["acr"] != "urn:sso:mfa" || claims["sid"] != proof.SID || claims["auth_time"] == nil {
		t.Fatal("неверный состав ID Token")
	}
	access, _, err := svc.IssueOAuthAccessToken(ctx, u, "client", "openid profile email", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	c, err := svc.VerifyUserInfoAccessToken(ctx, access)
	if err != nil || !c.Info["preferred_username"] || c.Info["email"] {
		t.Fatal("утрачен выбор UserInfo", err)
	}
}
