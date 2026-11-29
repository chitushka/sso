package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type userInfoUsers struct {
	users.Repository
	user users.User
}

func (r *userInfoUsers) FindByID(context.Context, uuid.UUID) (users.User, error) { return r.user, nil }

type userInfoClients struct{ client oauth.Client }

func (r *userInfoClients) FindClientByClientID(context.Context, string) (oauth.Client, error) {
	return r.client, nil
}

func TestUserInfoRequiresCurrentUserOAuthToken(t *testing.T) {
	ctx := context.Background()
	keys := &fakeKeyStore{}
	svc := NewService("https://sso.example", keys)
	if err := svc.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	u := users.User{ID: uuid.New(), Username: "user", Email: "user@example.org", Status: users.StatusActive}
	usersRepo := &userInfoUsers{user: u}
	clients := &userInfoClients{client: oauth.Client{ID: uuid.New(), ClientID: "client", Enabled: true, AllowedScopes: []string{"openid", "profile", "email"}}}
	router := chi.NewRouter()
	RegisterRoutes(router, svc, usersRepo, clients)
	request := func(raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
		if raw != "" {
			req.Header.Set("Authorization", "Bearer "+raw)
		}
		req.AddCookie(&http.Cookie{Name: "sso_session", Value: "cookie"})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	access, _, err := svc.IssueOAuthAccessToken(ctx, u, "client", "openid profile", clients.client.ID)
	if err != nil {
		t.Fatal(err)
	}
	w := request(access)
	if w.Code != http.StatusOK {
		t.Fatalf("действующий OAuth-токен не принят: %d", w.Code)
	}
	var profile map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile["preferred_username"] != "user" || profile["sub"] != u.ID.String() || profile["email"] != nil {
		t.Fatal("раскрыт профиль вне scopes")
	}
	admin := "legacy-admin-jwt"
	service, _, _ := svc.IssueClientCredentialsToken(ctx, u, "client", "openid")
	idToken, _ := svc.IssueIDToken(ctx, u, "client", "nonce", "openid", time.Now())
	wrongAudience, _, _ := svc.issueAccessToken(ctx, u, "other", "client", "openid", auth.TokenTypeOAuthAccess, time.Minute, "at+jwt", clients.client.ID)
	expired, _, _ := svc.issueAccessToken(ctx, u, "client", "client", "openid", auth.TokenTypeOAuthAccess, -time.Hour, "at+jwt", clients.client.ID)
	foreign, _, _ := NewService("https://other.example", keys).IssueOAuthAccessToken(ctx, u, "client", "openid", clients.client.ID)
	for name, raw := range map[string]string{"cookie": "", "административный": admin, "сервисный": service, "ID Token": idToken, "чужая аудитория": wrongAudience, "истёкший": expired, "чужой issuer": foreign} {
		t.Run(name, func(t *testing.T) {
			if w := request(raw); w.Code != http.StatusUnauthorized {
				t.Fatalf("принят недопустимый токен: %d", w.Code)
			}
		})
	}
	for _, state := range []string{"отозван", "заблокирован", "клиент отключён"} {
		t.Run(state, func(t *testing.T) {
			usersRepo.user = u
			clients.client.Enabled = true
			switch state {
			case "отозван":
				cutoff := time.Now().Add(time.Second)
				usersRepo.user.TokensInvalidBefore = &cutoff
			case "заблокирован":
				usersRepo.user.Status = users.StatusBlocked
			default:
				clients.client.Enabled = false
			}
			if request(access).Code != http.StatusUnauthorized {
				t.Fatal("текущее состояние не применено к UserInfo")
			}
		})
	}
}
