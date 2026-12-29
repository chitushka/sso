package oidc

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/storage"
	"net/http"
	"strings"

	"github.com/chitushka/sso/internal/httpx"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type UserInfoClients interface {
	FindClientByClientID(ctx context.Context, clientID string) (oauth.Client, error)
}

func RegisterRoutes(r chi.Router, svc *Service, userRepo users.Repository, clients UserInfoClients) {
	r.Get("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) { httpx.JSON(w, 200, svc.Discovery()) })
	r.Get("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		out, err := svc.JWKS(r.Context())
		if err != nil {
			httpx.Error(w, 500, "failed to load jwks")
			return
		}
		httpx.JSON(w, 200, out)
	})
	r.Get("/oauth2/userinfo", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		unauthorized := func() {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			httpx.Error(w, http.StatusUnauthorized, "invalid token")
		}
		scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
			unauthorized()
			return
		}
		claims, err := svc.VerifyUserInfoAccessToken(r.Context(), raw)
		if errors.Is(err, storage.ErrUnavailable) {
			httpx.Error(w, 503, "temporarily unavailable")
			return
		}
		if err != nil {
			unauthorized()
			return
		}
		id, err := uuid.Parse(claims.UserID)
		if err != nil {
			unauthorized()
			return
		}
		u, err := userRepo.FindByID(r.Context(), id)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			httpx.Error(w, 503, "temporarily unavailable")
			return
		}
		if err != nil || u.Status != users.StatusActive || (u.TokensInvalidBefore != nil && !claims.IssuedAt.After(*u.TokensInvalidBefore)) {
			unauthorized()
			return
		}
		client, err := clients.FindClientByClientID(r.Context(), claims.ClientID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			httpx.Error(w, 503, "temporarily unavailable")
			return
		}
		if err != nil || !client.Enabled || client.ID.String() != claims.ClientInstanceID {
			unauthorized()
			return
		}
		scopes := map[string]bool{}
		for _, scope := range strings.Fields(claims.Scope) {
			allowed := false
			for _, configured := range client.AllowedScopes {
				allowed = allowed || scope == configured
			}
			if !allowed {
				unauthorized()
				return
			}
			scopes[scope] = true
		}
		if !scopes["openid"] {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
			httpx.Error(w, http.StatusForbidden, "openid scope required")
			return
		}
		out := map[string]any{"sub": u.ID.String()}
		// Профиль раскрывается только в пределах разрешённых scopes.
		if scopes["profile"] {
			out["preferred_username"] = u.Username
			out["source"] = u.Source
		}
		if scopes["email"] {
			out["email"] = u.Email
			out["email_verified"] = u.EmailVerified
		}
		for k := range out {
			if k != "sub" && claims.Info != nil && !claims.Info[k] {
				delete(out, k)
			}
		}
		httpx.JSON(w, 200, out)
	})
}
