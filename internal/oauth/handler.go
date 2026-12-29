package oauth

import (
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/page"
	"net/http"
	"net/url"

	"github.com/chitushka/sso/internal/httpx"
	"github.com/chitushka/sso/internal/storage"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// oauthError записывает ответ об ошибке в формате RFC 6749.
func oauthError(w http.ResponseWriter, status int, code, description string) {
	httpx.JSON(w, status, map[string]string{"error": code, "error_description": description})
}

// tokenError преобразует ошибки сервиса в коды ошибок token endpoint по RFC 6749.
func tokenError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrClientLimit):
		w.Header().Set("Retry-After", "1")
		oauthError(w, 429, "temporarily_unavailable", "rate limit exceeded")
	case errors.Is(err, storage.ErrUnavailable), errors.Is(err, auth.ErrHashBusy):
		oauthError(w, 503, "temporarily_unavailable", "service temporarily unavailable")
	case errors.Is(err, ErrInvalidClient):
		w.Header().Set("WWW-Authenticate", `Basic realm="sso"`)
		oauthError(w, 401, "invalid_client", "client authentication failed")
	case errors.Is(err, ErrInvalidGrant):
		oauthError(w, 400, "invalid_grant", "grant is invalid, expired or revoked")
	case errors.Is(err, ErrInvalidScope):
		oauthError(w, 400, "invalid_scope", "requested scope is not allowed for this client")
	case err.Error() == "unsupported grant_type":
		oauthError(w, 400, "unsupported_grant_type", "grant_type is not supported")
	default:
		oauthError(w, 500, "server_error", "token request could not be processed")
	}
}

func sessionCookie(r *http.Request) string {
	c, _ := r.Cookie("sso_session")
	if c == nil {
		return ""
	}
	return c.Value
}

// clientCredentials извлекает client_id/client_secret из формы или заголовка Basic.
// Согласно RFC 6749 §2.3.1 данные Basic имеют формат application/x-www-form-urlencoded.
func clientCredentials(r *http.Request) (string, string) {
	clientID, clientSecret := r.Form.Get("client_id"), r.Form.Get("client_secret")
	if id, sec, ok := r.BasicAuth(); ok {
		if v, err := url.QueryUnescape(id); err == nil {
			id = v
		}
		if v, err := url.QueryUnescape(sec); err == nil {
			sec = v
		}
		clientID, clientSecret = id, sec
	}
	return clientID, clientSecret
}

func RegisterRoutes(r chi.Router, svc *Service, protectedAuth func(http.Handler) http.Handler, require func(string, string) func(http.Handler) http.Handler) {
	r.Route("/api/v1/oauth/clients", func(r chi.Router) {
		r.Use(protectedAuth)
		r.With(require("oauth_clients", "read")).Get("/", func(w http.ResponseWriter, r *http.Request) {
			filter, ok := page.Parse(r.URL.Query())
			if !ok {
				httpx.Error(w, 400, "invalid filter")
				return
			}
			out, err := svc.ListClients(r.Context(), filter)
			if err != nil {
				httpx.Error(w, 500, "failed to list clients")
				return
			}
			httpx.JSON(w, 200, out)
		})
		r.With(require("oauth_clients", "create")).Post("/", func(w http.ResponseWriter, r *http.Request) {
			httpx.NoStore(w)
			var req CreateClientInput
			if err := httpx.Decode(r, &req); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			out, err := svc.CreateClient(r.Context(), req)
			if err != nil {
				if errors.Is(err, ErrInvalidClientMetadata) {
					httpx.Error(w, 400, err.Error())
					return
				}
				httpx.Error(w, 500, "failed to create client")
				return
			}
			httpx.JSON(w, 201, out)
		})
		r.With(require("oauth_clients", "read")).Get("/{id}", func(w http.ResponseWriter, r *http.Request) {
			id, err := uuid.Parse(chi.URLParam(r, "id"))
			if err != nil {
				httpx.Error(w, 400, "invalid id")
				return
			}
			out, err := svc.GetClient(r.Context(), id)
			if err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					httpx.Error(w, 404, "client not found")
					return
				}
				httpx.Error(w, 500, "failed to load client")
				return
			}
			httpx.JSON(w, 200, out)
		})
		r.With(require("oauth_clients", "update")).Put("/{id}", func(w http.ResponseWriter, r *http.Request) {
			id, err := uuid.Parse(chi.URLParam(r, "id"))
			if err != nil {
				httpx.Error(w, 400, "invalid id")
				return
			}
			var req UpdateClientInput
			if err := httpx.Decode(r, &req); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			out, err := svc.UpdateClient(r.Context(), id, req)
			if err != nil {
				if errors.Is(err, ErrInvalidClientMetadata) {
					httpx.Error(w, 400, err.Error())
					return
				}
				if errors.Is(err, storage.ErrNotFound) {
					httpx.Error(w, 404, "client not found")
					return
				}
				httpx.Error(w, 500, "failed to update client")
				return
			}
			httpx.JSON(w, 200, out)
		})
		r.With(require("oauth_clients", "update")).Post("/{id}/rotate-secret", func(w http.ResponseWriter, r *http.Request) {
			httpx.NoStore(w)
			id, err := uuid.Parse(chi.URLParam(r, "id"))
			if err != nil {
				httpx.Error(w, 400, "invalid id")
				return
			}
			out, err := svc.RotateClientSecret(r.Context(), id)
			if err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					httpx.Error(w, 404, "confidential client not found")
					return
				}
				httpx.Error(w, 500, "failed to rotate secret")
				return
			}
			httpx.JSON(w, 200, out)
		})
		r.With(require("oauth_clients", "delete")).Delete("/{id}", func(w http.ResponseWriter, r *http.Request) {
			id, err := uuid.Parse(chi.URLParam(r, "id"))
			if err != nil {
				httpx.Error(w, 400, "invalid id")
				return
			}
			if err := svc.DeleteClient(r.Context(), id); err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					httpx.Error(w, 404, "client not found")
					return
				}
				httpx.Error(w, 500, "failed to delete client")
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "deleted"})
		})
	})
	r.Get("/oauth2/authorize", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		requestToken := r.URL.Query().Get("request")
		in := AuthorizeInput{Requirements: parseRequirements(r.URL.Query()), ResponseType: r.URL.Query().Get("response_type"), ClientID: r.URL.Query().Get("client_id"), RedirectURI: r.URL.Query().Get("redirect_uri"), Scope: r.URL.Query().Get("scope"), State: r.URL.Query().Get("state"), CodeChallenge: r.URL.Query().Get("code_challenge"), CodeChallengeMethod: r.URL.Query().Get("code_challenge_method"), Nonce: r.URL.Query().Get("nonce"), SessionToken: sessionCookie(r)}
		var out AuthorizeResult
		var err error
		if requestToken != "" {
			out, err = svc.ResumeAuthorization(r.Context(), requestToken, in.SessionToken)
		} else {
			out, err = svc.StartAuthorization(r.Context(), in)
		}
		if err != nil {
			redirect := ""
			ok := false
			if requestToken != "" {
				redirect, ok = svc.AuthorizationRequestErrorRedirect(r.Context(), requestToken, err)
			} else {
				redirect, ok = svc.AuthorizationErrorRedirect(r.Context(), in, err)
			}
			if ok {
				http.Redirect(w, r, redirect, http.StatusFound)
				return
			}
			code, description := authorizationErrorDetails(err)
			status := http.StatusBadRequest
			if code == "server_error" {
				status = http.StatusInternalServerError
			}
			oauthError(w, status, code, description)
			return
		}
		http.Redirect(w, r, out.Redirect, http.StatusFound)
	})
	logout := func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		if err := r.ParseForm(); err != nil {
			oauthError(w, 400, "invalid_request", "invalid form")
			return
		}
		param := func(key string) string {
			if v := r.Form.Get(key); v != "" {
				return v
			}
			return r.URL.Query().Get(key)
		}
		redirect, err := svc.Logout(r.Context(), LogoutInput{IDTokenHint: param("id_token_hint"), PostLogoutRedirectURI: param("post_logout_redirect_uri"), State: param("state"), SessionToken: sessionCookie(r)})
		if err != nil {
			if errors.Is(err, ErrInvalidRedirect) || errors.Is(err, ErrInvalidLogoutHint) {
				oauthError(w, 400, "invalid_request", err.Error())
			} else {
				oauthError(w, 503, "temporarily_unavailable", "logout could not be completed")
			}
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sso_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: httpx.IsHTTPS(r), SameSite: http.SameSiteLaxMode})
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		httpx.JSON(w, 200, map[string]string{"status": "logged_out"})
	}
	r.Get("/oauth2/logout", logout)
	r.Post("/oauth2/logout", logout)
	r.Get("/oauth2/consent", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		requestToken := r.URL.Query().Get("request")
		if requestToken == "" {
			oauthError(w, 400, "invalid_request", "request is required")
			return
		}
		out, err := svc.GetAuthorizationConsentInfo(r.Context(), sessionCookie(r), requestToken)
		if err != nil {
			switch {
			case errors.Is(err, ErrLoginRequired):
				oauthError(w, 401, "login_required", "no active session")
			case errors.Is(err, ErrInvalidScope):
				oauthError(w, 400, "invalid_scope", "requested scope is not allowed for this client")
			default:
				consentError(w, err)
			}
			return
		}
		httpx.JSON(w, 200, out)
	})
	r.With(protectedAuth).Post("/oauth2/consent", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Request  string `json:"request"`
			Decision string `json:"decision"`
		}
		if err := httpx.Decode(r, &req); err != nil {
			oauthError(w, 400, "invalid_request", "invalid json body")
			return
		}
		if req.Request == "" || (req.Decision != "allow" && req.Decision != "deny") {
			oauthError(w, 400, "invalid_request", "request and supported decision are required")
			return
		}
		if req.Decision == "deny" {
			redirect, err := svc.DenyAuthorization(r.Context(), sessionCookie(r), req.Request)
			if err != nil {
				consentError(w, err)
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "denied", "redirect": redirect})
			return
		}
		err := svc.GrantAuthorizationConsent(r.Context(), sessionCookie(r), req.Request)
		if err != nil {
			switch {
			case errors.Is(err, ErrLoginRequired):
				oauthError(w, 401, "login_required", "no active session")
			case errors.Is(err, ErrInvalidScope):
				oauthError(w, 400, "invalid_scope", "requested scope is not allowed for this client")
			default:
				consentError(w, err)
			}
			return
		}
		out := map[string]string{"status": "granted"}
		if req.Request != "" {
			out["redirect"] = "/oauth2/authorize?request=" + url.QueryEscape(req.Request)
		}
		httpx.JSON(w, 200, out)
	})
	r.Post("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		if err := r.ParseForm(); err != nil {
			httpx.Error(w, 400, "invalid form")
			return
		}
		clientID, clientSecret := clientCredentials(r)
		out, err := svc.Token(r.Context(), TokenInput{GrantType: r.Form.Get("grant_type"), Code: r.Form.Get("code"), RedirectURI: r.Form.Get("redirect_uri"), ClientID: clientID, ClientSecret: clientSecret, CodeVerifier: r.Form.Get("code_verifier"), RefreshToken: r.Form.Get("refresh_token"), Scope: r.Form.Get("scope")})
		if err != nil {
			tokenError(w, err)
			return
		}
		httpx.JSON(w, 200, out)
	})
	r.Post("/oauth2/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			oauthError(w, 400, "invalid_request", "invalid form")
			return
		}
		clientID, clientSecret := clientCredentials(r)
		if err := svc.Revoke(r.Context(), RevokeInput{Token: r.Form.Get("token"), ClientID: clientID, ClientSecret: clientSecret}); err != nil {
			clientOperationError(w, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Post("/oauth2/introspect", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		if err := r.ParseForm(); err != nil {
			oauthError(w, 400, "invalid_request", "invalid form")
			return
		}
		clientID, clientSecret := clientCredentials(r)
		out, err := svc.Introspect(r.Context(), IntrospectInput{Token: r.Form.Get("token"), ClientID: clientID, ClientSecret: clientSecret})
		if err != nil {
			clientOperationError(w, err)
			return
		}
		httpx.JSON(w, 200, out)
	})
}

func clientOperationError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrInvalidClient) || errors.Is(err, ErrClientLimit) {
		tokenError(w, err)
		return
	}
	w.Header().Set("Retry-After", "5")
	oauthError(w, 503, "temporarily_unavailable", "service temporarily unavailable")
}

func consentError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrLoginRequired) {
		oauthError(w, 401, "login_required", "no active session")
		return
	}
	if errors.Is(err, ErrInvalidScope) {
		oauthError(w, 400, "invalid_scope", "requested scope is not allowed")
		return
	}
	if errors.Is(err, ErrAuthorizationRequest) || errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrInvalidClient) || errors.Is(err, storage.ErrNotFound) {
		oauthError(w, 400, "invalid_request", "authorization request is invalid or expired")
		return
	}
	oauthError(w, 500, "server_error", "consent could not be processed")
}
