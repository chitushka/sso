package fido

import (
	"encoding/json"
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"net/http"
)

type request struct {
	Token      string          `json:"mfa_token"`
	Credential json.RawMessage `json:"credential"`
}

func RegisterRoutes(r chi.Router, s *Service, login *auth.Service, settings auth.LoginLimiter, protected func(http.Handler) http.Handler) {
	for _, step := range []string{"begin", "finish"} {
		r.Post("/api/v1/auth/key/"+step, func(w http.ResponseWriter, r *http.Request) {
			httpx.NoStore(w)
			var input request
			if httpx.Decode(r, &input) != nil || !auth.ValidRequestOrigin(r) {
				httpx.Error(w, 400, "invalid request")
				return
			}
			if input.Token == "" {
				if cookie, e := r.Cookie(auth.MFACookieName); e == nil {
					input.Token = cookie.Value
				}
			}
			if step == "begin" {
				b, e := s.loginBinding(r.Context(), input.Token)
				if e != nil {
					httpx.Error(w, 401, "invalid context")
					return
				}
				options, e := s.begin(r.Context(), b)
				if e != nil {
					httpx.Error(w, 400, "key unavailable")
					return
				}
				httpx.JSON(w, 200, options)
				return
			}
			result, e := login.CompleteKeyLogin(r.Context(), input.Token, input.Credential, auth.LoginInput{IP: httpx.ClientIP(r), UserAgent: r.UserAgent()})
			if errors.Is(e, auth.ErrLoginLocked) {
				httpx.Error(w, 429, "limit")
				return
			}
			if errors.Is(e, auth.ErrLoginLimiterUnavailable) {
				httpx.Error(w, 503, "unavailable")
				return
			}
			if e != nil {
				httpx.Error(w, 401, "invalid credential")
				return
			}
			if auth.SetSessionCookies(w, r, result) != nil {
				httpx.Error(w, 500, "cookie")
				return
			}
			auth.ClearMFACookie(w, r)
			httpx.JSON(w, 200, auth.BrowserLoginResult(result))
		})
	}
	r.Route("/api/v1/auth/keys", func(r chi.Router) {
		r.Use(protected)
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				httpx.NoStore(w)
				i := auth.IdentityFromContext(r.Context())
				if !i.MFAVerified {
					httpx.Error(w, 403, "mfa_required")
					return
				}
				if r.Method != "GET" && !i.Recent() {
					httpx.Error(w, 401, "reauthentication_required")
					return
				}
				if r.Method != "GET" {
					allowed, err := settings.Allow(r.Context(), "mfa-settings:"+i.UserID)
					if err != nil || !allowed {
						w.Header().Set("Retry-After", "60")
						if err != nil {
							httpx.Error(w, 503, "unavailable")
						} else {
							httpx.Error(w, 429, "limit")
						}
						return
					}
				}
				next.ServeHTTP(w, r)
			})
		})
		current := func(r *http.Request) binding {
			i := auth.IdentityFromContext(r.Context())
			return binding{uuid.MustParse(i.UserID), i.AuthVersion, auth.HashSessionToken("register:" + i.SessionID), true}
		}
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			_, keys, e := s.store.load(r.Context(), current(r))
			if e != nil {
				httpx.Error(w, 503, "unavailable")
				return
			}
			httpx.JSON(w, 200, keys)
		})
		r.Post("/begin", func(w http.ResponseWriter, r *http.Request) {
			opts, e := s.begin(r.Context(), current(r))
			if e != nil {
				httpx.Error(w, 400, "key unavailable")
				return
			}
			httpx.JSON(w, 200, opts)
		})
		r.Post("/finish", func(w http.ResponseWriter, r *http.Request) {
			var body request
			if httpx.Decode(r, &body) != nil || s.register(r.Context(), current(r), body.Credential) != nil {
				httpx.Error(w, 400, "invalid key")
				return
			}
			w.WriteHeader(204)
		})
		r.Delete("/{id}", func(w http.ResponseWriter, r *http.Request) {
			id, e := uuid.Parse(chi.URLParam(r, "id"))
			if e != nil || s.store.remove(r.Context(), current(r), id) != nil {
				httpx.Error(w, 400, "invalid key")
				return
			}
			w.WriteHeader(204)
		})
	})
}
