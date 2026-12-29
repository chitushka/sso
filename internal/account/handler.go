package account

import (
	"errors"
	"net/http"
	"strings"

	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func RegisterRoutes(r chi.Router, svc *Service, authSvc *auth.Service, protectedAuth func(http.Handler) http.Handler) {
	r.Route("/api/v1/auth/password", func(r chi.Router) {
		r.Post("/forgot", func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Login string `json:"login"`
			}
			if err := httpx.Decode(req, &body); err != nil || strings.TrimSpace(body.Login) == "" {
				httpx.Error(w, 400, "login is required")
				return
			}
			svc.ForgotPassword(req.Context(), body.Login, httpx.ClientIP(req), req.UserAgent())
			// Всегда 200: наличие учётной записи не должно быть наблюдаемым.
			httpx.JSON(w, 200, map[string]string{"status": "ok"})
		})
		r.With(protectedAuth).Post("/change", func(w http.ResponseWriter, req *http.Request) {
			userID, ok := currentUser(w, req)
			if !ok {
				return
			}
			var body struct {
				OldPassword string `json:"old_password"`
				NewPassword string `json:"new_password"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			if err := svc.ChangePassword(req.Context(), userID, body.OldPassword, body.NewPassword); err != nil {
				httpx.Error(w, 400, err.Error())
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "password_changed"})
		})
		r.Post("/reset", func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Token    string `json:"token"`
				Password string `json:"password"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			if err := svc.ResetPassword(req.Context(), body.Token, body.Password, httpx.ClientIP(req), req.UserAgent()); err != nil {
				if errors.Is(err, ErrInvalidToken) {
					httpx.Error(w, 400, "invalid or expired token")
					return
				}
				httpx.Error(w, 400, err.Error())
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "password_reset"})
		})
	})

	r.Route("/api/v1/auth/email", func(r chi.Router) {
		r.Post("/resend", func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Login string `json:"login"`
			}
			if err := httpx.Decode(req, &body); err != nil || strings.TrimSpace(body.Login) == "" {
				httpx.Error(w, 400, "login is required")
				return
			}
			svc.ResendEmailVerification(req.Context(), body.Login)
			httpx.JSON(w, 200, map[string]string{"status": "ok"})
		})
		r.With(protectedAuth).Post("/request", func(w http.ResponseWriter, req *http.Request) {
			userID, ok := currentUser(w, req)
			if !ok {
				return
			}
			if err := svc.RequestEmailVerification(req.Context(), userID); err != nil {
				httpx.Error(w, 400, err.Error())
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "sent"})
		})
		r.Post("/verify", func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Token string `json:"token"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			if err := svc.VerifyEmail(req.Context(), body.Token); err != nil {
				httpx.Error(w, 400, "invalid or expired token")
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "email_verified"})
		})
	})

	r.Route("/api/v1/auth/mfa", func(r chi.Router) {
		r.With(protectedAuth).Post("/enroll", func(w http.ResponseWriter, req *http.Request) {
			httpx.NoStore(w)
			userID, ok := currentUser(w, req)
			if !ok {
				return
			}
			out, err := svc.MFAEnroll(req.Context(), userID)
			if err != nil {
				if mfaLimitError(w, err) {
					return
				}
				if errors.Is(err, ErrMFAState) {
					httpx.Error(w, 409, "mfa already enabled")
					return
				}
				httpx.Error(w, 500, "failed to enroll")
				return
			}
			httpx.JSON(w, 200, out)
		})
		r.With(protectedAuth).Post("/activate", func(w http.ResponseWriter, req *http.Request) {
			httpx.NoStore(w)
			userID, ok := currentUser(w, req)
			if !ok {
				return
			}
			var body struct {
				Code string `json:"code"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			codes, err := svc.MFAActivate(req.Context(), userID, body.Code)
			if err != nil {
				if mfaLimitError(w, err) {
					return
				}
				if errors.Is(err, ErrInvalidCode) {
					httpx.Error(w, 400, "invalid code")
					return
				}
				if errors.Is(err, ErrMFAState) {
					httpx.Error(w, 409, "enroll first")
					return
				}
				httpx.Error(w, 500, "failed to activate")
				return
			}
			httpx.JSON(w, 200, map[string]any{"status": "mfa_enabled", "recovery_codes": codes})
		})
		r.With(protectedAuth).Post("/disable", func(w http.ResponseWriter, req *http.Request) {
			if !auth.IdentityFromContext(req.Context()).Recent() {
				httpx.Error(w, 401, "reauthentication_required")
				return
			}
			userID, ok := currentUser(w, req)
			if !ok {
				return
			}
			var body struct {
				Code string `json:"code"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			if err := svc.MFADisable(req.Context(), userID, body.Code); err != nil {
				if mfaLimitError(w, err) {
					return
				}
				if errors.Is(err, ErrInvalidCode) {
					httpx.Error(w, 400, "invalid code")
					return
				}
				httpx.Error(w, 400, err.Error())
				return
			}
			httpx.JSON(w, 200, map[string]string{"status": "mfa_disabled"})
		})
		r.Post("/verify", func(w http.ResponseWriter, req *http.Request) {
			httpx.NoStore(w)
			var body struct {
				MFAToken string `json:"mfa_token"`
				Code     string `json:"code"`
			}
			if err := httpx.Decode(req, &body); err != nil {
				httpx.Error(w, 400, "invalid json body")
				return
			}
			if body.MFAToken == "" {
				cookie, err := req.Cookie(auth.MFACookieName)
				if err == nil {
					if !auth.ValidRequestOrigin(req) {
						httpx.Error(w, 403, "invalid origin")
						return
					}
					body.MFAToken = cookie.Value
				}
			}
			res, err := authSvc.CompleteMFALogin(req.Context(), body.MFAToken, body.Code, auth.LoginInput{IP: httpx.ClientIP(req), UserAgent: req.UserAgent()})
			if err != nil {
				switch {
				case errors.Is(err, auth.ErrLoginLocked):
					w.Header().Set("Retry-After", "60")
					httpx.Error(w, 429, "too many failed attempts, try again later")
				case errors.Is(err, auth.ErrLoginLimiterUnavailable):
					w.Header().Set("Retry-After", "60")
					httpx.Error(w, 503, "login temporarily unavailable")
				case errors.Is(err, auth.ErrInvalidMFACode):
					httpx.Error(w, 401, "invalid_mfa_code")
				case errors.Is(err, auth.ErrInvalidMFAContext), errors.Is(err, auth.ErrInvalidCredentials):
					auth.ClearMFACookie(w, req)
					httpx.Error(w, 401, "mfa_context_expired")
				default:
					httpx.Error(w, 503, "mfa_unavailable")
				}
				return
			}
			if err := auth.SetSessionCookies(w, req, res); err != nil {
				httpx.Error(w, 500, "login failed")
				return
			}
			auth.ClearMFACookie(w, req)
			httpx.JSON(w, 200, auth.BrowserLoginResult(res))
		})
	})
}

func mfaLimitError(w http.ResponseWriter, err error) bool {
	if errors.Is(err, ErrMFARateLimited) {
		w.Header().Set("Retry-After", "60")
		httpx.Error(w, http.StatusTooManyRequests, "too many mfa settings attempts")
		return true
	}
	if errors.Is(err, ErrMFALimiterUnavailable) {
		w.Header().Set("Retry-After", "60")
		httpx.Error(w, http.StatusServiceUnavailable, "mfa settings temporarily unavailable")
		return true
	}
	return false
}

func currentUser(w http.ResponseWriter, req *http.Request) (uuid.UUID, bool) {
	claims := auth.IdentityFromContext(req.Context())
	if claims == nil {
		httpx.Error(w, 401, "unauthorized")
		return uuid.Nil, false
	}
	id, err := uuid.Parse(claims.UserID)
	if err != nil {
		httpx.Error(w, 401, "invalid token")
		return uuid.Nil, false
	}
	return id, true
}
