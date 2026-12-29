package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/chitushka/sso/internal/storage"
	"github.com/chitushka/sso/internal/users"
)

const csrfCookieName = "sso_csrf"
const MFACookieName = "sso_mfa"

func SetMFACookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{Name: MFACookieName, Value: token, Path: "/api/v1/auth/mfa/", HttpOnly: true, Secure: httpx.IsHTTPS(r), SameSite: http.SameSiteLaxMode, MaxAge: 300})
}
func ClearMFACookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: MFACookieName, Value: "", Path: "/api/v1/auth/mfa/", HttpOnly: true, Secure: httpx.IsHTTPS(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func ProtectedAuth(sessions SessionRepository, userRepo users.Repository) func(http.Handler) http.Handler {
	if dependencyMissing(sessions) || dependencyMissing(userRepo) {
		panic("защищённые маршруты требуют репозитории сессий и пользователей")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				httpx.Error(w, http.StatusUnauthorized, "browser session required")
				return
			}
			cookie, err := r.Cookie("sso_session")
			if err != nil {
				httpx.Error(w, http.StatusUnauthorized, "missing session")
				return
			}
			sess, err := sessions.FindByTokenHash(r.Context(), HashSessionToken(cookie.Value))
			if err != nil && !errors.Is(err, storage.ErrNotFound) {
				httpx.Error(w, 503, "session verification unavailable")
				return
			}
			if err != nil || sess.RevokedAt != nil || !sess.ExpiresAt.After(time.Now()) {
				httpx.Error(w, http.StatusUnauthorized, "invalid session")
				return
			}
			u, err := userRepo.FindByID(r.Context(), sess.UserID)
			if err != nil && !errors.Is(err, storage.ErrNotFound) {
				httpx.Error(w, 503, "session verification unavailable")
				return
			}
			if err != nil || u.Status != users.StatusActive {
				httpx.Error(w, http.StatusUnauthorized, "invalid session")
				return
			}
			if isUnsafeMethod(r.Method) && (!ValidCSRF(r) || !ValidRequestOrigin(r)) {
				httpx.Error(w, http.StatusForbidden, "invalid csrf token")
				return
			}
			identity := &Identity{AuthTime: sess.AuthTime, SessionID: sess.ID.String(), AuthVersion: u.AuthVersion, UserID: u.ID.String(), Username: u.Username, Email: u.Email, Source: u.Source}
			identity.MFAVerified = u.MFAEnabled && sess.MFAVersion != nil && *sess.MFAVersion == u.AuthVersion
			ctx := audit.WithRequestContext(r.Context(), u.ID, httpx.ClientIP(r), r.UserAgent())
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, identityKey{}, identity)))
		})
	}
}

func ValidRequestOrigin(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	scheme := "http"
	if httpx.IsHTTPS(r) {
		scheme = "https"
	}
	return u.Scheme == scheme && strings.EqualFold(u.Host, r.Host)
}

func isUnsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func ValidCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName)
	h := r.Header.Get("X-CSRF-Token")
	return err == nil && c.Value != "" && len(c.Value) == len(h) && subtle.ConstantTimeCompare([]byte(c.Value), []byte(h)) == 1
}

func SetSessionCookies(w http.ResponseWriter, r *http.Request, result LoginResult) error {
	httpx.NoStore(w)
	csrf, _, err := NewSessionToken()
	if err != nil {
		return err
	}
	secure := httpx.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{Name: "sso_session", Value: result.SessionToken, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, Expires: result.SessionExpiresAt})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/", Secure: secure, SameSite: http.SameSiteLaxMode, Expires: result.SessionExpiresAt})
	return nil
}

func ClearSessionCookies(w http.ResponseWriter, r *http.Request) {
	secure := httpx.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{Name: "sso_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: "", Path: "/", MaxAge: -1, Secure: secure, SameSite: http.SameSiteLaxMode})
}

func BrowserLoginResult(result LoginResult) any {
	return struct {
		User             users.User `json:"user"`
		SessionExpiresAt time.Time  `json:"session_expires_at"`
		MFARequired      bool       `json:"mfa_required,omitempty"`
		MFAToken         string     `json:"mfa_token,omitempty"`
	}{result.User, result.SessionExpiresAt, result.MFARequired, result.MFAToken}
}
