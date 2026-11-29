package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

type failedLogoutSessions struct {
	SessionRepository
	received string
}

func (r *failedLogoutSessions) RevokeByTokenHash(_ context.Context, hash string) error {
	r.received = hash
	return errors.New("отказ БД")
}

func TestLogoutDoesNotClearCookiesOnRevocationFailure(t *testing.T) {
	repo := &failedLogoutSessions{}
	router := chi.NewRouter()
	RegisterRoutes(router, &Service{sessions: repo}, nil, nil, func(h http.Handler) http.Handler { return h }, nil)
	req := httptest.NewRequest(http.MethodPost, "http://sso.example/api/v1/auth/logout", nil)
	req.Header.Set("Origin", "http://sso.example")
	req.Header.Set("X-CSRF-Token", "csrf")
	req.AddCookie(&http.Cookie{Name: "sso_session", Value: "session"})
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" || repo.received != HashSessionToken("session") {
		t.Fatalf("неверный результат отказа logout: %d", w.Code)
	}
}
