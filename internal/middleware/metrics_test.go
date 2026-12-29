package middleware

import (
	"github.com/go-chi/chi/v5"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsExposeRateLimitEvictions(t *testing.T) {
	l := newTokenBucketLimiter(60, 1, 1, time.Now)
	allow(t, l, "first")
	allow(t, l, "second")
	m := NewMetrics().WithRateLimiter(l)
	w := httptest.NewRecorder()
	m.Expose(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		"sso_rate_limit_local_buckets 1",
		`sso_rate_limit_local_evictions_total{reason="capacity"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("метрика %q отсутствует в %q", want, body)
		}
	}
}

type loginStats struct{}

func (loginStats) LoginLimitStats() (uint64, uint64, uint64) { return 3, 2, 1 }

func TestMetricsExposeLoginLimitsWithoutUserLabels(t *testing.T) {
	w := httptest.NewRecorder()
	NewMetrics().WithLoginLimiter(loginStats{}).Expose(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, expected := range []string{
		`sso_login_rate_limit_denied_total{stage="password"} 3`,
		`sso_login_rate_limit_denied_total{stage="mfa"} 2`,
		"sso_login_rate_limit_errors_total 1",
	} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Fatalf("отсутствует метрика %q", expected)
		}
	}
}

func TestRouteHistogramAndLoginPrivacy(t *testing.T) {
	m := NewMetrics()
	router := chi.NewRouter()
	router.Use(m.Handler)
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	router.Get("/users/{id}", ok)
	router.Post("/api/v1/auth/login", ok)
	for _, path := range []string{"/users/private-id?token=secret-value", "/users/other-id", "/api/v1/auth/login"} {
		method := "GET"
		if strings.HasSuffix(path, "login") {
			method = "POST"
		}
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
	}
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("private-method", "/private-path", nil))
	w := httptest.NewRecorder()
	m.Expose(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, s := range []string{`sso_route_duration_seconds_count{route="/users/{id}"} 2`, `sso_route_duration_seconds_bucket{route="/users/{id}",le="+Inf"} 2`, `sso_login_responses_total{route="/api/v1/auth/login",status="204"} 1`} {
		if !strings.Contains(body, s) {
			t.Error("отсутствует", s)
		}
	}
	for _, s := range []string{"private-id", "other-id", "secret-value", "private-method", "private-path"} {
		if strings.Contains(body, s) {
			t.Fatal("значение запроса попало в метрики")
		}
	}
}
