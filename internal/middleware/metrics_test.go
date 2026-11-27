package middleware

import (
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
