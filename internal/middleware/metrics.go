package middleware

import (
	"context"
	"fmt"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/ldap"
	"github.com/chitushka/sso/internal/telemetry"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
)

// Metrics collects lightweight in-process counters exposed at /metrics in
// Prometheus text format. Kept dependency-free on purpose; swap for the
// Prometheus client if richer instrumentation is needed.
type Metrics struct {
	hist         sync.Map
	runtime      func(context.Context, *strings.Builder)
	sizes        func(context.Context) (map[string]int64, error)
	requests     sync.Map // "METHOD path status" -> *int64
	inflight     int64
	totalMicros  int64
	totalCount   int64
	rateLimiter  *TokenBucketLimiter
	loginLimiter interface {
		LoginLimitStats() (uint64, uint64, uint64)
	}
}

func NewMetrics() *Metrics { return &Metrics{} }

func (m *Metrics) WithStorageSizes(fn func(context.Context) (map[string]int64, error)) *Metrics {
	m.sizes = fn
	return m
}

func (m *Metrics) WithLoginLimiter(limiter interface {
	LoginLimitStats() (uint64, uint64, uint64)
}) *Metrics {
	m.loginLimiter = limiter
	return m
}

func (m *Metrics) WithRateLimiter(limiter *TokenBucketLimiter) *Metrics {
	m.rateLimiter = limiter
	return m
}

func (m *Metrics) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&m.inflight, 1)
		defer atomic.AddInt64(&m.inflight, -1)
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		atomic.AddInt64(&m.totalMicros, time.Since(start).Microseconds())
		atomic.AddInt64(&m.totalCount, 1)
		method := r.Method
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			method = "OTHER"
		}
		route := routePattern(r)
		h, _ := m.hist.LoadOrStore(route, &histogram{})
		h.(*histogram).observe(time.Since(start))
		key := method + " " + route + " " + fmt.Sprint(sw.status)
		v, _ := m.requests.LoadOrStore(key, new(int64))
		atomic.AddInt64(v.(*int64), 1)
	})
}

// Expose writes the collected counters in Prometheus text exposition format.
func (m *Metrics) Expose(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	var b strings.Builder
	telemetry.Expose(&b)
	if m.runtime != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		m.runtime(ctx, &b)
		cancel()
	}
	b.WriteString("# TYPE sso_route_duration_seconds histogram\n")
	m.hist.Range(func(k, v any) bool { v.(*histogram).write(&b, k.(string)); return true })
	if m.sizes != nil {
		ctx, stop := context.WithTimeout(r.Context(), 2*time.Second)
		sizes, err := m.sizes(ctx)
		stop()
		if err != nil {
			b.WriteString("sso_storage_scrape_error 1\n")
		} else {
			b.WriteString("sso_storage_scrape_error 0\n")
			for table, size := range sizes {
				fmt.Fprintf(&b, "sso_table_bytes{table=%q} %d\n", table, size)
			}
		}
	}
	busy, waiting, denied, micros := auth.HashStats()
	failures, last, lag := ldap.SyncStats()
	fmt.Fprintf(&b, "sso_ldap_sync_errors_total %d\nsso_ldap_sync_last_success_timestamp_seconds %d\nsso_ldap_sync_oldest_seconds %d\n", failures, last, lag)
	fmt.Fprintf(&b, "sso_argon2_busy %d\nsso_argon2_waiting %d\nsso_argon2_denied_total %d\nsso_argon2_wait_seconds_total %f\n", busy, waiting, denied, float64(micros)/1e6)
	b.WriteString("# TYPE sso_http_requests_total counter\n")
	m.requests.Range(func(k, v any) bool {
		parts := strings.SplitN(k.(string), " ", 3)
		if len(parts) == 3 {
			if parts[0] == "POST" && (parts[1] == "/api/v1/auth/login" || parts[1] == "/api/v1/auth/mfa/verify") {
				fmt.Fprintf(&b, "sso_login_responses_total{route=%q,status=%q} %d\n", parts[1], parts[2], atomic.LoadInt64(v.(*int64)))
			}
			fmt.Fprintf(&b, "sso_http_requests_total{method=%q,route=%q,status=%q} %d\n", parts[0], parts[1], parts[2], atomic.LoadInt64(v.(*int64)))
		}
		return true
	})
	fmt.Fprintf(&b, "# TYPE sso_http_inflight gauge\nsso_http_inflight %d\n", atomic.LoadInt64(&m.inflight))
	fmt.Fprintf(&b, "# TYPE sso_http_request_duration_seconds_sum counter\nsso_http_request_duration_seconds_sum %f\n", float64(atomic.LoadInt64(&m.totalMicros))/1e6)
	fmt.Fprintf(&b, "# TYPE sso_http_requests_processed_total counter\nsso_http_requests_processed_total %d\n", atomic.LoadInt64(&m.totalCount))
	if m.rateLimiter != nil {
		stats := m.rateLimiter.Stats()
		fmt.Fprintf(&b, "# TYPE sso_rate_limit_local_buckets gauge\nsso_rate_limit_local_buckets %d\n", stats.Buckets)
		b.WriteString("# TYPE sso_rate_limit_local_evictions_total counter\n")
		fmt.Fprintf(&b, "sso_rate_limit_local_evictions_total{reason=%q} %d\n", "ttl", stats.TTLEvictions)
		fmt.Fprintf(&b, "sso_rate_limit_local_evictions_total{reason=%q} %d\n", "capacity", stats.CapacityEvictions)
	}
	if m.loginLimiter != nil {
		passwordDenied, mfaDenied, storageErrors := m.loginLimiter.LoginLimitStats()
		b.WriteString("# TYPE sso_login_rate_limit_denied_total counter\n")
		fmt.Fprintf(&b, "sso_login_rate_limit_denied_total{stage=%q} %d\n", "password", passwordDenied)
		fmt.Fprintf(&b, "sso_login_rate_limit_denied_total{stage=%q} %d\n", "mfa", mfaDenied)
		fmt.Fprintf(&b, "# TYPE sso_login_rate_limit_errors_total counter\nsso_login_rate_limit_errors_total %d\n", storageErrors)
	}
	_, _ = w.Write([]byte(b.String()))
}

// routePattern returns the matched chi route template (e.g. /api/v1/users/{id})
// to keep label cardinality bounded; falls back to a constant for unmatched paths.
func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return "other"
}

func (m *Metrics) WithRuntime(fn func(context.Context, *strings.Builder)) { m.runtime = fn }

var bounds = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}

type histogram struct {
	mu      sync.Mutex
	buckets [len(bounds) + 1]uint64
	sum     float64
}

func (h *histogram) observe(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	seconds := d.Seconds()
	h.sum += seconds
	i := 0
	for i < len(bounds) && seconds > bounds[i] {
		i++
	}
	h.buckets[i]++
}
func (h *histogram) write(b *strings.Builder, route string) {
	h.mu.Lock()
	bins, sum := h.buckets, h.sum
	h.mu.Unlock()
	var n uint64
	for i, v := range bins {
		n += v
		le := "+Inf"
		if i < len(bounds) {
			le = fmt.Sprint(bounds[i])
		}
		fmt.Fprintf(b, "sso_route_duration_seconds_bucket{route=%q,le=%q} %d\n", route, le, n)
	}
	fmt.Fprintf(b, "sso_route_duration_seconds_sum{route=%q} %g\nsso_route_duration_seconds_count{route=%q} %d\n", route, sum, route, n)
}
