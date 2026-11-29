package middleware

import (
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/google/uuid"
	"net/http"
)

func AuditContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.WithRequestContext(r.Context(), uuid.Nil, httpx.ClientIP(r), r.UserAgent())
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
