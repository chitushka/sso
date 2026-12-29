package audit

import (
	"github.com/chitushka/sso/internal/page"
	"net/http"
	"strconv"
	"time"

	"github.com/chitushka/sso/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func RegisterRoutes(r chi.Router, reader Reader, protectedAuth func(http.Handler) http.Handler, require func(string, string) func(http.Handler) http.Handler) {
	r.Route("/api/v1/audit", func(r chi.Router) {
		r.Use(protectedAuth)
		r.With(require("audit", "read")).Get("/", func(w http.ResponseWriter, r *http.Request) {
			f := Filter{Action: r.URL.Query().Get("action")}
			if v := r.URL.Query().Get("actor"); v != "" {
				id, err := uuid.Parse(v)
				if err != nil {
					httpx.Error(w, 400, "invalid actor id")
					return
				}
				f.ActorUserID = &id
			}
			if v := r.URL.Query().Get("from"); v != "" {
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					httpx.Error(w, 400, "invalid from, expected RFC3339")
					return
				}
				f.From = &t
			}
			if v := r.URL.Query().Get("to"); v != "" {
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					httpx.Error(w, 400, "invalid to, expected RFC3339")
					return
				}
				f.To = &t
			}
			f.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
			if f.Limit <= 0 || f.Limit > 201 {
				f.Limit = 50
			}
			cursor, ok := page.Parse(r.URL.Query())
			if !ok || cursor.Offset != 0 {
				httpx.Error(w, 400, "invalid cursor")
				return
			}
			f.Cursor = cursor
			out, err := reader.List(r.Context(), f)
			if err != nil {
				httpx.Error(w, 500, "failed to list audit events")
				return
			}
			httpx.JSON(w, 200, out)
		})
	})
}
