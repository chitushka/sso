package rbac

import (
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"net/http"
)

func RegisterDirectory(r chi.Router, d Directory, protected func(http.Handler) http.Handler, require func(string, string) func(http.Handler) http.Handler) {
	read := require("users", "read")
	r.With(protected, read).Get("/api/v1/directory/count", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		n, err := d.CountUsers(r.Context())
		if err != nil {
			httpx.Error(w, 503, "unavailable")
			return
		}
		httpx.JSON(w, 200, map[string]int64{"count": n})
	})
	r.With(protected, read, require("users", "effective")).Get("/api/v1/directory/{id}/effective", func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		id, err := uuid.Parse(chi.URLParam(r, "id"))
		if err != nil {
			httpx.Error(w, 400, "invalid user")
			return
		}
		out, err := d.Effective(r.Context(), id)
		if err != nil {
			httpx.Error(w, 503, "unavailable")
			return
		}
		httpx.JSON(w, 200, out)
	})
	for _, op := range []string{"block", "revoke", "export"} {
		mw := []func(http.Handler) http.Handler{protected, read}
		if op == "export" {
			mw = append(mw, require("users", "export"))
		} else {
			mw = append(mw, require("users", "bulk"), require("users", "update"))
		}
		r.With(mw...).Post("/api/v1/directory/"+op, func(w http.ResponseWriter, r *http.Request) {
			httpx.NoStore(w)
			var body Selection
			if httpx.Decode(r, &body) != nil {
				httpx.Error(w, 400, "invalid selection")
				return
			}
			actor, err := uuid.Parse(auth.IdentityFromContext(r.Context()).UserID)
			if err != nil {
				httpx.Error(w, 401, "invalid user")
				return
			}
			out, err := body.apply(r.Context(), d, actor, op)
			if errors.Is(err, errSelection) {
				httpx.Error(w, 400, "invalid selection")
				return
			}
			if err != nil {
				httpx.Error(w, 503, "unavailable")
				return
			}
			if op == "export" {
				w.Header().Set("Content-Disposition", "attachment; filename=users.json")
				httpx.JSON(w, 200, out)
				return
			}
			httpx.JSON(w, 200, map[string]int{"count": len(body.IDs)})
		})
	}
}
