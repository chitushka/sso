package page

import (
	"github.com/google/uuid"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Query struct {
	Search, Source, Status, Group, Role string
	Time                                *time.Time
	ID                                  uuid.UUID
	Limit, Offset                       int
}

func Parse(v url.Values) (Query, bool) {
	q := Query{Search: strings.TrimSpace(v.Get("q")), Source: v.Get("source"), Status: v.Get("status"), Group: v.Get("group"), Role: v.Get("role")}
	for key, p := range map[string]*int{"limit": &q.Limit, "offset": &q.Offset} {
		if v.Has(key) {
			n, err := strconv.Atoi(v.Get(key))
			if err != nil || n < 0 || n > 1000000 {
				return q, false
			}
			*p = n
		}
	}
	if q.Limit > 201 || len(q.Search) > 256 {
		return q, false
	}
	if raw := v.Get("cursor"); raw != "" {
		a, b, ok := strings.Cut(raw, ",")
		at, err := time.Parse(time.RFC3339Nano, a)
		id, e := uuid.Parse(b)
		if !ok || err != nil || e != nil || q.Offset != 0 {
			return q, false
		}
		q.Time = &at
		q.ID = id
	}
	return q, true
}
