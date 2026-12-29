package oauth

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errRequirements = errors.New("неверные параметры OIDC")
var errACR = errors.New("недостаточный уровень входа")

type Requirements struct {
	Prompt, LoginHint string
	MaxAge            *int64
	ID, Info          map[string]bool
	ACR               []string
	Invalid           bool
}

func parseRequirements(q url.Values) Requirements {
	r := Requirements{Prompt: q.Get("prompt"), LoginHint: q.Get("login_hint"), Invalid: true}
	for _, k := range []string{"prompt", "login_hint", "acr_values", "max_age", "claims"} {
		if q.Has(k) && (len(q[k]) != 1 || strings.TrimSpace(q.Get(k)) == "") {
			return r
		}
	}
	if r.Prompt != "" && r.Prompt != "none" && r.Prompt != "login" {
		return r
	}
	if q.Has("max_age") {
		v := q.Get("max_age")
		n, e := strconv.ParseUint(v, 10, 63)
		if e != nil {
			return r
		}
		a := int64(n)
		r.MaxAge = &a
	}
	r.ACR = strings.Fields(q.Get("acr_values"))
	if q.Has("claims") {
		var sets map[string]map[string]json.RawMessage
		if json.Unmarshal([]byte(q.Get("claims")), &sets) != nil || sets == nil {
			return r
		}
		for target, fields := range sets {
			if fields == nil {
				return r
			}
			selected := map[string]bool{"sub": true}
			switch target {
			case "id_token":
				r.ID = selected
			case "userinfo":
				r.Info = selected
			default:
				return r
			}
			for name, raw := range fields {
				var opt struct {
					Essential bool
					Value     string
					Values    []string
				}
				if json.Unmarshal(raw, &opt) != nil {
					return r
				}
				if opt.Value != "" || opt.Values != nil {
					if name != "acr" || target != "id_token" || opt.Value != "" && opt.Values != nil {
						return r
					}
					r.ACR = opt.Values
					if opt.Value != "" {
						r.ACR = []string{opt.Value}
					}
					if len(r.ACR) == 0 {
						return r
					}
				}
				switch name {
				case "email", "email_verified", "preferred_username", "source":
					selected[name] = true
				}
			}
		}
	}
	r.Invalid = false
	return r
}
func (r Requirements) check(at, start, now time.Time, mfa bool) error {
	if r.Invalid {
		return errRequirements
	}
	if (r.Prompt == "login" || r.MaxAge != nil && *r.MaxAge == 0) && (start.IsZero() || at.Before(start)) {
		return ErrLoginRequired
	}
	if r.MaxAge != nil && *r.MaxAge > 0 && now.Unix()-at.Unix() > *r.MaxAge {
		return ErrLoginRequired
	}
	if len(r.ACR) > 0 {
		for _, v := range r.ACR {
			if mfa && v == "urn:sso:mfa" || !mfa && v == "urn:sso:single" {
				return nil
			}
		}
		return errACR
	}
	return nil
}
