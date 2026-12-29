package oauth

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"
)

func TestAuthenticationRequirements(t *testing.T) {
	now := time.Now()
	for _, q := range []string{"max_age=0", "prompt=login", "max_age=30"} {
		v, _ := url.ParseQuery(q)
		r := parseRequirements(v)
		if !errors.Is(r.check(now.Add(-time.Minute), now, now, false), ErrLoginRequired) || r.check(now, now, now, false) != nil {
			t.Fatal(q)
		}
	}
	for _, q := range []string{"max_age=-1", "max_age=1&max_age=2", "prompt=login+none", "claims=null", "claims=1"} {
		v, _ := url.ParseQuery(q)
		if !parseRequirements(v).Invalid {
			t.Fatal(q)
		}
	}
	r := parseRequirements(url.Values{"claims": {`{"id_token":{"acr":{"values":["urn:sso:mfa"]},"email":null},"userinfo":{"preferred_username":null}}`}})
	if r.Invalid || !r.ID["email"] || r.Info["email"] || !r.Info["preferred_username"] || r.check(now, now, now, true) != nil || r.check(now, now, now, false) != errACR {
		t.Fatal(r)
	}
}

func TestSilentAuthorization(t *testing.T) {
	c := confidentialClient()
	c.SkipConsent = false
	s, repo, _, session := setup(t, c)
	for _, tc := range []struct{ cookie, code string }{{"", "login_required"}, {session, "consent_required"}} {
		in := AuthorizeInput{ClientID: c.ClientID, RedirectURI: c.RedirectURIs[0], Scope: "openid", ResponseType: "code", State: "s", SessionToken: tc.cookie, Requirements: Requirements{Prompt: "none"}}
		_, err := s.StartAuthorization(context.Background(), in)
		code, _ := authorizationErrorDetails(err)
		if code != tc.code || len(repo.requests) != 0 {
			t.Fatal(code, err)
		}
	}
}
