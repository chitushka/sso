package broker

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type externalClaims struct {
	jwt.RegisteredClaims
	Nonce           string `json:"nonce"`
	AuthorizedParty string `json:"azp"`
}

// Ключи берутся только с сохранённого HTTPS JWKS URL, а не из заголовков JWT.
// Отсутствие подходящего ключа или отказ сети запрещает внешний вход.
func (s *Service) verifyExternalIDToken(ctx context.Context, p Provider, raw string, nonceHash []byte) (string, error) {
	if raw == "" || len(nonceHash) != sha256.Size || p.Issuer == "" || p.JWKSURL == "" {
		return "", ErrBrokerFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.JWKSURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", ErrBrokerFailed
	}
	var jwks struct {
		Keys []struct {
			Kty, Kid, Use, Alg, N, E string
			KeyOps                   []string `json:"key_ops"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return "", ErrBrokerFailed
	}
	claims := &externalClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		var key *rsa.PublicKey
		for _, k := range jwks.Keys {
			if kid == "" || k.Kid != kid || k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
				continue
			}
			if len(k.KeyOps) > 0 {
				valid := false
				for _, op := range k.KeyOps {
					valid = valid || op == "verify"
				}
				if !valid {
					continue
				}
			}
			n, ne := base64.RawURLEncoding.DecodeString(k.N)
			e, ee := base64.RawURLEncoding.DecodeString(k.E)
			if ne != nil || ee != nil || len(e) == 0 || len(e) > 4 || len(n) < 256 || key != nil {
				return nil, errors.New("неверный или неоднозначный ключ OIDC")
			}
			exponent := new(big.Int).SetBytes(e).Int64()
			if exponent < 3 || exponent%2 == 0 {
				return nil, ErrBrokerFailed
			}
			key = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent)}
			if key.N.BitLen() < 2048 {
				return nil, ErrBrokerFailed
			}
		}
		if key == nil {
			return nil, ErrBrokerFailed
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(p.Issuer), jwt.WithAudience(p.ClientID), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(30*time.Second))
	if err != nil || !token.Valid || claims.Subject == "" || claims.IssuedAt == nil || !claims.ExpiresAt.After(claims.IssuedAt.Time) || len(claims.Audience) != 1 || (claims.AuthorizedParty != "" && claims.AuthorizedParty != p.ClientID) {
		return "", ErrBrokerFailed
	}
	nonce := sha256.Sum256([]byte(claims.Nonce))
	if claims.Nonce == "" || subtle.ConstantTimeCompare(nonce[:], nonceHash) != 1 {
		return "", ErrBrokerFailed
	}
	return claims.Subject, nil
}
