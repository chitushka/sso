//go:build integration

package integration

import (
	"context"
	"fmt"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestP0PoolRecovery(t *testing.T) {
	cfg, err := pgxpool.ParseConfig(testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	conn, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	err = pool.Ping(ctx)
	cancel()
	conn.Release()
	if err == nil {
		t.Fatal("Нет отмены ожидания пула")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
	_, err = pool.Exec(ctx, "SELECT pg_sleep(2)")
	cancel()
	if err == nil {
		t.Fatal("Нет отмены долгого запроса")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}
func sharedGateway(t *testing.T) {
	f := newLoginFixture(t, false)
	payload, err := f.hasher.Hash(t.Context(), loginPassword)
	if err != nil {
		t.Fatal(err)
	}
	var requests []*http.Request
	for range 16 {
		name := uuid.NewString()
		if _, err := f.users.Create(t.Context(), users.User{Username: name, Email: name + "@example.org", PasswordHash: &payload, Status: users.StatusActive, Source: users.SourceLocal}); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, name, loginPassword)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		requests = append(requests, req)
	}
	for range 4 {
		g := newOAuthFixture(t, false)
		in := g.source(t, "refresh_token")
		data := url.Values{"client_id": {in.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {in.RefreshToken}}
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/oauth2/token", strings.NewReader(data.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		requests = append(requests, req)
	}
	results := make(chan int, len(requests))
	started := time.Now()
	for _, req := range requests {
		go func() {
			resp, err := client.Do(req)
			if err != nil {
				results <- 0
				return
			}
			_ = resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	counts := map[int]int{}
	for range requests {
		counts[<-results]++
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	t.Logf("Общий IP, ответы %v, время %s, куча после запросов %d МиБ", counts, time.Since(started), stats.HeapAlloc>>20)
	if counts[200] < 4 || counts[200]+counts[503] != len(requests) {
		t.Fatal(counts)
	}
	resp, err := client.Get(server.URL + "/health/ready")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if f.login(t).SessionToken == "" {
		t.Fatal("Вход не восстановился")
	}
}
