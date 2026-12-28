//go:build integration

package ldap

import (
	"github.com/chitushka/sso/internal/secrets"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"testing"
)

func TestLDAPSyncTransaction(t *testing.T) {
	url := os.Getenv("SSO_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("Требуется отдельная тестовая БД")
	}
	ctx := t.Context()
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	// Тест использует только временные таблицы в одном соединении.
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	run := func(sql string, args ...any) {
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(`CREATE TEMP TABLE users(id uuid,ldap_provider_id uuid,source text,ldap_object_id text,ldap_dn text,status text,created_at timestamptz DEFAULT now(),updated_at timestamptz DEFAULT now(),ldap_checked_at timestamptz,ldap_synced_at timestamptz);
 CREATE TEMP TABLE ldap_providers(id uuid,enabled boolean,updated_at timestamptz DEFAULT now());
 CREATE TEMP TABLE ldap_group_mappings(provider_id uuid,group_id uuid,ldap_group text);
 CREATE TEMP TABLE user_groups(user_id uuid,group_id uuid,source text,PRIMARY KEY(user_id,group_id))`)
	id := uuid.New()
	p := Provider{ID: uuid.New()}
	run("INSERT INTO pg_temp.ldap_providers(id,enabled) VALUES($1,true)", p.ID)
	if err := pool.QueryRow(ctx, "SELECT updated_at FROM pg_temp.ldap_providers").Scan(&p.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	run("INSERT INTO pg_temp.users(id,ldap_provider_id,source,ldap_object_id,status) VALUES($1,$2,'ldap','obj','active')", id, p.ID)
	run("INSERT INTO pg_temp.user_groups VALUES($1,gen_random_uuid(),'manual'),($1,gen_random_uuid(),'ldap')", id)
	repo := NewPostgresRepository(pool, secrets.NewAESGCM(uuid.NewString()))
	check := func(s snapshot, want string, groups int) {
		batch, err := repo.pending(ctx, p)
		if err != nil || len(batch) != 1 {
			t.Fatalf("Пакет %v %v", batch, err)
		}
		if err := repo.apply(ctx, p, batch[0], s); err != nil {
			t.Fatal(err)
		}
		var status string
		var n int
		if err := pool.QueryRow(ctx, "SELECT status,(SELECT count(*) FROM pg_temp.user_groups) FROM pg_temp.users").Scan(&status, &n); err != nil || status != want || n != groups {
			t.Fatal(status, n, err)
		}
		run("UPDATE pg_temp.users SET ldap_checked_at=NULL")
	}
	check(snapshot{}, "active", 2)
	check(snapshot{key: "obj", dn: "cn=new"}, "active", 1)
	check(snapshot{key: "obj", blocked: true}, "blocked", 1)
}
