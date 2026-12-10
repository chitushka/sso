//go:build integration

package integration

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/chitushka/sso/internal/app"
	"github.com/chitushka/sso/internal/config"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func assertFreshInstallation(t *testing.T, pool *pgxpool.Pool, databaseURL string) {
	t.Helper()
	ctx := context.Background()
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM users)+(SELECT count(*) FROM user_roles)+
		(SELECT count(*) FROM oidc_signing_keys)+(SELECT count(*) FROM refresh_tokens)+
		(SELECT count(*) FROM oauth_authorization_codes)+(SELECT count(*) FROM mfa_login_challenges)`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("начальная схема создала пользователей или выдала учётные данные")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM roles WHERE code IN ('admin','user')`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("встроенные роли не созданы: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM permissions p WHERE NOT EXISTS(
		SELECT 1 FROM role_permissions rp JOIN roles r ON r.id=rp.role_id WHERE rp.permission_id=p.id AND r.code='admin')`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("администратору назначены не все разрешения: %v", err)
	}
	assertUsernameUniqueness(t, pool)

	// До начала работы приложения не принимается другая версия схемы.
	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET version=2`); err != nil {
		t.Fatal(err)
	}
	a, err := app.New(ctx, config.Config{Database: config.DatabaseConfig{URL: databaseURL}}, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if a != nil {
		a.Close()
		t.Fatal("приложение запустилось с другой версией схемы")
	}
	if err == nil || !strings.Contains(err.Error(), "verify database schema") {
		t.Fatalf("неподходящая схема не отклонена при запуске: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET version=1`); err != nil {
		t.Fatal(err)
	}

	key := secrets.NewAESGCM(testEncryptionKey)
	if err := secrets.EnsureDatabaseKey(ctx, pool, key); err != nil {
		t.Fatalf("первичная инициализация ключа: %v", err)
	}
	if err := secrets.EnsureDatabaseKey(ctx, pool, key); err != nil {
		t.Fatalf("повторная проверка текущего ключа: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM encryption_key_metadata`); err != nil {
		t.Fatal(err)
	}
	secret, err := key.Encrypt("Проверка обязательной записи ключа")
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct{ table, insert string }{
		{"ldap_providers", `INSERT INTO ldap_providers(id,name,host,bind_dn,bind_password,base_dn) VALUES($1,'Проверка ключа','ldap.example','cn=reader',$2,'dc=example')`},
		{"oidc_signing_keys", `INSERT INTO oidc_signing_keys(id,kid,alg,private_key_pem,public_key_pem,status) VALUES($1,'test-key','RS256',$2,'test-public-key','active')`},
		{"identity_providers", `INSERT INTO identity_providers(id,code,name,client_id,client_secret) VALUES($1,'key-test','Проверка ключа','test-client',$2)`},
		{"users", `INSERT INTO users(id,username,email,mfa_secret) VALUES($1,'key-test','key-test@example.test',$2)`},
	} {
		id := uuid.New()
		if _, err := pool.Exec(ctx, fixture.insert, id, secret); err != nil {
			t.Fatal(err)
		}
		if err := secrets.EnsureDatabaseKey(ctx, pool, key); err == nil {
			t.Fatalf("%s: существующие секреты приняты без записи ключа", fixture.table)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM encryption_key_metadata`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s: отсутствие записи ключа автоматически исправлено: %v", fixture.table, err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM `+fixture.table+` WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := secrets.RotateDatabaseKey(ctx, pool, key, secrets.NewAESGCM("another-test-key")); err == nil {
		t.Fatal("ротация создала отсутствующую запись ключа")
	}
}

func assertUsernameUniqueness(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='public'
		AND tablename='users' AND indexdef LIKE 'CREATE UNIQUE INDEX%'
		AND indexdef LIKE '%username%'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("ожидался единственный уникальный индекс логина: %d, %v", count, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema='public' AND table_name='ldap_providers' AND column_name='display_name_attribute'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("начальная схема содержит удалённую настройку LDAP: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for i, username := range []string{"CaseSensitive", " casesensitive", "casesensitive "} {
		if _, err := tx.Exec(ctx, `INSERT INTO users(username,email) VALUES($1,$2)`, username, username+"@example.test"); err != nil {
			t.Fatalf("пробелы в логине должны оставаться значимыми (%d): %v", i, err)
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO users(username,email) VALUES('casesensitive','duplicate@example.test')`)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" || pe.ConstraintName != "idx_users_normalized_username" {
		t.Fatalf("дубликат логина в другом регистре не отклонён нужным индексом: %v", err)
	}
}
