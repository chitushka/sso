package config

import (
	"testing"
	"time"
)

func TestAuditRetention(t *testing.T) {
	t.Setenv("SSO_ENV", "local")
	t.Setenv("SSO_DATABASE_URL", "postgres://localhost/sso_test")
	t.Setenv("SSO_ENCRYPTION_KEY", "integration-only-test-key-long-enough")
	for _, tc := range []struct {
		db, archive         string
		wantDB, wantArchive int
	}{
		{"", "", 3, 5}, {"2", "7", 2, 7}, {"0", "7", 0, 0}, {"1", "-1", 0, 0}, {"1", "abc", 0, 0},
	} {
		t.Setenv("SSO_AUDIT_DB_YEARS", tc.db)
		t.Setenv("SSO_AUDIT_ARCHIVE_YEARS", tc.archive)
		cfg, err := Load()
		if tc.wantDB == 0 {
			if err == nil {
				t.Fatal("Принят неверный срок хранения")
			}
			continue
		}
		if err != nil || cfg.AuditDBYears != tc.wantDB || cfg.AuditArchiveYears != tc.wantArchive {
			t.Fatal(tc, err)
		}
	}
}

func validProductionConfig() Config {
	return Config{
		Env:      "production",
		Database: DatabaseConfig{URL: "postgres://sso@db/sso?sslmode=require"},
		Security: SecurityConfig{
			EncryptionKey: "encryption-key-that-is-at-least-32",
		},
		Token: TokenConfig{AccessTTL: 15 * time.Minute, SessionTTL: 24 * time.Hour, RefreshTTL: 24 * time.Hour},
		CORS:  CORSConfig{AllowedOrigins: []string{"https://sso.example.com"}},
		OIDC:  OIDCConfig{Issuer: "https://sso.example.com"},
		SMTP:  SMTPConfig{Host: "smtp.example.com", Port: 587, From: "sso@example.com", StartTLS: true},
	}
}

func TestProductionConfigIsAccepted(t *testing.T) {
	if err := validProductionConfig().Validate(); err != nil {
		t.Fatalf("valid production config: %v", err)
	}
}

func TestProductionConfigFailsClosed(t *testing.T) {
	tests := map[string]func(*Config){
		"http issuer":          func(c *Config) { c.OIDC.Issuer = "http://sso.example.com" },
		"database without tls": func(c *Config) { c.Database.URL = "postgres://sso@db/sso?sslmode=disable" },
		"database tls omitted": func(c *Config) { c.Database.URL = "postgres://sso@db/sso" },
		"database tls prefer":  func(c *Config) { c.Database.URL = "postgres://sso@db/sso?sslmode=prefer" },
		"placeholder secret":   func(c *Config) { c.Security.EncryptionKey = "change-me-please-change-me-please" },
		"missing smtp":         func(c *Config) { c.SMTP = SMTPConfig{Port: 587, StartTLS: true} },
		"smtp without tls":     func(c *Config) { c.SMTP.StartTLS = false },
		"invalid proxy":        func(c *Config) { c.HTTPSecurity.TrustedProxies = []string{"not-an-ip"} },
		"credential without tls": func(c *Config) {
			c.SMTP.Username = "user"
			c.SMTP.Password = "secret"
			c.SMTP.StartTLS = false
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := validProductionConfig()
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
