package app

import (
	"context"
	"fmt"
	"github.com/chitushka/sso/internal/delivery"
	"github.com/chitushka/sso/internal/fido"
	"log/slog"
	"net/http"
	"time"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/broker"
	"github.com/chitushka/sso/internal/config"
	"github.com/chitushka/sso/internal/dbmigrate"
	"github.com/chitushka/sso/internal/health"
	"github.com/chitushka/sso/internal/ldap"
	"github.com/chitushka/sso/internal/mailer"
	"github.com/chitushka/sso/internal/middleware"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/oidc"
	"github.com/chitushka/sso/internal/rbac"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/users"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	Metrics http.Handler
	pool    *pgxpool.Pool
	router  http.Handler
}

func New(ctx context.Context, cfg config.Config, logger *slog.Logger, version string) (*App, error) {
	if cfg.Database.MigrateOnStart {
		if err := dbmigrate.Up(cfg.Database.URL); err != nil {
			return nil, err
		}
		logger.Info("database migrations applied")
	}
	pc, err := pgxpool.ParseConfig(cfg.Database.URL)
	if err != nil {
		return nil, err
	}
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	for k, v := range map[string]string{"statement_timeout": "5s", "lock_timeout": "2s", "idle_in_transaction_session_timeout": "10s"} {
		if _, ok := pc.ConnConfig.RuntimeParams[k]; !ok {
			pc.ConnConfig.RuntimeParams[k] = v
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := dbmigrate.CheckSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("verify database schema: %w", err)
	}
	userRepo := users.NewPostgresRepository(pool)
	sessionRepo := auth.NewPostgresSessionRepository(pool)
	auditRepo := audit.NewPostgresRepository(pool)
	rbacRepo := rbac.NewPostgresRepository(pool)
	rbacSvc := rbac.NewService(rbacRepo, auditRepo)
	passwords := auth.NewArgon2idHasher()
	encryptor := secrets.NewAESGCM(cfg.Security.EncryptionKey)
	if err := secrets.EnsureDatabaseKey(ctx, pool, encryptor); err != nil {
		pool.Close()
		return nil, fmt.Errorf("verify database encryption key: %w", err)
	}
	oidcKeys := oidc.NewPostgresKeyStore(pool, encryptor)
	oidcSvc := oidc.NewService(cfg.OIDC.Issuer, oidcKeys).WithAccessTokenTTL(cfg.Token.AccessTTL)
	if err := oidcSvc.EnsureActiveKey(ctx); err != nil {
		return nil, err
	}
	oidcSvc.StartRotation(ctx, logger)
	tokens := oidcSvc
	ldapRepo := ldap.NewPostgresRepository(pool, encryptor)
	ldapClient := ldap.NewClient().WithTLSRequired(cfg.IsProduction())
	ldapSvc := ldap.NewService(ldapRepo, ldapClient, auditRepo).WithTLSRequired(cfg.IsProduction())
	ldapAuth := ldap.NewAuthenticator(ldapRepo, ldapClient, userRepo, auditRepo, rbacRepo)
	smtp := mailer.New(mailer.Config{Host: cfg.SMTP.Host, Port: cfg.SMTP.Port, Username: cfg.SMTP.Username, Password: cfg.SMTP.Password, From: cfg.SMTP.From, StartTLS: cfg.SMTP.StartTLS}, logger)
	tokenRepo := account.NewPostgresTokenRepository(pool)
	recoveryRepo := account.NewPostgresRecoveryCodeRepository(pool)
	mail := &delivery.Worker{Pool: pool, Mail: smtp, Logout: oidcSvc, Issuer: cfg.OIDC.Issuer}
	settingsLimiter := middleware.NewPostgresTokenBucketLimiter(pool, account.MFASettingsRate, account.MFASettingsBurst)
	accountSvc := account.NewService(userRepo, tokenRepo, recoveryRepo, passwords, encryptor, mail, auditRepo, cfg.OIDC.Issuer,
		settingsLimiter)
	authSvc, err := auth.NewService(userRepo, sessionRepo, auditRepo, passwords, cfg.Token.SessionTTL, auth.LoginSecurity{MFA: accountSvc, Pending: sessionRepo,
		PasswordLimiter: middleware.NewPostgresTokenBucketLimiter(pool, auth.PasswordLoginRate, auth.PasswordLoginBurst),
		MFALimiter:      middleware.NewPostgresTokenBucketLimiter(pool, auth.MFALoginRate, auth.MFALoginBurst)})
	if err != nil {
		pool.Close()
		return nil, err
	}
	keys, err := fido.New(cfg.OIDC.Issuer, fido.NewPostgres(pool), sessionRepo)
	if err != nil {
		pool.Close()
		return nil, err
	}
	authSvc.WithKeys(keys)
	authSvc.WithLDAP(ldapAuth)
	userSvc := users.NewService(userRepo, userRepo, passwords, auditRepo).WithEmailActivation(mail, cfg.OIDC.Issuer)
	oauthRepo := oauth.NewPostgresRepository(pool, passwords)
	oauthSvc := oauth.NewService(oauthRepo, userRepo, sessionRepo, tokens, auditRepo, passwords).WithTokenVerifier(tokens).WithRefreshTTL(cfg.Token.RefreshTTL)
	oauthSvc.WithIDTokenIssuer(oidcSvc).WithIDTokenVerifier(oidcSvc)
	localRateLimiter := middleware.NewTokenBucketLimiter(30, 10)
	sharedRateLimiter := middleware.NewPostgresTokenBucketLimiter(pool, 30, 10)
	clients := map[string]middleware.RateLimiter{}
	for op, rate := range map[string]int{"token": 600, "introspect": 1800, "revoke": 300} {
		clients[op] = middleware.NewPostgresTokenBucketLimiter(pool, rate, rate/10)
	}
	oauthSvc.WithClientLimit(func(ctx context.Context, op, key string) (bool, error) {
		return clients[op].Allow(ctx, "oauth:"+op+":"+key)
	})
	metrics := middleware.NewMetrics().WithRateLimiter(localRateLimiter).WithLoginLimiter(authSvc)
	metrics.WithRuntime(runtimeMetrics(pool))
	metrics.WithStorageSizes(auditRepo.StorageSizes)
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			timeout := 25 * time.Second
			if r.URL.Path == "/health/ready" {
				timeout = 2 * time.Second
			}
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	r.Use(middleware.RealIP(cfg.HTTPSecurity.TrustedProxies))
	r.Use(middleware.AuditContext)
	r.Use(metrics.Handler)
	r.Use(middleware.Recoverer(logger))
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.Logger(logger))
	r.Use(cors.Handler(cors.Options{AllowedOrigins: cfg.CORS.AllowedOrigins, AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}, AllowedHeaders: []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"}, AllowCredentials: true, MaxAge: 300}))
	r.Use(middleware.BodyLimit(1 << 20)) // 1 MiB cap on request bodies
	for _, policy := range []struct {
		rate, burst int
		paths       []string
	}{
		{600, 100, []string{"/api/v1/auth/login", "/api/v1/auth/mfa/verify", "/api/v1/auth/key/begin", "/api/v1/auth/key/finish"}},
		{1200, 120, []string{"/oauth2/token"}},
		{3600, 240, []string{"/oauth2/introspect"}},
		{600, 100, []string{"/oauth2/revoke"}},
	} {
		r.Use(middleware.RateLimit(middleware.NewLayeredRateLimiter(middleware.NewTokenBucketLimiter(policy.rate, policy.burst), middleware.NewPostgresTokenBucketLimiter(pool, policy.rate, policy.burst)), policy.paths...))
	}
	r.Use(middleware.RateLimit(middleware.NewLayeredRateLimiter(localRateLimiter, sharedRateLimiter),
		"/api/v1/auth/password/forgot",
		"/api/v1/auth/password/reset",
		"/api/v1/auth/email/verify",
		"/api/v1/auth/email/resend"))
	health.RegisterRoutes(r, pool, version)
	require := func(resource, action string) func(http.Handler) http.Handler {
		return rbac.RequirePermission(rbacRepo, resource, action)
	}
	// Browser-сессии проверяются непосредственно в PostgreSQL на каждом запросе.
	protected := auth.ProtectedAuth(sessionRepo, userRepo)
	r.With(protected, require("metrics", "read")).Get("/metrics", metrics.Expose)
	auth.RegisterRoutes(r, authSvc, userRepo, sessionRepo, protected)
	rbac.RegisterDirectory(r, rbacRepo, protected, require)
	rbac.RegisterSessionPermissions(r, rbacRepo, protected)
	users.RegisterRoutes(r, userSvc, protected, require)
	ldap.RegisterRoutes(r, ldapSvc, protected, require)
	oauth.RegisterRoutes(r, oauthSvc, protected, require)
	rbac.RegisterRoutes(r, rbacSvc, protected, rbacRepo)
	audit.RegisterRoutes(r, auditRepo, protected, require)
	fido.RegisterRoutes(r, keys, authSvc, settingsLimiter, protected)
	account.RegisterRoutes(r, accountSvc, authSvc, protected)
	brokerRepo := broker.NewPostgresRepository(pool, encryptor)
	brokerSvc := broker.NewService(brokerRepo, authSvc, auditRepo, cfg.OIDC.Issuer)
	broker.RegisterRoutes(r, brokerSvc, protected, require)
	startCleanup(ctx, pool, logger)
	go mail.Run(ctx, logger)
	go ldap.RunSync(ctx, logger, ldapRepo, ldapClient)
	registerSPA(r, logger)
	oidc.RegisterRoutes(r, oidcSvc, userRepo, oauthRepo)
	return &App{pool: pool, router: r, Metrics: http.HandlerFunc(metrics.Expose)}, nil
}
func (a *App) Router() http.Handler { return a.router }
func (a *App) Close() {
	if a.pool != nil {
		a.pool.Close()
	}
}
