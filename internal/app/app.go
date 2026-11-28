package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/bootstrap"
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
	pool   *pgxpool.Pool
	router http.Handler
}

func New(ctx context.Context, cfg config.Config, logger *slog.Logger, version string) (*App, error) {
	if cfg.Database.MigrateOnStart {
		if err := dbmigrate.Up(cfg.Database.URL); err != nil {
			return nil, err
		}
		logger.Info("database migrations applied")
	}
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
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
	// Кэш с коротким TTL уменьшает число проверок отзыва в БД для BearerAuth.
	// Блокировка и выход на всех устройствах явно сбрасывают его для немедленного эффекта.
	accessCache := auth.NewCachedTokenChecker(userRepo, auth.AccessCacheTTL)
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
	ldapAuth := ldap.NewAuthenticator(ldapRepo, ldapClient, userRepo, auditRepo).WithGroupSync(rbacRepo)
	loginAttempts := auth.NewPostgresLoginAttemptRepository(pool)
	mail := mailer.New(mailer.Config{Host: cfg.SMTP.Host, Port: cfg.SMTP.Port, Username: cfg.SMTP.Username, Password: cfg.SMTP.Password, From: cfg.SMTP.From, StartTLS: cfg.SMTP.StartTLS}, logger)
	tokenRepo := account.NewPostgresTokenRepository(pool)
	recoveryRepo := account.NewPostgresRecoveryCodeRepository(pool)
	accountSvc := account.NewService(userRepo, tokenRepo, recoveryRepo, passwords, encryptor, mail, auditRepo, cfg.OIDC.Issuer)
	authSvc := auth.NewService(userRepo, sessionRepo, auditRepo, passwords, tokens, cfg.Token.SessionTTL).
		WithLDAP(ldapAuth).WithLockout(loginAttempts).WithMFA(accountSvc, sessionRepo).
		WithLoginLimiters(
			middleware.NewPostgresTokenBucketLimiter(pool, auth.PasswordLoginRate, auth.PasswordLoginBurst),
			middleware.NewPostgresTokenBucketLimiter(pool, auth.MFALoginRate, auth.MFALoginBurst))
	userSvc := users.NewService(userRepo, userRepo, passwords, auditRepo).WithTokenCache(accessCache).WithEmailActivation(mail, cfg.OIDC.Issuer)
	bootstrapSvc := bootstrap.NewService(bootstrap.NewPostgresRepository(pool), passwords, auditRepo)
	oauthRepo := oauth.NewPostgresRepository(pool, passwords)
	oauthSvc := oauth.NewService(oauthRepo, userRepo, sessionRepo, tokens, auditRepo, passwords).WithTokenVerifier(tokens).WithRefreshTTL(cfg.Token.RefreshTTL)
	accountSvc.WithTokenCache(accessCache)
	oauthSvc.WithIDTokenIssuer(oidcSvc).WithIDTokenVerifier(oidcSvc).WithBackchannel(oidcSvc)
	localRateLimiter := middleware.NewTokenBucketLimiter(30, 10)
	sharedRateLimiter := middleware.NewPostgresTokenBucketLimiter(pool, 30, 10)
	metrics := middleware.NewMetrics().WithRateLimiter(localRateLimiter).WithLoginLimiter(authSvc)
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP(cfg.HTTPSecurity.TrustedProxies))
	r.Use(metrics.Handler)
	r.Use(middleware.Recoverer(logger))
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.Logger(logger))
	r.Use(cors.Handler(cors.Options{AllowedOrigins: cfg.CORS.AllowedOrigins, AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}, AllowedHeaders: []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"}, AllowCredentials: true, MaxAge: 300}))
	r.Use(middleware.BodyLimit(1 << 20)) // 1 MiB cap on request bodies
	r.Use(middleware.RateLimit(middleware.NewLayeredRateLimiter(localRateLimiter, sharedRateLimiter),
		"/api/v1/auth/login",
		"/api/v1/auth/mfa/verify",
		"/api/v1/auth/password/forgot",
		"/api/v1/auth/password/reset",
		"/api/v1/auth/email/verify",
		"/api/v1/auth/email/resend",
		"/oauth2/token",
		"/oauth2/revoke",
		"/oauth2/introspect",
		"/api/v1/bootstrap"))
	health.RegisterRoutes(r, pool, version)
	require := func(resource, action string) func(http.Handler) http.Handler {
		return rbac.RequirePermission(rbacRepo, resource, action)
	}
	// Все защищённые маршруты используют единый Bearer middleware и общий кэш
	// состояния доступа, поэтому блокировка и выход применяются согласованно.
	bearer := auth.ProtectedAuth(tokens, sessionRepo, userRepo, accessCache)
	r.With(bearer, require("metrics", "read")).Get("/metrics", metrics.Expose)
	bootstrap.RegisterRoutes(r, bootstrapSvc)
	auth.RegisterRoutes(r, authSvc, userRepo, sessionRepo, bearer, accessCache)
	users.RegisterRoutes(r, userSvc, bearer, require)
	ldap.RegisterRoutes(r, ldapSvc, bearer, require)
	oauth.RegisterRoutes(r, oauthSvc, bearer, require)
	rbac.RegisterRoutes(r, rbacSvc, bearer, rbacRepo)
	audit.RegisterRoutes(r, auditRepo, bearer, require)
	account.RegisterRoutes(r, accountSvc, authSvc, bearer)
	brokerRepo := broker.NewPostgresRepository(pool, encryptor)
	brokerSvc := broker.NewService(brokerRepo, authSvc, auditRepo, cfg.OIDC.Issuer)
	broker.RegisterRoutes(r, brokerSvc, bearer, require)
	startCleanup(ctx, pool, logger)
	registerSPA(r, logger)
	oidc.RegisterRoutes(r, oidcSvc, userRepo, bearer)
	return &App{pool: pool, router: r}, nil
}
func (a *App) Router() http.Handler { return a.router }
func (a *App) Close() {
	if a.pool != nil {
		a.pool.Close()
	}
}
