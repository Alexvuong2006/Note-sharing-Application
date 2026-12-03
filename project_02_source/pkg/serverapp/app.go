package serverapp

import (
	"net/http"
	"time"

	"noteshare/internal/api"
	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

// JWTIssuer is the expected "iss" claim for server-issued JWTs.
const JWTIssuer = auth.JWTIssuer

// Argon2Config exposes Argon2id cost settings for callers outside internal/.
type Argon2Config struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// Config configures an instance of the Note-Sharing server application.
type Config struct {
	DataDir          string
	AuthPepper       string
	JWTSecret        string
	JWTTTL           time.Duration
	Argon2           *Argon2Config      // nil uses OWASP default (64 MiB, t=2, p=4)
	LoginMaxAttempts int                // <= 0 defaults to 5
	LoginRateWindow  time.Duration      // <= 0 defaults to 1 minute
	ShareRegistrar   api.ShareRegistrar // optional plug-in for internal/share
}

// App bundles initialized storage, authentication service, and HTTP handler.
type App struct {
	store   storage.Store
	authSvc *auth.Service
	tokens  *auth.TokenManager
	limiter *auth.LoginRateLimiter
	server  *api.Server
}

// New initializes all core server components from cfg.
func New(cfg Config) (*App, error) {
	store, err := storage.NewFileStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	params := auth.DefaultArgon2Params()
	if cfg.Argon2 != nil {
		params = auth.Argon2Params{
			Memory:      cfg.Argon2.Memory,
			Iterations:  cfg.Argon2.Iterations,
			Parallelism: cfg.Argon2.Parallelism,
			SaltLength:  cfg.Argon2.SaltLength,
			KeyLength:   cfg.Argon2.KeyLength,
		}
	}

	hasher, err := auth.NewPasswordHasher(cfg.AuthPepper, params)
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	ttl := cfg.JWTTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	tokens, err := auth.NewTokenManager(cfg.JWTSecret, ttl)
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	limiter := auth.NewLoginRateLimiter(cfg.LoginMaxAttempts, cfg.LoginRateWindow)
	authSvc := auth.NewService(store, hasher, tokens, limiter)
	srv := api.NewServer(store, authSvc, cfg.ShareRegistrar)

	return &App{
		store:   store,
		authSvc: authSvc,
		tokens:  tokens,
		limiter: limiter,
		server:  srv,
	}, nil
}

// Handler returns the root http.Handler suitable for http.Server or httptest.NewServer.
func (a *App) Handler() http.Handler {
	return a.server.Handler()
}

// SetTokenClock overrides the JWT validation clock (for deterministic expiration tests).
func (a *App) SetTokenClock(fn func() time.Time) {
	a.tokens.SetClock(fn)
}

// SetRateLimiterClock overrides the login rate limiter clock (for deterministic tests).
func (a *App) SetRateLimiterClock(fn func() time.Time) {
	a.limiter.SetClock(fn)
}

// Close releases storage resources.
func (a *App) Close() error {
	if a.store != nil {
		return a.store.Close()
	}
	return nil
}
