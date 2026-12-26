package serverapp

import (
	"context"
	"net/http"
	"time"

	"noteshare/internal/api"
	"noteshare/internal/auth"
	"noteshare/internal/share"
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
	DataDir              string
	AuthPepper           string
	JWTSecret            string
	JWTTTL               time.Duration
	Argon2               *Argon2Config      // nil uses the default (64 MiB, t=2, p=4)
	LoginMaxAttempts     int                // <= 0 defaults to 5
	LoginRateWindow      time.Duration      // <= 0 defaults to 1 minute
	RegisterMaxPerMinute int                // registrations per client IP per minute; <= 0 defaults to 10
	ShareRegistrar       api.ShareRegistrar // optional override; nil uses default internal/share service
	ShareHMACSecret      string             // optional; derived from JWTSecret when empty
	ShareCleanupInterval time.Duration      // > 0 starts background cleanup goroutine
	CORSAllowedOrigins   []string           // optional allowlist of cross-origin frontend URLs (e.g. GitHub Pages)
	TrustedProxies       []string           // optional trusted reverse-proxy IPs/CIDRs (e.g. 127.0.0.1 for cloudflared)
	WebDir               string             // optional path to static Web UI directory containing index.html
}

// ParseCORSOrigins splits a comma-separated CORS_ALLOWED_ORIGINS value into normalized origins.
func ParseCORSOrigins(raw string) []string {
	return api.ParseCORSOrigins(raw)
}

// ParseTrustedProxies splits a comma-separated TRUSTED_PROXIES value into IP/CIDR strings.
func ParseTrustedProxies(raw string) []string {
	return api.ParseTrustedProxies(raw)
}

// App bundles initialized storage, authentication service, and HTTP handler.
type App struct {
	store         storage.Store
	authSvc       *auth.Service
	tokens        *auth.TokenManager
	limiter       *auth.LoginRateLimiter
	shareSvc      *share.Service
	server        *api.Server
	cleanupCancel context.CancelFunc
	cleanupDone   <-chan struct{}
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
	registerMax := cfg.RegisterMaxPerMinute
	if registerMax <= 0 {
		registerMax = 10
	}
	authSvc.SetRegisterLimiter(auth.NewLoginRateLimiter(registerMax, time.Minute))

	var shareSvc *share.Service
	shareReg := cfg.ShareRegistrar
	if shareReg == nil {
		secret := []byte(cfg.ShareHMACSecret)
		if len(secret) == 0 {
			secret = share.DeriveSecret(cfg.JWTSecret)
		}
		shareSvc, err = share.NewService(secret)
		if err != nil {
			_ = store.Close()
			return nil, err
		}
		shareReg = shareSvc
	}

	var webUI *api.WebUI
	if cfg.WebDir != "" {
		webUI, err = api.NewWebUI(cfg.WebDir)
		if err != nil {
			_ = store.Close()
			return nil, err
		}
		if shareSvc != nil {
			shareSvc.SetWebSharePage(webUI.ServeIndex("/"))
		}
	}

	srv := api.NewServerWithOptions(store, authSvc, shareReg, api.ServerOptions{
		CORSAllowedOrigins: cfg.CORSAllowedOrigins,
		TrustedProxies:     cfg.TrustedProxies,
		WebUI:              webUI,
	})

	var cleanupCancel context.CancelFunc
	var cleanupDone <-chan struct{}
	if shareSvc != nil && cfg.ShareCleanupInterval > 0 {
		var ctx context.Context
		ctx, cleanupCancel = context.WithCancel(context.Background())
		cleanupDone = shareSvc.StartCleanup(ctx, store, cfg.ShareCleanupInterval)
	}

	return &App{
		store:         store,
		authSvc:       authSvc,
		tokens:        tokens,
		limiter:       limiter,
		shareSvc:      shareSvc,
		server:        srv,
		cleanupCancel: cleanupCancel,
		cleanupDone:   cleanupDone,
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

// SetShareClock overrides the temporary share URL expiration clock (for deterministic tests).
func (a *App) SetShareClock(fn func() time.Time) {
	if a.shareSvc != nil {
		a.shareSvc.SetClock(fn)
	}
}

// HasShare reports whether a share record with shareID currently exists in storage.
func (a *App) HasShare(shareID string) bool {
	if a.store == nil {
		return false
	}
	_, err := a.store.GetShare(shareID)
	return err == nil
}

// Close stops background cleanup and releases storage resources.
func (a *App) Close() error {
	if a.cleanupCancel != nil {
		a.cleanupCancel()
		if a.cleanupDone != nil {
			<-a.cleanupDone
		}
	}
	if a.store != nil {
		return a.store.Close()
	}
	return nil
}
