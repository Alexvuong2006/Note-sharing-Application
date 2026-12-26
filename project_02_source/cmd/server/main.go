package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"noteshare/pkg/serverapp"
)

func main() {
	addr := envOrDefault("SERVER_ADDR", "127.0.0.1:8080")
	dataDir := envOrDefault("DATA_DIR", "./data")
	pepper := strings.TrimSpace(os.Getenv("AUTH_PEPPER"))
	jwtSecret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	jwtTTLStr := envOrDefault("JWT_TTL", "1h")
	tlsCert := strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	tlsKey := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
	corsOrigins := serverapp.ParseCORSOrigins(os.Getenv("CORS_ALLOWED_ORIGINS"))
	trustedProxies := serverapp.ParseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	webDir := resolveWebDir(strings.TrimSpace(os.Getenv("WEB_DIR")))

	if pepper == "" {
		log.Fatal("missing required environment variable AUTH_PEPPER (>= 16 chars)")
	}
	if jwtSecret == "" {
		log.Fatal("missing required environment variable JWT_SECRET (>= 32 chars)")
	}
	for name, value := range map[string]string{
		"AUTH_PEPPER":       pepper,
		"JWT_SECRET":        jwtSecret,
		"SHARE_HMAC_SECRET": strings.TrimSpace(os.Getenv("SHARE_HMAC_SECRET")),
	} {
		if strings.HasPrefix(strings.ToLower(value), "change-me") {
			log.Fatalf("%s still has the sample value from .env.example; set a random secret", name)
		}
	}
	if (tlsCert != "") != (tlsKey != "") {
		log.Fatal("both TLS_CERT_FILE and TLS_KEY_FILE must be set together to enable TLS")
	}

	jwtTTL, err := time.ParseDuration(jwtTTLStr)
	if err != nil || jwtTTL <= 0 {
		log.Fatalf("invalid JWT_TTL %q: must be a positive Go duration (e.g. 1h, 30m)", jwtTTLStr)
	}

	if webDir != "" {
		if err := ensureWebWasm(webDir); err != nil {
			log.Printf("warning: could not auto-prepare WebAssembly bundle (%v); prebuild with GOOS=js GOARCH=wasm go build -o web/wasm/noteshare_crypto.wasm ./cmd/wasm", err)
		}
	}

	app, err := serverapp.New(serverapp.Config{
		DataDir:              dataDir,
		AuthPepper:           pepper,
		JWTSecret:            jwtSecret,
		JWTTTL:               jwtTTL,
		ShareHMACSecret:      strings.TrimSpace(os.Getenv("SHARE_HMAC_SECRET")),
		ShareCleanupInterval: time.Minute,
		CORSAllowedOrigins:   corsOrigins,
		TrustedProxies:       trustedProxies,
		WebDir:               webDir,
	})
	if err != nil {
		log.Fatalf("failed to initialize server: %v", err)
	}
	if webDir != "" {
		log.Printf("Web UI enabled from %s", webDir)
	}
	if len(corsOrigins) > 0 {
		log.Printf("CORS enabled for origins: %s", strings.Join(corsOrigins, ", "))
	}
	if len(trustedProxies) > 0 {
		log.Printf("Trusted reverse proxies enabled: %s", strings.Join(trustedProxies, ", "))
	}
	defer func() {
		if err := app.Close(); err != nil {
			log.Printf("error closing storage: %v", err)
		}
	}()

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		var serveErr error
		if tlsCert != "" && tlsKey != "" {
			log.Printf("Note-Sharing server listening with TLS on https://%s (data=%s)", addr, dataDir)
			serveErr = httpServer.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			log.Printf("Note-Sharing server listening on http://%s (data=%s)", addr, dataDir)
			if !isLoopbackAddr(addr) {
				log.Printf("warning: serving plain HTTP on a non-loopback address; set TLS_CERT_FILE/TLS_KEY_FILE so session tokens cannot be sniffed on the LAN")
			}
			serveErr = httpServer.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("server error: %v", serveErr)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down server gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// resolveWebDir returns explicitDir if set (so invalid explicit paths fail closed),
// otherwise auto-detects a local web directory containing index.html.
func resolveWebDir(explicitDir string) string {
	if explicitDir != "" {
		return explicitDir
	}
	for _, candidate := range []string{
		"./project_02_source/web",
		"./web",
	} {
		if info, err := os.Stat(filepath.Join(candidate, "index.html")); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}
