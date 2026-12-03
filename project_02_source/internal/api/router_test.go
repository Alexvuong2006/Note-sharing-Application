package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

type mockShareRegistrar struct {
	receivedStore storage.Store
}

func (m *mockShareRegistrar) RegisterRoutes(mux *http.ServeMux, store storage.Store, requireAuth, optionalAuth func(http.Handler) http.Handler) {
	m.receivedStore = store
	mux.Handle("GET /s/ping", optionalAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": store != nil})
	})))
}

func TestShareRegistrarReceivesInitializedStore(t *testing.T) {
	store, err := storage.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	hasher, _ := auth.NewPasswordHasher("test-pepper-at-least-16-bytes!", auth.Argon2Params{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
	})
	tokens, _ := auth.NewTokenManager("test-jwt-secret-at-least-32-bytes-long!", time.Hour)
	svc := auth.NewService(store, hasher, tokens, auth.NewLoginRateLimiter(5, time.Minute))

	reg := &mockShareRegistrar{}
	srv := NewServer(store, svc, reg)

	if reg.receivedStore != store {
		t.Fatal("expected ShareRegistrar.RegisterRoutes to receive the initialized storage.Store")
	}

	req := httptest.NewRequest(http.MethodGet, "/s/ping", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from registered share route, got %d", rec.Code)
	}
}
