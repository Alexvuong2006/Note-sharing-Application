package api

import (
	"net/http"
	"net/netip"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

// ShareRegistrar allows the internal/share module (Mạnh) to plug temporary-URL
// routes directly into the HTTP router with access to the initialized Store.
type ShareRegistrar interface {
	RegisterRoutes(mux *http.ServeMux, store storage.Store, requireAuth, optionalAuth func(http.Handler) http.Handler)
}

// ServerOptions configures optional HTTP features such as CORS, trusted proxies, and static Web UI serving.
type ServerOptions struct {
	CORSAllowedOrigins []string
	TrustedProxies     []string
	WebUI              *WebUI
}

// Server holds HTTP route handlers and dependencies.
type Server struct {
	store          storage.Store
	authSvc        *auth.Service
	trustedProxies []netip.Prefix
	handler        http.Handler
}

// NewServer constructs the HTTP router with default options (backwards-compatible).
func NewServer(store storage.Store, authSvc *auth.Service, shareReg ShareRegistrar) *Server {
	return NewServerWithOptions(store, authSvc, shareReg, ServerOptions{})
}

// NewServerWithOptions constructs the HTTP router with auth, note, E2EE, optional share,
// optional CORS middleware, and optional static Web UI routes.
func NewServerWithOptions(store storage.Store, authSvc *auth.Service, shareReg ShareRegistrar, opts ServerOptions) *Server {
	s := &Server{
		store:          store,
		authSvc:        authSvc,
		trustedProxies: compileTrustedProxies(opts.TrustedProxies),
	}

	mux := http.NewServeMux()
	requireAuth := RequireAuthMiddleware(authSvc.Tokens())
	optionalAuth := OptionalAuthMiddleware(authSvc.Tokens())

	wrapAuth := func(fn http.HandlerFunc) http.Handler {
		return requireAuth(fn)
	}

	// Health & Auth (public)
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/register", s.handleRegister)
	mux.HandleFunc("POST /api/prelogin", s.handlePrelogin)
	mux.HandleFunc("POST /api/login", s.handleLogin)

	// Authenticated session, profile & keys
	mux.Handle("POST /api/logout", wrapAuth(s.handleLogout))
	mux.Handle("GET /api/me", wrapAuth(s.handleGetMe))
	mux.Handle("PUT /api/me/keys", wrapAuth(s.handleUpdateKeys))

	// Encrypted Notes CRUD
	mux.Handle("POST /api/notes", wrapAuth(s.handleCreateNote))
	mux.Handle("GET /api/notes", wrapAuth(s.handleListNotes))
	mux.Handle("GET /api/notes/{id}", wrapAuth(s.handleGetNote))
	mux.Handle("DELETE /api/notes/{id}", wrapAuth(s.handleDeleteNote))

	// E2EE support (public key lookup & encrypted inbox)
	mux.Handle("GET /api/users/{username}/pubkey", wrapAuth(s.handleGetUserPubKey))
	mux.Handle("POST /api/inbox", wrapAuth(s.handleSendInbox))
	mux.Handle("GET /api/inbox", wrapAuth(s.handleListInbox))
	mux.Handle("GET /api/inbox/{id}", wrapAuth(s.handleGetInboxItem))
	mux.Handle("DELETE /api/inbox/{id}", wrapAuth(s.handleDeleteInboxItem))

	// Optional plug-in for temporary share URLs (internal/share)
	if shareReg != nil {
		shareReg.RegisterRoutes(mux, store, requireAuth, optionalAuth)
	}

	// Optional static Web UI serving (W-K2)
	if opts.WebUI != nil {
		opts.WebUI.RegisterRoutes(mux)
	}

	h := http.Handler(mux)
	h = corsMiddleware(opts.CORSAllowedOrigins, h)
	h = securityHeadersMiddleware(h)
	h = recoveryMiddleware(h)
	s.handler = h
	return s
}

// Handler returns the composed http.Handler ready for http.Server or httptest.NewServer.
func (s *Server) Handler() http.Handler {
	return s.handler
}
