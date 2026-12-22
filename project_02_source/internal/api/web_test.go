package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

func newTestAuthServer(t *testing.T, opts ServerOptions) *Server {
	t.Helper()
	store, err := storage.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	hasher, err := auth.NewPasswordHasher("unit-test-pepper-at-least-16b!", auth.Argon2Params{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
	})
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	tokens, err := auth.NewTokenManager("unit-test-jwt-secret-at-least-32-bytes!!", time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	svc := auth.NewService(store, hasher, tokens, auth.NewLoginRateLimiter(5, time.Minute))
	return NewServerWithOptions(store, svc, nil, opts)
}

func TestCORSMiddlewareAllowlistPreflightAndRejection(t *testing.T) {
	srv := newTestAuthServer(t, ServerOptions{
		CORSAllowedOrigins: ParseCORSOrigins("https://alexvuong2006.github.io/, http://localhost:3000"),
	})

	// Allowed origin preflight OPTIONS -> 204 No Content with full CORS headers.
	req := httptest.NewRequest(http.MethodOptions, "/api/notes", nil)
	req.Header.Set("Origin", "https://alexvuong2006.github.io")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://alexvuong2006.github.io" {
		t.Fatalf("ACAO = %q, want exact allowed origin", got)
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("missing Authorization in ACAH: %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}
	if rec.Header().Get("Access-Control-Expose-Headers") != "Retry-After" {
		t.Fatalf("unexpected ACEH: %q", rec.Header().Get("Access-Control-Expose-Headers"))
	}
	if rec.Header().Get("Vary") != "Origin" {
		t.Fatalf("expected Vary: Origin, got %q", rec.Header().Get("Vary"))
	}

	// Disallowed origin preflight OPTIONS -> 403 Forbidden without ACAO.
	reqBad := httptest.NewRequest(http.MethodOptions, "/api/notes", nil)
	reqBad.Header.Set("Origin", "https://evil.example")
	recBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBad, reqBad)

	if recBad.Code != http.StatusForbidden {
		t.Fatalf("disallowed preflight status = %d, want 403", recBad.Code)
	}
	if got := recBad.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty ACAO for disallowed origin, got %q", got)
	}

	// Disallowed origin on GET /api/health returns 200 without ACAO.
	reqGet := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	reqGet.Header.Set("Origin", "https://evil.example")
	recGet := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || recGet.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected GET response for disallowed origin: code=%d ACAO=%q", recGet.Code, recGet.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestWebUIStaticServingWASMMimeAndBaseRewrite(t *testing.T) {
	webDir := t.TempDir()
	for _, sub := range []string{"css", "js", "wasm"} {
		if err := os.MkdirAll(filepath.Join(webDir, sub), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	indexHTML := `<!doctype html><html><head><base href="./"></head><body>OK</body></html>`
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte(indexHTML), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "css", "styles.css"), []byte("body{color:#000}"), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "js", "app.js"), []byte("console.log('ok');"), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "wasm", "crypto.wasm"), []byte{0x00, 0x61, 0x73, 0x6d}, 0o600)

	ui, err := NewWebUI(webDir)
	if err != nil {
		t.Fatalf("NewWebUI: %v", err)
	}
	srv := newTestAuthServer(t, ServerOptions{WebUI: ui})

	// Root serves index.html preserving <base href="./"> and CSP + Referrer-Policy.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<base href="./">`) {
		t.Fatalf("expected original base href on /, got: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "wasm-unsafe-eval") {
		t.Fatalf("missing wasm-unsafe-eval in CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy: no-referrer, got %q", rec.Header().Get("Referrer-Policy"))
	}

	// ServeIndex("/") rewrites <base href="./"> to <base href="/"> for nested routes.
	recShare := httptest.NewRecorder()
	ui.ServeIndex("/")(recShare, httptest.NewRequest(http.MethodGet, "/s/abc", nil))
	if !strings.Contains(recShare.Body.String(), `<base href="/">`) {
		t.Fatalf("expected rewritten <base href=\"/\">, got: %s", recShare.Body.String())
	}

	// WASM asset gets application/wasm MIME type.
	recWasm := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recWasm, httptest.NewRequest(http.MethodGet, "/wasm/crypto.wasm", nil))
	if recWasm.Code != http.StatusOK {
		t.Fatalf("GET /wasm/crypto.wasm status = %d, want 200", recWasm.Code)
	}
	if ct := recWasm.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/wasm") {
		t.Fatalf("WASM Content-Type = %q, want application/wasm", ct)
	}

	// CSS & JS assets served cleanly.
	recCSS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCSS, httptest.NewRequest(http.MethodGet, "/css/styles.css", nil))
	if recCSS.Code != http.StatusOK || !strings.HasPrefix(recCSS.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("CSS response unexpected: %d %q", recCSS.Code, recCSS.Header().Get("Content-Type"))
	}
}

func TestWebUIGzipCompressionForWASMAsset(t *testing.T) {
	webDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(webDir, "wasm"), 0o700); err != nil {
		t.Fatalf("mkdir wasm: %v", err)
	}
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte(`<!doctype html><html></html>`), 0o600)
	rawWasm := bytes.Repeat([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}, 256)
	_ = os.WriteFile(filepath.Join(webDir, "wasm", "noteshare_crypto.wasm"), rawWasm, 0o600)

	ui, err := NewWebUI(webDir)
	if err != nil {
		t.Fatalf("NewWebUI: %v", err)
	}
	srv := newTestAuthServer(t, ServerOptions{WebUI: ui})

	req := httptest.NewRequest(http.MethodGet, "/wasm/noteshare_crypto.wasm", nil)
	req.Header.Set("Accept-Encoding", "br, gzip, deflate")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("gzipped WASM status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", rec.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("expected Vary: Accept-Encoding, got %q", rec.Header().Get("Vary"))
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/wasm") {
		t.Fatalf("expected application/wasm, got %q", rec.Header().Get("Content-Type"))
	}
	if rec.Body.Len() >= len(rawWasm) {
		t.Fatalf("expected gzip output smaller than raw (%d >= %d)", rec.Body.Len(), len(rawWasm))
	}

	gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	decompressed, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if !bytes.Equal(decompressed, rawWasm) {
		t.Fatalf("decompressed WASM payload mismatch")
	}

	// Missing file with Accept-Encoding: gzip must NOT return gzip-encoded 404.
	req404 := httptest.NewRequest(http.MethodGet, "/wasm/missing.wasm", nil)
	req404.Header.Set("Accept-Encoding", "gzip")
	rec404 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound || rec404.Header().Get("Content-Encoding") != "" {
		t.Fatalf("404 should not be gzipped: code=%d enc=%q", rec404.Code, rec404.Header().Get("Content-Encoding"))
	}

	// Accept-Encoding: gzip;q=0 must NOT gzip; gzip;q=0.5 MUST gzip.
	reqQ0 := httptest.NewRequest(http.MethodGet, "/wasm/noteshare_crypto.wasm", nil)
	reqQ0.Header.Set("Accept-Encoding", "gzip;q=0, identity;q=1")
	recQ0 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recQ0, reqQ0)
	if recQ0.Code != http.StatusOK || recQ0.Header().Get("Content-Encoding") != "" {
		t.Fatalf("gzip;q=0 must not be gzipped: code=%d enc=%q", recQ0.Code, recQ0.Header().Get("Content-Encoding"))
	}
	if !bytes.Equal(recQ0.Body.Bytes(), rawWasm) {
		t.Fatalf("raw uncompressed WASM payload mismatch for gzip;q=0")
	}

	reqQHalf := httptest.NewRequest(http.MethodGet, "/wasm/noteshare_crypto.wasm", nil)
	reqQHalf.Header.Set("Accept-Encoding", "gzip;q=0.5")
	recQHalf := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recQHalf, reqQHalf)
	if recQHalf.Code != http.StatusOK || recQHalf.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip;q=0.5 should be gzipped: code=%d enc=%q", recQHalf.Code, recQHalf.Header().Get("Content-Encoding"))
	}

	// HEAD requests must NOT be gzipped.
	reqHead := httptest.NewRequest(http.MethodHead, "/wasm/noteshare_crypto.wasm", nil)
	reqHead.Header.Set("Accept-Encoding", "gzip")
	recHead := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Header().Get("Content-Encoding") != "" {
		t.Fatalf("HEAD should not be gzipped: code=%d enc=%q", recHead.Code, recHead.Header().Get("Content-Encoding"))
	}

	// Static assets use no-cache revalidation to prevent JS/WASM version skew.
	if cc := rec.Header().Get("Cache-Control"); cc != "public, no-cache" {
		t.Fatalf("expected Cache-Control public, no-cache, got %q", cc)
	}

	// ServeIndex (HTML) also supports gzip compression when requested.
	reqHTML := httptest.NewRequest(http.MethodGet, "/", nil)
	reqHTML.Header.Set("Accept-Encoding", "gzip")
	recHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK || recHTML.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped HTML index, got code=%d enc=%q", recHTML.Code, recHTML.Header().Get("Content-Encoding"))
	}
	grHTML, err := gzip.NewReader(bytes.NewReader(recHTML.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader HTML: %v", err)
	}
	defer grHTML.Close()
	htmlOut, _ := io.ReadAll(grHTML)
	if !strings.Contains(string(htmlOut), "<!doctype html>") {
		t.Fatalf("unexpected decompressed HTML: %q", string(htmlOut))
	}
}

func TestTrustedProxyCFConnectingIPResolution(t *testing.T) {
	trusted := compileTrustedProxies(ParseTrustedProxies("127.0.0.1, ::1"))

	// Without trusted proxies configured, spoofed CF-Connecting-IP must be ignored.
	reqDirect := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	reqDirect.RemoteAddr = "127.0.0.1:54321"
	reqDirect.Header.Set("CF-Connecting-IP", "203.0.113.10")
	if got := clientIPWithTrustedProxies(reqDirect, nil); got != "127.0.0.1" {
		t.Fatalf("without trusted proxies expected 127.0.0.1, got %q", got)
	}

	// With 127.0.0.1 trusted (e.g. local cloudflared), CF-Connecting-IP is used.
	if got := clientIPWithTrustedProxies(reqDirect, trusted); got != "203.0.113.10" {
		t.Fatalf("with trusted proxy expected 203.0.113.10, got %q", got)
	}

	// From an untrusted remote IP, spoofed CF-Connecting-IP must still be ignored.
	reqSpoof := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	reqSpoof.RemoteAddr = "198.51.100.99:44444"
	reqSpoof.Header.Set("CF-Connecting-IP", "203.0.113.55")
	if got := clientIPWithTrustedProxies(reqSpoof, trusted); got != "198.51.100.99" {
		t.Fatalf("untrusted remote must not spoof CF-Connecting-IP, got %q", got)
	}

	// X-Forwarded-For walks right-to-left skipping trusted proxies, ignoring client-spoofed leftmost IP.
	reqXFF := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	reqXFF.RemoteAddr = "127.0.0.1:54321"
	reqXFF.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77, 127.0.0.1")
	if got := clientIPWithTrustedProxies(reqXFF, trusted); got != "198.51.100.77" {
		t.Fatalf("XFF right-to-left expected 198.51.100.77, got %q", got)
	}
}

