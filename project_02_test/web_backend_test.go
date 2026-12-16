package noteshare_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"noteshare/pkg/clientapp"
	"noteshare/pkg/serverapp"
)

func newWebTestServer(t *testing.T, corsOrigins []string) (*serverapp.App, *httptest.Server) {
	t.Helper()
	webDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(webDir, "wasm"), 0o700); err != nil {
		t.Fatalf("mkdir wasm: %v", err)
	}
	indexHTML := `<!doctype html><html><head><base href="./"></head><body>NoteShare Web SPA</body></html>`
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte(indexHTML), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "wasm", "noteshare_crypto.wasm"), []byte{0x00, 0x61, 0x73, 0x6d}, 0o600); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	fastArgon := serverapp.Argon2Config{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
	}
	app, err := serverapp.New(serverapp.Config{
		DataDir:            t.TempDir(),
		AuthPepper:         "web-integration-test-pepper-at-least-32-chars!",
		JWTSecret:          "web-integration-test-jwt-secret-at-least-32-chars!",
		JWTTTL:             time.Hour,
		Argon2:             &fastArgon,
		LoginMaxAttempts:   5,
		LoginRateWindow:    time.Minute,
		CORSAllowedOrigins: corsOrigins,
		WebDir:             webDir,
	})
	if err != nil {
		t.Fatalf("serverapp.New: %v", err)
	}
	ts := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = app.Close()
	})
	return app, ts
}

func TestWebCORSPreflightAndStaticWASMMime(t *testing.T) {
	_, ts := newWebTestServer(t, []string{"https://alexvuong2006.github.io"})

	// 1. CORS preflight OPTIONS from GitHub Pages origin succeeds with 204.
	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/notes", nil)
	req.Header.Set("Origin", "https://alexvuong2006.github.io")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("OPTIONS /api/notes: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://alexvuong2006.github.io" {
		t.Fatalf("unexpected ACAO: %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}

	// 2. Disallowed origin preflight rejected with 403.
	reqBad, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/notes", nil)
	reqBad.Header.Set("Origin", "https://attacker.example")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("OPTIONS disallowed: %v", err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed OPTIONS status = %d, want 403", respBad.StatusCode)
	}

	// 3. Static root serves HTML with Referrer-Policy: no-referrer.
	respRoot, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(respRoot.Body)
	respRoot.Body.Close()
	if respRoot.StatusCode != http.StatusOK || !strings.Contains(string(rootBody), `<base href="./">`) {
		t.Fatalf("GET / unexpected: status=%d body=%q", respRoot.StatusCode, string(rootBody))
	}
	if respRoot.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: no-referrer")
	}

	// 4. WASM file served with application/wasm MIME type.
	respWasm, err := http.Get(ts.URL + "/wasm/noteshare_crypto.wasm")
	if err != nil {
		t.Fatalf("GET wasm: %v", err)
	}
	respWasm.Body.Close()
	if respWasm.StatusCode != http.StatusOK || !strings.HasPrefix(respWasm.Header.Get("Content-Type"), "application/wasm") {
		t.Fatalf("WASM unexpected: status=%d ct=%q", respWasm.StatusCode, respWasm.Header.Get("Content-Type"))
	}
}

func TestShareContentNegotiationHTMLDoesNotConsumeViews(t *testing.T) {
	_, ts := newWebTestServer(t, nil)

	alice := clientapp.NewClient(ts.URL, filepath.Join(t.TempDir(), "alice"))
	alice.KDFParams = clientapp.FastKDFParams()
	anon := clientapp.NewClient(ts.URL, filepath.Join(t.TempDir(), "anon"))

	const pw = "AliceWebPass2026!"
	if _, err := alice.Register("alice", pw); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := alice.Login("alice", pw); err != nil {
		t.Fatalf("Login: %v", err)
	}

	secret := []byte("Zero-knowledge Web share content verification!")
	srcPath := filepath.Join(t.TempDir(), "web_demo.txt")
	if err := os.WriteFile(srcPath, secret, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	note, err := alice.UploadFile(srcPath, pw)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	// Create a strict max_views=1 share link.
	sh, err := alice.CreateShare(note.NoteID, pw, 15*time.Minute, 1, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	// 1. Browser navigation (Accept: text/html) receives SPA HTML with <base href="/"> and consumes 0 views.
	for attempt := 1; attempt <= 2; attempt++ {
		reqHTML, _ := http.NewRequest(http.MethodGet, ts.URL+sh.SharePath, nil)
		reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		respHTML, err := http.DefaultClient.Do(reqHTML)
		if err != nil {
			t.Fatalf("HTML GET attempt %d: %v", attempt, err)
		}
		htmlBytes, _ := io.ReadAll(respHTML.Body)
		respHTML.Body.Close()

		if respHTML.StatusCode != http.StatusOK {
			t.Fatalf("HTML GET status = %d, want 200", respHTML.StatusCode)
		}
		if !strings.HasPrefix(respHTML.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("HTML GET Content-Type = %q", respHTML.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(htmlBytes), `<base href="/">`) {
			t.Fatalf("expected rewritten <base href=\"/\"> in /s/{id} HTML, got: %s", string(htmlBytes))
		}
	}

	shares, err := alice.ListShares(note.NoteID)
	if err != nil || len(shares) != 1 || shares[0].ViewCount != 0 {
		t.Fatalf("expected ViewCount=0 after browser HTML visits, got %+v (%v)", shares, err)
	}

	// 2. CLI/JSON access succeeds once and recovers exact plaintext (consumes the 1 allowed view).
	fname, _, got, err := anon.OpenShareURLBytes(sh.ShareURL)
	if err != nil {
		t.Fatalf("OpenShareURLBytes after HTML visit: %v", err)
	}
	if fname != "web_demo.txt" || !bytes.Equal(got, secret) {
		t.Fatalf("decrypted mismatch: file=%q data=%q", fname, got)
	}

	// 3. Subsequent JSON request (via Accept: application/json or ?format=json) returns 410 Gone.
	reqJSON, _ := http.NewRequest(http.MethodGet, ts.URL+sh.SharePath+"?format=json", nil)
	reqJSON.Header.Set("Accept", "text/html") // ?format=json must override Accept: text/html
	respJSON, err := http.DefaultClient.Do(reqJSON)
	if err != nil {
		t.Fatalf("JSON GET: %v", err)
	}
	defer respJSON.Body.Close()
	if respJSON.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone after max_views=1 consumed, got %d", respJSON.StatusCode)
	}
	var errBody struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(respJSON.Body).Decode(&errBody); err != nil || errBody.Error.Code != "SHARE_VIEW_LIMIT_REACHED" {
		t.Fatalf("unexpected 410 error body: %+v (%v)", errBody, err)
	}
}

