package noteshare_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"noteshare/pkg/clientapp"
	"noteshare/pkg/serverapp"
)

type webShareE2EEnv struct {
	app *serverapp.App
	ts  *httptest.Server
	mu  sync.Mutex
	now time.Time
}

func newRealWebShareEnv(t *testing.T, corsOrigins []string) *webShareE2EEnv {
	t.Helper()

	realWebDir := filepath.Join("..", "project_02_source", "web")
	if _, err := os.Stat(filepath.Join(realWebDir, "index.html")); err != nil {
		t.Fatalf("missing real web dir %s: %v", realWebDir, err)
	}

	fastArgon := serverapp.Argon2Config{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
	}
	app, err := serverapp.New(serverapp.Config{
		DataDir:            t.TempDir(),
		AuthPepper:         "web-share-e2e-pepper-at-least-32-chars!!",
		JWTSecret:          "web-share-e2e-jwt-secret-at-least-32-chars!",
		JWTTTL:             time.Hour,
		Argon2:             &fastArgon,
		LoginMaxAttempts:   5,
		LoginRateWindow:    time.Minute,
		CORSAllowedOrigins: corsOrigins,
		WebDir:             realWebDir,
	})
	if err != nil {
		t.Fatalf("serverapp.New: %v", err)
	}

	env := &webShareE2EEnv{
		app: app,
		now: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.now
	}
	app.SetTokenClock(clock)
	app.SetShareClock(clock)

	env.ts = httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		env.ts.Close()
		_ = app.Close()
	})
	return env
}

func (e *webShareE2EEnv) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func TestWebShareAssetsAndXSSSafety(t *testing.T) {
	env := newRealWebShareEnv(t, nil)

	// 1. Root serves real index.html referencing share_ui.js with <base href="./">.
	resp, err := http.Get(env.ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	html := string(body)
	if !strings.Contains(html, `<base href="./">`) {
		t.Fatalf("expected <base href=\"./\"> in index.html")
	}
	if !strings.Contains(html, `./js/share_ui.js`) {
		t.Fatalf("expected index.html to load ./js/share_ui.js")
	}

	// 2. js/share_ui.js is served and contains no unsafe DOM sinks.
	respJS, err := http.Get(env.ts.URL + "/js/share_ui.js")
	if err != nil {
		t.Fatalf("GET /js/share_ui.js: %v", err)
	}
	jsBytes, _ := io.ReadAll(respJS.Body)
	respJS.Body.Close()
	if respJS.StatusCode != http.StatusOK {
		t.Fatalf("GET /js/share_ui.js status = %d, want 200", respJS.StatusCode)
	}
	jsText := string(jsBytes)
	for _, forbidden := range []string{".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(jsText, forbidden) {
			t.Fatalf("share_ui.js must not contain unsafe sink %q", forbidden)
		}
	}
}

func TestWebShareE2EHTMLNegotiationCORSAuthAndExpiry(t *testing.T) {
	const ghPagesOrigin = "https://alexvuong2006.github.io"
	env := newRealWebShareEnv(t, []string{ghPagesOrigin})

	alice := clientapp.NewClient(env.ts.URL, filepath.Join(t.TempDir(), "alice"))
	alice.KDFParams = clientapp.FastKDFParams()
	bob := clientapp.NewClient(env.ts.URL, filepath.Join(t.TempDir(), "bob"))
	bob.KDFParams = clientapp.FastKDFParams()

	const alicePW = "AliceWebShare2026!"
	const bobPW = "BobWebShare2026!"
	if _, err := alice.Register("alice", alicePW); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if _, err := alice.Login("alice", alicePW); err != nil {
		t.Fatalf("Login alice: %v", err)
	}
	if _, err := bob.Register("bob", bobPW); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	bobSess, err := bob.Login("bob", bobPW)
	if err != nil {
		t.Fatalf("Login bob: %v", err)
	}

	// Upload an encrypted note to verify end-to-end Web share flow.
	secret := []byte("Web E2EE/Share zero-knowledge payload!")
	srcFile := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(srcFile, secret, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	note, err := alice.UploadFile(srcFile, alicePW)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	// 1. Require-auth share with max_views=1, expire=10m.
	shAuth, err := alice.CreateShare(note.NoteID, alicePW, 10*time.Minute, 1, true)
	if err != nil {
		t.Fatalf("CreateShare shAuth: %v", err)
	}
	fragParts := strings.SplitN(shAuth.ShareURL, "#k=", 2)
	if len(fragParts) != 2 {
		t.Fatalf("expected #k= fragment in %q", shAuth.ShareURL)
	}
	noteKeyBytes, err := base64.RawURLEncoding.DecodeString(fragParts[1])
	if err != nil {
		t.Fatalf("decode #k= fragment: %v", err)
	}
	defer clientapp.ZeroBytes(noteKeyBytes)

	// 2. Browser navigation (Accept: text/html) serves rewritten <base href="/"> and consumes 0 views.
	reqHTML, _ := http.NewRequest(http.MethodGet, env.ts.URL+shAuth.SharePath, nil)
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
	respHTML, err := http.DefaultClient.Do(reqHTML)
	if err != nil {
		t.Fatalf("HTML GET /s/{id}: %v", err)
	}
	htmlBody, _ := io.ReadAll(respHTML.Body)
	respHTML.Body.Close()
	if respHTML.StatusCode != http.StatusOK || !strings.Contains(string(htmlBody), `<base href="/">`) {
		t.Fatalf("unexpected HTML response: status=%d", respHTML.StatusCode)
	}

	// 3. CORS preflight from GitHub Pages origin succeeds.
	reqOpt, _ := http.NewRequest(http.MethodOptions, env.ts.URL+shAuth.SharePath+"?format=json", nil)
	reqOpt.Header.Set("Origin", ghPagesOrigin)
	reqOpt.Header.Set("Access-Control-Request-Headers", "Authorization, Accept")
	respOpt, err := http.DefaultClient.Do(reqOpt)
	if err != nil {
		t.Fatalf("OPTIONS share: %v", err)
	}
	respOpt.Body.Close()
	if respOpt.StatusCode != http.StatusNoContent || respOpt.Header.Get("Access-Control-Allow-Origin") != ghPagesOrigin {
		t.Fatalf("CORS preflight failed: status=%d ACAO=%q", respOpt.StatusCode, respOpt.Header.Get("Access-Control-Allow-Origin"))
	}

	// 4. Web JSON fetch without JWT returns 401 UNAUTHORIZED (and does not consume view).
	reqNoJWT, _ := http.NewRequest(http.MethodGet, env.ts.URL+shAuth.SharePath+"?format=json", nil)
	reqNoJWT.Header.Set("Origin", ghPagesOrigin)
	reqNoJWT.Header.Set("Accept", "application/json")
	respNoJWT, err := http.DefaultClient.Do(reqNoJWT)
	if err != nil {
		t.Fatalf("GET share without JWT: %v", err)
	}
	respNoJWT.Body.Close()
	if respNoJWT.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without JWT, got %d", respNoJWT.StatusCode)
	}
	if respNoJWT.Header.Get("Access-Control-Allow-Origin") != ghPagesOrigin {
		t.Fatalf("expected ACAO header on 401 response")
	}

	// 5. Web JSON fetch with Bob's JWT succeeds (200 OK), returns CORS header, and decrypts cleanly.
	reqWithJWT, _ := http.NewRequest(http.MethodGet, env.ts.URL+shAuth.SharePath+"?format=json", nil)
	reqWithJWT.Header.Set("Origin", ghPagesOrigin)
	reqWithJWT.Header.Set("Accept", "application/json")
	reqWithJWT.Header.Set("Authorization", "Bearer "+bobSess.Token)
	respWithJWT, err := http.DefaultClient.Do(reqWithJWT)
	if err != nil {
		t.Fatalf("GET share with JWT: %v", err)
	}
	defer respWithJWT.Body.Close()
	if respWithJWT.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with JWT, got %d", respWithJWT.StatusCode)
	}
	if respWithJWT.Header.Get("Access-Control-Allow-Origin") != ghPagesOrigin {
		t.Fatalf("expected ACAO header on 200 response")
	}
	var payload struct {
		NoteID     string `json:"note_id"`
		Ciphertext string `json:"ciphertext"`
		Nonce      string `json:"nonce"`
		ViewCount  int    `json:"view_count"`
	}
	if err := json.NewDecoder(respWithJWT.Body).Decode(&payload); err != nil {
		t.Fatalf("decode share payload: %v", err)
	}
	if payload.ViewCount != 1 {
		t.Fatalf("ViewCount = %d, want 1", payload.ViewCount)
	}
	ct, _ := base64.StdEncoding.DecodeString(payload.Ciphertext)
	nonce, _ := base64.StdEncoding.DecodeString(payload.Nonce)
	gotPlain, err := clientapp.Decrypt(noteKeyBytes, nonce, ct, clientapp.NoteAAD(payload.NoteID))
	if err != nil || !bytes.Equal(gotPlain, secret) {
		t.Fatalf("web share decryption failed: %v", err)
	}

	// 6. Expiry on Web flow: create 5m share, advance clock 6m -> JSON fetch returns 410 SHARE_EXPIRED.
	shExp, err := alice.CreateShare(note.NoteID, alicePW, 5*time.Minute, 0, false)
	if err != nil {
		t.Fatalf("CreateShare shExp: %v", err)
	}
	env.advance(6 * time.Minute)
	reqExp, _ := http.NewRequest(http.MethodGet, env.ts.URL+shExp.SharePath+"?format=json", nil)
	reqExp.Header.Set("Accept", "application/json")
	respExp, err := http.DefaultClient.Do(reqExp)
	if err != nil {
		t.Fatalf("GET expired share: %v", err)
	}
	defer respExp.Body.Close()
	if respExp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 for expired share, got %d", respExp.StatusCode)
	}
	var expErr struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(respExp.Body).Decode(&expErr); err != nil || expErr.Error.Code != "SHARE_EXPIRED" {
		t.Fatalf("expected error.code=SHARE_EXPIRED, got %+v (%v)", expErr, err)
	}
}
