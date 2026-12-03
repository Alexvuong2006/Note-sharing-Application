package noteshare_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"noteshare/pkg/serverapp"
)

type testEnv struct {
	app     *serverapp.App
	ts      *httptest.Server
	dataDir string
}

func newTestEnv(t *testing.T, maxAttempts int) *testEnv {
	t.Helper()
	dir := t.TempDir()
	fastArgon := serverapp.Argon2Config{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	app, err := serverapp.New(serverapp.Config{
		DataDir:          dir,
		AuthPepper:       "integration-test-pepper-at-least-32-chars!!",
		JWTSecret:        "integration-test-jwt-secret-at-least-32-chars!!",
		JWTTTL:           30 * time.Minute,
		Argon2:           &fastArgon,
		LoginMaxAttempts: maxAttempts,
		LoginRateWindow:  time.Minute,
	})
	if err != nil {
		t.Fatalf("serverapp.New: %v", err)
	}
	ts := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = app.Close()
	})
	return &testEnv{app: app, ts: ts, dataDir: dir}
}

func (e *testEnv) doJSON(t *testing.T, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req, err := http.NewRequest(method, e.ts.URL+path, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http Do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	var decoded map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp, decoded
}

func randomB64(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func generateX25519PubB64(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("X25519 GenerateKey: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

func (e *testEnv) registerAndLogin(t *testing.T, username, password, pubKey string) string {
	t.Helper()
	resp, body := e.doJSON(t, http.MethodPost, "/api/register", "", map[string]any{
		"username":   username,
		"password":   password,
		"public_key": pubKey,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register %s failed (%d): %+v", username, resp.StatusCode, body)
	}
	resp, body = e.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
		"username": username,
		"password": password,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s failed (%d): %+v", username, resp.StatusCode, body)
	}
	token, _ := body["token"].(string)
	if token == "" {
		t.Fatalf("missing token in login response: %+v", body)
	}
	return token
}

func TestHealthAndSecurityHeaders(t *testing.T) {
	env := newTestEnv(t, 5)
	resp, body := env.doJSON(t, http.MethodGet, "/api/health", "", nil)
	if resp.StatusCode != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("unexpected health response: %d %+v", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options: nosniff header")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options: DENY header")
	}
}

func TestAuthRegisterLoginErrorsAndNoPlaintextPasswordOnDisk(t *testing.T) {
	env := newTestEnv(t, 5)
	secretPassword := "MySuperSecretPassword2026!"
	pubKey := generateX25519PubB64(t)

	// Short password rejected.
	resp, _ := env.doJSON(t, http.MethodPost, "/api/register", "", map[string]any{
		"username": "alice",
		"password": "123",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d", resp.StatusCode)
	}

	// Valid registration succeeds.
	resp, regBody := env.doJSON(t, http.MethodPost, "/api/register", "", map[string]any{
		"username":   "alice",
		"password":   secretPassword,
		"public_key": pubKey,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %+v", resp.StatusCode, regBody)
	}
	if regBody["kdf_salt"] == "" || regBody["public_key"] != pubKey {
		t.Fatalf("missing kdf_salt or public_key: %+v", regBody)
	}

	// Duplicate username (case-insensitive) rejected with 409.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/register", "", map[string]any{
		"username": "ALICE",
		"password": secretPassword,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate username, got %d", resp.StatusCode)
	}

	// Plaintext password must never exist in db.json on disk.
	dbRaw, err := os.ReadFile(filepath.Join(env.dataDir, "db.json"))
	if err != nil {
		t.Fatalf("read db.json: %v", err)
	}
	if strings.Contains(string(dbRaw), secretPassword) {
		t.Fatal("SECURITY FAILURE: plaintext password found in db.json")
	}
	if !strings.Contains(string(dbRaw), "$argon2id$v=19$") {
		t.Fatal("expected Argon2id PHC hash in db.json")
	}

	// Wrong password returns 401.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
		"username": "alice",
		"password": "WrongPassword123!",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", resp.StatusCode)
	}

	// Non-existent user returns 401.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
		"username": "nobody",
		"password": secretPassword,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for nonexistent user, got %d", resp.StatusCode)
	}

	// Correct credentials return JWT and allow /api/me and /api/me/keys.
	resp, loginBody := env.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
		"username": "alice",
		"password": secretPassword,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %+v", resp.StatusCode, loginBody)
	}
	token := loginBody["token"].(string)

	resp, meBody := env.doJSON(t, http.MethodGet, "/api/me", token, nil)
	if resp.StatusCode != http.StatusOK || meBody["username"] != "alice" {
		t.Fatalf("GET /api/me failed: %d %+v", resp.StatusCode, meBody)
	}

	newPub := generateX25519PubB64(t)
	resp, updBody := env.doJSON(t, http.MethodPut, "/api/me/keys", token, map[string]any{
		"public_key":            newPub,
		"encrypted_private_key": randomB64(t, 48),
	})
	if resp.StatusCode != http.StatusOK || updBody["public_key"] != newPub {
		t.Fatalf("PUT /api/me/keys failed: %d %+v", resp.StatusCode, updBody)
	}
}

func TestJWTEnforcementTamperingAndExpiration(t *testing.T) {
	env := newTestEnv(t, 5)
	baseTime := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	env.app.SetTokenClock(func() time.Time { return baseTime })

	token := env.registerAndLogin(t, "alice", "StrongPass123!", "")

	// Missing Authorization header -> 401.
	resp, _ := env.doJSON(t, http.MethodGet, "/api/notes", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Tampered token -> 401.
	resp, _ = env.doJSON(t, http.MethodGet, "/api/notes", token+"tampered", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered token, got %d", resp.StatusCode)
	}

	// Unsigned alg=none JWT -> 401.
	noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": serverapp.JWTIssuer,
		"sub": "fake-id",
		"usr": "alice",
		"exp": baseTime.Add(time.Hour).Unix(),
	})
	noneStr, _ := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	resp, _ = env.doJSON(t, http.MethodGet, "/api/notes", noneStr, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for alg=none token, got %d", resp.StatusCode)
	}

	// Advance clock past 30m TTL -> expired token rejected with 401.
	env.app.SetTokenClock(func() time.Time { return baseTime.Add(31 * time.Minute) })
	resp, _ = env.doJSON(t, http.MethodGet, "/api/notes", token, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", resp.StatusCode)
	}
}

func TestLoginRateLimitingReturns429(t *testing.T) {
	env := newTestEnv(t, 3)
	_ = env.registerAndLogin(t, "alice", "StrongPass123!", "")

	for i := 0; i < 3; i++ {
		resp, _ := env.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
			"username": "alice",
			"password": "WrongPassword!",
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	resp, _ := env.doJSON(t, http.MethodPost, "/api/login", "", map[string]any{
		"username": "alice",
		"password": "StrongPass123!",
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}

func TestNotesCRUDAndOwnerAuthorization(t *testing.T) {
	env := newTestEnv(t, 10)
	aliceToken := env.registerAndLogin(t, "alice", "AlicePassword123!", "")
	bobToken := env.registerAndLogin(t, "bob", "BobPassword123!", "")

	noteID := "note_aad_test_0001"
	ciphertext := randomB64(t, 256)
	nonce := randomB64(t, 12)
	wrappedKey := randomB64(t, 48)
	wrappedKeyNonce := randomB64(t, 12)

	// Upload note as Alice.
	resp, created := env.doJSON(t, http.MethodPost, "/api/notes", aliceToken, map[string]any{
		"note_id":           noteID,
		"filename":          "lecture02.pdf",
		"mime_type":         "application/pdf",
		"ciphertext":        ciphertext,
		"nonce":             nonce,
		"wrapped_key":       wrappedKey,
		"wrapped_key_nonce": wrappedKeyNonce,
	})
	if resp.StatusCode != http.StatusCreated || created["note_id"] != noteID {
		t.Fatalf("upload note failed: %d %+v", resp.StatusCode, created)
	}

	// Duplicate note_id returns 409.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/notes", aliceToken, map[string]any{
		"note_id":           noteID,
		"filename":          "dup.pdf",
		"ciphertext":        ciphertext,
		"nonce":             nonce,
		"wrapped_key":       wrappedKey,
		"wrapped_key_nonce": wrappedKeyNonce,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate note_id, got %d", resp.StatusCode)
	}

	// Alice lists her notes and active_shares: 0 is explicitly serialized.
	resp, listBody := env.doJSON(t, http.MethodGet, "/api/notes", aliceToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list notes failed: %d", resp.StatusCode)
	}
	notes := listBody["notes"].([]any)
	if len(notes) != 1 {
		t.Fatalf("expected 1 note for Alice, got %d", len(notes))
	}
	firstNote := notes[0].(map[string]any)
	if v, present := firstNote["active_shares"]; !present || v.(float64) != 0 {
		t.Fatalf("expected active_shares=0 to be explicitly present in JSON, got %+v", firstNote)
	}

	// Alice downloads her note and gets exact ciphertext & wrapped key.
	resp, fetched := env.doJSON(t, http.MethodGet, "/api/notes/"+noteID, aliceToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET note failed: %d %+v", resp.StatusCode, fetched)
	}
	if fetched["ciphertext"] != ciphertext || fetched["wrapped_key"] != wrappedKey || fetched["nonce"] != nonce {
		t.Fatalf("fetched note payload mismatch: %+v", fetched)
	}

	// Bob cannot read or delete Alice's note -> 403 Forbidden.
	resp, _ = env.doJSON(t, http.MethodGet, "/api/notes/"+noteID, bobToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob reads Alice's note, got %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodDelete, "/api/notes/"+noteID, bobToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob deletes Alice's note, got %d", resp.StatusCode)
	}

	// Alice deletes her note -> 200 OK, subsequent GET -> 404.
	resp, _ = env.doJSON(t, http.MethodDelete, "/api/notes/"+noteID, aliceToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on owner delete, got %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/notes/"+noteID, aliceToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deletion, got %d", resp.StatusCode)
	}
}

func TestE2EEPublicKeyLookupAndInboxFlow(t *testing.T) {
	env := newTestEnv(t, 10)
	alicePub := generateX25519PubB64(t)
	bobPub := generateX25519PubB64(t)

	aliceToken := env.registerAndLogin(t, "alice", "AlicePassword123!", alicePub)
	bobToken := env.registerAndLogin(t, "bob", "BobPassword123!", bobPub)
	charlieToken := env.registerAndLogin(t, "charlie", "CharliePassword123!", "")

	// Alice fetches Bob's X25519 public key.
	resp, pubResp := env.doJSON(t, http.MethodGet, "/api/users/bob/pubkey", aliceToken, nil)
	if resp.StatusCode != http.StatusOK || pubResp["public_key"] != bobPub {
		t.Fatalf("GET bob pubkey failed: %d %+v", resp.StatusCode, pubResp)
	}

	// Charlie has no public key -> 404.
	resp, _ = env.doJSON(t, http.MethodGet, "/api/users/charlie/pubkey", aliceToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when user has no public key, got %d", resp.StatusCode)
	}

	// Alice sends E2EE encrypted package to Bob with client-supplied message_id (for HKDF info / AAD).
	ephPub := generateX25519PubB64(t)
	encNoteKey := randomB64(t, 48)
	keyNonce := randomB64(t, 12)
	ciphertext := randomB64(t, 128)
	nonce := randomB64(t, 12)
	customMsgID := "e2ee_msg_aad_00001"

	// Invalid note_id / mime_type rejected with 400.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/inbox", aliceToken, map[string]any{
		"message_id":           customMsgID,
		"recipient_username":   "bob",
		"note_id":              "../bad",
		"filename":             "shared_secret.txt",
		"ephemeral_public_key": ephPub,
		"ciphertext":           ciphertext,
		"nonce":                nonce,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid note_id in inbox, got %d", resp.StatusCode)
	}

	resp, sent := env.doJSON(t, http.MethodPost, "/api/inbox", aliceToken, map[string]any{
		"message_id":           customMsgID,
		"recipient_username":   "bob",
		"filename":             "shared_secret.txt",
		"mime_type":            "text/plain",
		"ephemeral_public_key": ephPub,
		"encrypted_note_key":   encNoteKey,
		"key_nonce":            keyNonce,
		"ciphertext":           ciphertext,
		"nonce":                nonce,
		"expires_at":           time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/inbox failed: %d %+v", resp.StatusCode, sent)
	}
	msgID := sent["message_id"].(string)
	if msgID != customMsgID {
		t.Fatalf("expected message_id=%q, got %q", customMsgID, msgID)
	}

	// Duplicate client-supplied message_id returns 409 Conflict.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/inbox", aliceToken, map[string]any{
		"message_id":           customMsgID,
		"recipient_username":   "bob",
		"filename":             "dup.txt",
		"ephemeral_public_key": ephPub,
		"ciphertext":           ciphertext,
		"nonce":                nonce,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate message_id, got %d", resp.StatusCode)
	}

	// Charlie cannot read or delete Bob's inbox message -> 403.
	resp, _ = env.doJSON(t, http.MethodGet, "/api/inbox/"+msgID, charlieToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Charlie reads Bob's inbox, got %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodDelete, "/api/inbox/"+msgID, charlieToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Charlie deletes Bob's inbox, got %d", resp.StatusCode)
	}

	// Bob lists and fetches his inbox message.
	resp, listResp := env.doJSON(t, http.MethodGet, "/api/inbox", bobToken, nil)
	if resp.StatusCode != http.StatusOK || len(listResp["items"].([]any)) != 1 {
		t.Fatalf("GET /api/inbox failed: %d %+v", resp.StatusCode, listResp)
	}

	resp, fullMsg := env.doJSON(t, http.MethodGet, "/api/inbox/"+msgID, bobToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/inbox/{id} failed: %d %+v", resp.StatusCode, fullMsg)
	}
	if fullMsg["ephemeral_public_key"] != ephPub || fullMsg["ciphertext"] != ciphertext || fullMsg["encrypted_note_key"] != encNoteKey {
		t.Fatalf("inbox message payload mismatch: %+v", fullMsg)
	}

	// Bob deletes the message after receiving.
	resp, _ = env.doJSON(t, http.MethodDelete, "/api/inbox/"+msgID, bobToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/inbox/{id} failed: %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/inbox/"+msgID, bobToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting inbox item, got %d", resp.StatusCode)
	}
}
