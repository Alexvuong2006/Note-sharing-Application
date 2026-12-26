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
	"noteshare/pkg/clientapp"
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

// testKDFSalt is shared by the raw HTTP tests; real clients generate a random salt per account.
var testKDFSalt = []byte("0123456789abcdef")

// testAuthKey derives the login credential the way real clients do.
func testAuthKey(t *testing.T, password string) string {
	t.Helper()
	mk, err := clientapp.DeriveMasterKey(password, testKDFSalt, clientapp.FastKDFParams())
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	authKey, err := clientapp.DeriveAuthKey(mk)
	if err != nil {
		t.Fatalf("DeriveAuthKey: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(authKey)
}

func testRegisterBody(t *testing.T, username, password, pubKey string) map[string]any {
	t.Helper()
	return map[string]any{
		"username":   username,
		"auth_key":   testAuthKey(t, password),
		"kdf_salt":   base64.RawURLEncoding.EncodeToString(testKDFSalt),
		"public_key": pubKey,
	}
}

func testLoginBody(t *testing.T, username, password string) map[string]any {
	t.Helper()
	return map[string]any{"username": username, "auth_key": testAuthKey(t, password)}
}

func (e *testEnv) registerAndLogin(t *testing.T, username, password, pubKey string) string {
	t.Helper()
	resp, body := e.doJSON(t, http.MethodPost, "/api/register", "", testRegisterBody(t, username, password, pubKey))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register %s failed (%d): %+v", username, resp.StatusCode, body)
	}
	resp, body = e.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, username, password))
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

	// The API must refuse a raw password, whether as an extra field or in place of auth_key.
	withPassword := testRegisterBody(t, "alice", secretPassword, pubKey)
	withPassword["password"] = secretPassword
	asAuthKey := testRegisterBody(t, "alice", secretPassword, pubKey)
	asAuthKey["auth_key"] = secretPassword
	for _, body := range []map[string]any{withPassword, asAuthKey} {
		if resp, _ := env.doJSON(t, http.MethodPost, "/api/register", "", body); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 when a raw password is sent, got %d", resp.StatusCode)
		}
	}

	// Valid registration succeeds.
	resp, regBody := env.doJSON(t, http.MethodPost, "/api/register", "", testRegisterBody(t, "alice", secretPassword, pubKey))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %+v", resp.StatusCode, regBody)
	}
	if regBody["kdf_salt"] == "" || regBody["public_key"] != pubKey {
		t.Fatalf("missing kdf_salt or public_key: %+v", regBody)
	}

	// Duplicate username (case-insensitive) rejected with 409.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/register", "", testRegisterBody(t, "ALICE", secretPassword, ""))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate username, got %d", resp.StatusCode)
	}

	// Plaintext password must never exist in db.json on disk.
	dbRaw, err := os.ReadFile(filepath.Join(env.dataDir, "db.json"))
	if err != nil {
		t.Fatalf("read db.json: %v", err)
	}
	for name, secret := range map[string]string{"password": secretPassword, "auth_key": testAuthKey(t, secretPassword)} {
		if strings.Contains(string(dbRaw), secret) {
			t.Fatalf("SECURITY FAILURE: plaintext %s found in db.json", name)
		}
	}
	if !strings.Contains(string(dbRaw), "$argon2id$v=19$") {
		t.Fatal("expected Argon2id PHC hash in db.json")
	}

	// Wrong password returns 401.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "alice", "WrongPassword123!"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", resp.StatusCode)
	}

	// Non-existent user returns 401.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "nobody", secretPassword))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for nonexistent user, got %d", resp.StatusCode)
	}

	// Correct credentials return JWT and allow /api/me and /api/me/keys.
	resp, loginBody := env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "alice", secretPassword))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %+v", resp.StatusCode, loginBody)
	}
	token := loginBody["token"].(string)

	resp, meBody := env.doJSON(t, http.MethodGet, "/api/me", token, nil)
	if resp.StatusCode != http.StatusOK || meBody["username"] != "alice" {
		t.Fatalf("GET /api/me failed: %d %+v", resp.StatusCode, meBody)
	}

	newPub := generateX25519PubB64(t)
	// A stolen token alone must not be enough to replace the identity key.
	for _, authKey := range []string{"", testAuthKey(t, "WrongPassword123!")} {
		resp, _ = env.doJSON(t, http.MethodPut, "/api/me/keys", token, map[string]any{"auth_key": authKey, "public_key": newPub})
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected key change without valid auth_key to fail, got %d", resp.StatusCode)
		}
	}
	resp, updBody := env.doJSON(t, http.MethodPut, "/api/me/keys", token, map[string]any{
		"auth_key":              testAuthKey(t, secretPassword),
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
		resp, _ := env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "alice", "WrongPassword!"))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	resp, _ := env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "alice", "StrongPass123!"))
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

func TestPreloginDoesNotRevealWhichUsersExist(t *testing.T) {
	env := newTestEnv(t, 5)
	env.registerAndLogin(t, "alice", "StrongPass123!", "")

	salt := func(username string) string {
		resp, body := env.doJSON(t, http.MethodPost, "/api/prelogin", "", map[string]any{"username": username})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("prelogin %s: %d %+v", username, resp.StatusCode, body)
		}
		s, _ := body["kdf_salt"].(string)
		return s
	}
	real, fake := salt("alice"), salt("nobody")
	if real != base64.RawURLEncoding.EncodeToString(testKDFSalt) {
		t.Fatalf("wrong salt for an existing user: %q", real)
	}
	if len(fake) != len(real) || fake != salt("NoBody") || fake == salt("nobody2") {
		t.Fatalf("salt for unknown users must look real, stay stable and differ per name: %q", fake)
	}
}

func TestLogoutRevokesTokenAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := serverapp.Config{
		DataDir:    dir,
		AuthPepper: "integration-test-pepper-at-least-32-chars!!",
		JWTSecret:  "integration-test-jwt-secret-at-least-32-chars!!",
		JWTTTL:     30 * time.Minute,
		Argon2:     &serverapp.Argon2Config{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
	}
	start := func() *testEnv {
		app, err := serverapp.New(cfg)
		if err != nil {
			t.Fatalf("serverapp.New: %v", err)
		}
		return &testEnv{app: app, ts: httptest.NewServer(app.Handler()), dataDir: dir}
	}
	env := start()
	token := env.registerAndLogin(t, "alice", "StrongPass123!", "")
	resp, body := env.doJSON(t, http.MethodPost, "/api/login", "", testLoginBody(t, "alice", "StrongPass123!"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second login: %d", resp.StatusCode)
	}
	otherToken := body["token"].(string)

	if resp, _ := env.doJSON(t, http.MethodPost, "/api/logout", token, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	check := func(env *testEnv, when string) {
		if resp, _ := env.doJSON(t, http.MethodGet, "/api/me", token, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: revoked token still works (%d)", when, resp.StatusCode)
		}
		if resp, _ := env.doJSON(t, http.MethodGet, "/api/me", otherToken, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: logout must not revoke other sessions (%d)", when, resp.StatusCode)
		}
	}
	check(env, "after logout")
	env.ts.Close()
	_ = env.app.Close()

	env = start()
	defer func() { env.ts.Close(); _ = env.app.Close() }()
	check(env, "after restart")
}

func TestRegistrationIsRateLimitedPerIP(t *testing.T) {
	env := newTestEnv(t, 5)
	for i := 0; i < 10; i++ {
		name := "user" + string(rune('a'+i))
		if resp, body := env.doJSON(t, http.MethodPost, "/api/register", "", testRegisterBody(t, name, "StrongPass123!", "")); resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s: %d %+v", name, resp.StatusCode, body)
		}
	}
	resp, _ := env.doJSON(t, http.MethodPost, "/api/register", "", testRegisterBody(t, "onemore", "StrongPass123!", ""))
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", resp.StatusCode)
	}
}
