package noteshare_test

import (
	"bytes"
	"encoding/json"
	"errors"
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

type shareTestEnv struct {
	app     *serverapp.App
	ts      *httptest.Server
	dataDir string
	mu      sync.Mutex
	now     time.Time
}

func newShareTestEnv(t *testing.T, cleanupInterval time.Duration) *shareTestEnv {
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
		DataDir:              dir,
		AuthPepper:           "integration-test-pepper-at-least-32-chars!!",
		JWTSecret:            "integration-test-jwt-secret-at-least-32-chars!!",
		JWTTTL:               time.Hour,
		Argon2:               &fastArgon,
		LoginMaxAttempts:     5,
		LoginRateWindow:      time.Minute,
		ShareCleanupInterval: cleanupInterval,
	})
	if err != nil {
		t.Fatalf("serverapp.New: %v", err)
	}

	env := &shareTestEnv{
		app:     app,
		dataDir: dir,
		now:     time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC),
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

func (e *shareTestEnv) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *shareTestEnv) newClient(t *testing.T, name string) *clientapp.Client {
	t.Helper()
	c := clientapp.NewClient(e.ts.URL, filepath.Join(t.TempDir(), name))
	c.KDFParams = clientapp.FastKDFParams()
	return c
}

func assertAPIErrorStatus(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected APIError (%d %s), got nil", wantStatus, wantCode)
	}
	var apiErr *clientapp.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *clientapp.APIError, got %T (%v)", err, err)
	}
	if apiErr.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d (code=%s msg=%s)", apiErr.StatusCode, wantStatus, apiErr.Code, apiErr.Message)
	}
	if wantCode != "" && apiErr.Code != wantCode {
		t.Fatalf("code = %q, want %q", apiErr.Code, wantCode)
	}
}

func TestShareURLEndToEndAndAccessControl(t *testing.T) {
	env := newShareTestEnv(t, 0)

	alice := env.newClient(t, "alice")
	bob := env.newClient(t, "bob")
	anon := env.newClient(t, "anon") // never logged in

	const alicePW = "AliceStrongPass123!"
	const bobPW = "BobStrongPass123!"

	if _, err := alice.Register("alice", alicePW); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if _, err := alice.Login("alice", alicePW); err != nil {
		t.Fatalf("Login alice: %v", err)
	}
	if _, err := bob.Register("bob", bobPW); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	if _, err := bob.Login("bob", bobPW); err != nil {
		t.Fatalf("Login bob: %v", err)
	}

	// Alice uploads a binary/text file.
	secretContent := []byte("Top secret Lab 02 note shared via temporary URL!")
	noteFile := filepath.Join(t.TempDir(), "secret_note.txt")
	if err := os.WriteFile(noteFile, secretContent, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	uploaded, err := alice.UploadFile(noteFile, alicePW)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	// 1. Bob cannot create a share link for Alice's note.
	if _, err := bob.CreateShare(uploaded.NoteID, bobPW, 10*time.Minute, 3, false); err == nil {
		t.Fatalf("expected non-owner CreateShare to fail")
	} else {
		assertAPIErrorStatus(t, err, http.StatusForbidden, "FORBIDDEN")
	}

	// 2. Alice creates a public share link with max_views=2, expire=10m.
	sh, err := alice.CreateShare(uploaded.NoteID, alicePW, 10*time.Minute, 2, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if !strings.Contains(sh.ShareURL, "#k=") {
		t.Fatalf("expected #k= fragment in ShareURL %q", sh.ShareURL)
	}

	// 3. Anonymous client opens the share URL twice (within max_views=2).
	for i := 1; i <= 2; i++ {
		fname, _, got, err := anon.OpenShareURLBytes(sh.ShareURL)
		if err != nil {
			t.Fatalf("OpenShareURLBytes view #%d: %v", i, err)
		}
		if fname != "secret_note.txt" || !bytes.Equal(got, secretContent) {
			t.Fatalf("view #%d decrypted mismatch: file=%q data=%q", i, fname, got)
		}
	}

	// 4. 3rd view exceeds max_views -> 410 Gone (SHARE_VIEW_LIMIT_REACHED).
	_, _, _, err = anon.OpenShareURLBytes(sh.ShareURL)
	assertAPIErrorStatus(t, err, http.StatusGone, "SHARE_VIEW_LIMIT_REACHED")

	// 5. Tampered share token -> 403 Forbidden (INVALID_SHARE_TOKEN).
	parts := strings.SplitN(sh.ShareURL, "#", 2)
	tamperedURL := parts[0][:len(parts[0])-1] + "z#" + parts[1]
	if tamperedURL == sh.ShareURL {
		tamperedURL = parts[0][:len(parts[0])-1] + "y#" + parts[1]
	}
	_, _, _, err = anon.OpenShareURLBytes(tamperedURL)
	assertAPIErrorStatus(t, err, http.StatusForbidden, "INVALID_SHARE_TOKEN")

	// 6. Expiration test: create a 5m share, advance clock by 6m -> 410 Gone (SHARE_EXPIRED).
	expShare, err := alice.CreateShare(uploaded.NoteID, alicePW, 5*time.Minute, 0, false)
	if err != nil {
		t.Fatalf("CreateShare expShare: %v", err)
	}
	env.advance(6 * time.Minute)
	_, _, _, err = anon.OpenShareURLBytes(expShare.ShareURL)
	assertAPIErrorStatus(t, err, http.StatusGone, "SHARE_EXPIRED")

	// 7. Revocation test: create share, Bob cannot revoke, Alice revokes -> 410 Gone (SHARE_REVOKED).
	revShare, err := alice.CreateShare(uploaded.NoteID, alicePW, 30*time.Minute, 0, false)
	if err != nil {
		t.Fatalf("CreateShare revShare: %v", err)
	}
	assertAPIErrorStatus(t, bob.RevokeShare(revShare.ShareID), http.StatusForbidden, "FORBIDDEN")
	if err := alice.RevokeShare(revShare.ShareID); err != nil {
		t.Fatalf("RevokeShare alice: %v", err)
	}
	_, _, _, err = anon.OpenShareURLBytes(revShare.ShareURL)
	assertAPIErrorStatus(t, err, http.StatusGone, "SHARE_REVOKED")

	// 8. RequireAuth test: unauthenticated fails with 401 WITHOUT consuming views; Bob (logged in) succeeds.
	authShare, err := alice.CreateShare(uploaded.NoteID, alicePW, 30*time.Minute, 1, true)
	if err != nil {
		t.Fatalf("CreateShare authShare: %v", err)
	}
	_, _, _, err = anon.OpenShareURLBytes(authShare.ShareURL)
	assertAPIErrorStatus(t, err, http.StatusUnauthorized, "UNAUTHORIZED")

	// Verify view was not consumed by unauthenticated attempt: Bob can still open it once.
	_, _, gotAuth, err := bob.OpenShareURLBytes(authShare.ShareURL)
	if err != nil {
		t.Fatalf("OpenShareURLBytes with JWT: %v", err)
	}
	if !bytes.Equal(gotAuth, secretContent) {
		t.Fatalf("authenticated share decrypted mismatch")
	}

	// The same server reached as localhost instead of 127.0.0.1 still gets Bob's JWT.
	aliasShare, err := alice.CreateShare(uploaded.NoteID, alicePW, 30*time.Minute, 1, true)
	if err != nil {
		t.Fatalf("CreateShare aliasShare: %v", err)
	}
	aliasURL := strings.Replace(aliasShare.ShareURL, "127.0.0.1", "localhost", 1)
	if aliasURL == aliasShare.ShareURL {
		t.Fatalf("expected a 127.0.0.1 share URL, got %s", aliasShare.ShareURL)
	}
	if _, _, _, err := bob.OpenShareURLBytes(aliasURL); err != nil {
		t.Fatalf("OpenShareURLBytes via localhost: %v", err)
	}

	// Verify Alice's ListShares returns the created shares.
	shares, err := alice.ListShares(uploaded.NoteID)
	if err != nil {
		t.Fatalf("ListShares: %v", err)
	}
	if len(shares) < 4 {
		t.Fatalf("expected at least 4 shares in history, got %d", len(shares))
	}

	// 9. Modified #k= fragment fails AES-256-GCM decryption.
	keyShare, err := alice.CreateShare(uploaded.NoteID, alicePW, 10*time.Minute, 0, false)
	if err != nil {
		t.Fatalf("CreateShare keyShare: %v", err)
	}
	urlParts := strings.SplitN(keyShare.ShareURL, "#k=", 2)
	fragKey := []byte(urlParts[1])
	if fragKey[0] == 'A' {
		fragKey[0] = 'B'
	} else {
		fragKey[0] = 'A'
	}
	tamperedKeyURL := urlParts[0] + "#k=" + string(fragKey)
	if _, _, _, err := anon.OpenShareURLBytes(tamperedKeyURL); err == nil {
		t.Fatalf("expected decryption error when #k= fragment is tampered")
	}

	// 10. Cross-origin share URL must NOT leak Alice's JWT Authorization header.
	var capturedAuth string
	evilServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer evilServer.Close()

	evilURL := evilServer.URL + "/s/" + keyShare.ShareID + "#k=" + urlParts[1]
	_, _, _, _ = alice.OpenShareURLBytes(evilURL)
	if capturedAuth != "" {
		t.Fatalf("JWT leaked to cross-origin share URL: Authorization=%q", capturedAuth)
	}
}

func TestShareAutoCleanupDeletesExpiredLinks(t *testing.T) {
	env := newShareTestEnv(t, 20*time.Millisecond)

	alice := env.newClient(t, "alice")
	const alicePW = "AliceStrongPass123!"
	if _, err := alice.Register("alice", alicePW); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := alice.Login("alice", alicePW); err != nil {
		t.Fatalf("Login: %v", err)
	}

	noteFile := filepath.Join(t.TempDir(), "ephemeral.txt")
	if err := os.WriteFile(noteFile, []byte("short lived"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	uploaded, err := alice.UploadFile(noteFile, alicePW)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	sh, err := alice.CreateShare(uploaded.NoteID, alicePW, 2*time.Minute, 0, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	// Advance clock past expiration and wait for background cleanup goroutine to purge it.
	env.advance(3 * time.Minute)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !env.app.HasShare(sh.ShareID) {
			// The record is gone, but the signed ID proves the link existed: still 410, not 404.
			_, _, _, openErr := alice.OpenShareURLBytes(sh.ShareURL)
			assertAPIErrorStatus(t, openErr, http.StatusGone, "SHARE_GONE")
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected share %q to be purged from store after expiration", sh.ShareID)
}

// uploadAsAlice registers alice, uploads a small note and returns its ID.
func (e *shareTestEnv) uploadAsAlice(t *testing.T, password string) (*clientapp.Client, string) {
	t.Helper()
	alice := e.newClient(t, "alice")
	if _, err := alice.Register("alice", password); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := alice.Login("alice", password); err != nil {
		t.Fatalf("Login: %v", err)
	}
	file := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(file, []byte("limited"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	note, err := alice.UploadFile(file, password)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	return alice, note.NoteID
}

func TestParallelOpensRespectMaxViewsAndReportWhy(t *testing.T) {
	env := newShareTestEnv(t, 0)
	const pw = "AliceStrongPass123!"
	alice, noteID := env.uploadAsAlice(t, pw)
	sh, err := alice.CreateShare(noteID, pw, 10*time.Minute, 1, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	const requests = 20
	errs := make([]error, requests)
	anon := env.newClient(t, "anon")
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, errs[i] = anon.OpenShareURLBytes(sh.ShareURL)
		}()
	}
	wg.Wait()

	opened := 0
	for _, err := range errs {
		if err == nil {
			opened++
			continue
		}
		assertAPIErrorStatus(t, err, http.StatusGone, "SHARE_VIEW_LIMIT_REACHED")
	}
	if opened != 1 {
		t.Fatalf("max_views=1 link was opened %d times", opened)
	}
}

func TestExistingOutputFileDoesNotConsumeShareView(t *testing.T) {
	env := newShareTestEnv(t, 0)
	const pw = "AliceStrongPass123!"
	alice, noteID := env.uploadAsAlice(t, pw)
	sh, err := alice.CreateShare(noteID, pw, 10*time.Minute, 1, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	dir := t.TempDir()
	existing := filepath.Join(dir, "mine.txt")
	if err := os.WriteFile(existing, []byte("mine"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := alice.OpenShareURL(sh.ShareURL, existing); !errors.Is(err, clientapp.ErrOutputExists) {
		t.Fatalf("expected ErrOutputExists, got %v", err)
	}
	if _, err := alice.OpenShareURL(sh.ShareURL, filepath.Join(dir, "new.txt")); err != nil {
		t.Fatalf("the single view should still be available: %v", err)
	}
}

func TestEditingSharePolicyInDatabaseInvalidatesLink(t *testing.T) {
	env := newShareTestEnv(t, 0)
	const pw = "AliceStrongPass123!"
	alice, noteID := env.uploadAsAlice(t, pw)
	sh, err := alice.CreateShare(noteID, pw, 10*time.Minute, 1, false)
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	_ = env.app.Close()

	// Someone with write access to db.json lifts the view limit, then the server restarts.
	dbPath := filepath.Join(env.dataDir, "db.json")
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db.json: %v", err)
	}
	var db map[string]map[string]map[string]any
	if err := json.Unmarshal(raw, &db); err != nil {
		t.Fatalf("decode db.json: %v", err)
	}
	db["shares"][sh.ShareID]["max_views"] = 1000
	if raw, err = json.Marshal(db); err != nil {
		t.Fatalf("encode db.json: %v", err)
	}
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatalf("write db.json: %v", err)
	}

	app, err := serverapp.New(serverapp.Config{
		DataDir:    env.dataDir,
		AuthPepper: "integration-test-pepper-at-least-32-chars!!",
		JWTSecret:  "integration-test-jwt-secret-at-least-32-chars!!",
	})
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer app.Close()
	app.SetShareClock(func() time.Time { return env.now })
	ts := httptest.NewServer(app.Handler())
	defer ts.Close()

	tampered := strings.Replace(sh.ShareURL, env.ts.URL, ts.URL, 1)
	_, _, _, err = env.newClient(t, "anon").OpenShareURLBytes(tampered)
	assertAPIErrorStatus(t, err, http.StatusForbidden, "INVALID_SHARE_TOKEN")
}
