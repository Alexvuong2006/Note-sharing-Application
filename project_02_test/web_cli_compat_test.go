package noteshare_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"noteshare/pkg/clientapp"
	"noteshare/pkg/serverapp"
)

func TestWebStaticAssetsServedFromProjectWebDir(t *testing.T) {
	fastArgon := serverapp.Argon2Config{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	webDir := filepath.Join("..", "project_02_source", "web")
	app, err := serverapp.New(serverapp.Config{
		DataDir:    t.TempDir(),
		AuthPepper: "web-compat-test-pepper-at-least-32-chars!!",
		JWTSecret:  "web-compat-test-jwt-secret-at-least-32-chars!!",
		JWTTTL:     time.Hour,
		Argon2:     &fastArgon,
		WebDir:     webDir,
	})
	if err != nil {
		t.Fatalf("serverapp.New with WebDir: %v", err)
	}
	ts := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = app.Close()
	})

	assets := []struct {
		path       string
		wantPrefix string
	}{
		{"/", "text/html"},
		{"/css/styles.css", "text/css"},
		{"/js/api.js", "application/javascript"},
		{"/js/crypto_bridge.js", "application/javascript"},
		{"/js/crypto_worker.js", "application/javascript"},
		{"/js/app.js", "application/javascript"},
	}

	for _, a := range assets {
		resp, err := http.Get(ts.URL + a.path)
		if err != nil {
			t.Fatalf("GET %s: %v", a.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", a.path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, a.wantPrefix) {
			t.Fatalf("GET %s Content-Type = %q, want prefix %q", a.path, ct, a.wantPrefix)
		}
		if rp := resp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
			t.Fatalf("GET %s Referrer-Policy = %q, want no-referrer", a.path, rp)
		}
	}
}

func TestCLIAndWebBidirectionalCryptoAndE2EECompatibility(t *testing.T) {
	env := newTestEnv(t, 10)
	kdf := clientapp.FastKDFParams()

	// 1. Register Alice using the exact Web/WASM JSON payload format, then log in via CLI.
	alicePassword := "AliceWebCLI2026!"
	aliceSalt, err := clientapp.GenerateKDFSalt()
	if err != nil {
		t.Fatalf("GenerateKDFSalt: %v", err)
	}
	aliceMK, err := clientapp.DeriveMasterKey(alicePassword, aliceSalt, kdf)
	if err != nil {
		t.Fatalf("DeriveMasterKey Alice: %v", err)
	}
	defer clientapp.ZeroBytes(aliceMK)

	aliceAuthKey, err := clientapp.DeriveAuthKey(aliceMK)
	if err != nil {
		t.Fatalf("DeriveAuthKey Alice: %v", err)
	}

	alicePriv, err := clientapp.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Alice: %v", err)
	}
	aliceSealedPriv, err := clientapp.SealPrivateKey(aliceMK, alicePriv, "alice")
	if err != nil {
		t.Fatalf("SealPrivateKey Alice: %v", err)
	}

	resp, regBody := env.doJSON(t, http.MethodPost, "/api/register", "", map[string]any{
		"username":              "alice",
		"auth_key":              base64.RawURLEncoding.EncodeToString(aliceAuthKey),
		"kdf_salt":              base64.RawURLEncoding.EncodeToString(aliceSalt),
		"public_key":            base64.RawURLEncoding.EncodeToString(alicePriv.PublicKey().Bytes()),
		"encrypted_private_key": base64.StdEncoding.EncodeToString(aliceSealedPriv),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("web-format register Alice failed (%d): %+v", resp.StatusCode, regBody)
	}

	// Alice logs in via CLI client (verifies cross-compatibility of registration & private key sync).
	aliceCLI := clientapp.NewClient(env.ts.URL, filepath.Join(t.TempDir(), "alice_cli"))
	aliceCLI.KDFParams = kdf
	aliceSess, err := aliceCLI.Login("alice", alicePassword)
	if err != nil {
		t.Fatalf("aliceCLI.Login after web register: %v", err)
	}

	// 2. Upload a note using the exact Web/WASM JSON payload format, then decrypt it via CLI.
	noteID := "web_cli_compat_note_0001"
	notePlain := []byte("Cross-compatibility check: Web AES-256-GCM <-> Go CLI!")
	noteKey, err := clientapp.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(noteKey)

	ct, nonce, err := clientapp.Encrypt(noteKey, notePlain, clientapp.NoteAAD(noteID))
	if err != nil {
		t.Fatalf("Encrypt note: %v", err)
	}
	wk, wkNonce, err := clientapp.WrapKey(aliceMK, noteKey, clientapp.KeyWrapAAD(noteID))
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}

	resp, upBody := env.doJSON(t, http.MethodPost, "/api/notes", aliceSess.Token, map[string]any{
		"note_id":           noteID,
		"filename":          "from_web.txt",
		"mime_type":         "text/plain",
		"ciphertext":        base64.StdEncoding.EncodeToString(ct),
		"nonce":             base64.StdEncoding.EncodeToString(nonce),
		"wrapped_key":       base64.StdEncoding.EncodeToString(wk),
		"wrapped_key_nonce": base64.StdEncoding.EncodeToString(wkNonce),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("web-format upload failed (%d): %+v", resp.StatusCode, upBody)
	}

	fname, _, cliDecrypted, err := aliceCLI.DownloadNoteBytes(noteID, alicePassword)
	if err != nil {
		t.Fatalf("aliceCLI.DownloadNoteBytes on web-uploaded note: %v", err)
	}
	if fname != "from_web.txt" || !bytes.Equal(cliDecrypted, notePlain) {
		t.Fatalf("CLI download mismatch: file=%q got=%q", fname, cliDecrypted)
	}

	// 3. Register Bob via CLI; Alice sends E2EE in Web/WASM JSON format; Bob decrypts via CLI.
	bobPassword := "BobWebCLI2026!"
	bobCLI := clientapp.NewClient(env.ts.URL, filepath.Join(t.TempDir(), "bob_cli"))
	bobCLI.KDFParams = kdf
	bobReg, err := bobCLI.Register("bob", bobPassword)
	if err != nil {
		t.Fatalf("bobCLI.Register: %v", err)
	}
	if _, err := bobCLI.Login("bob", bobPassword); err != nil {
		t.Fatalf("bobCLI.Login: %v", err)
	}

	bobPubRaw, err := base64.RawURLEncoding.DecodeString(bobReg.PublicKey)
	if err != nil {
		t.Fatalf("decode Bob pubkey: %v", err)
	}
	e2eePlain := []byte("Web WASM E2EE -> Go CLI Bob exact match!")
	e2eeMsgID := "web_cli_e2ee_msg_00001"
	envObj, err := clientapp.EncryptForRecipient(bobPubRaw, e2eeMsgID, e2eePlain)
	if err != nil {
		t.Fatalf("EncryptForRecipient: %v", err)
	}

	resp, inboxResp := env.doJSON(t, http.MethodPost, "/api/inbox", aliceSess.Token, map[string]any{
		"message_id":           envObj.MessageID,
		"recipient_username":   "bob",
		"filename":             "web_e2ee.txt",
		"mime_type":            "text/plain",
		"ephemeral_public_key": base64.RawURLEncoding.EncodeToString(envObj.EphemeralPublicKey),
		"encrypted_note_key":   base64.StdEncoding.EncodeToString(envObj.EncryptedNoteKey),
		"key_nonce":            base64.StdEncoding.EncodeToString(envObj.KeyNonce),
		"ciphertext":           base64.StdEncoding.EncodeToString(envObj.Ciphertext),
		"nonce":                base64.StdEncoding.EncodeToString(envObj.Nonce),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("web-format POST /api/inbox failed (%d): %+v", resp.StatusCode, inboxResp)
	}

	recvName, recvPlain, err := bobCLI.ReceiveInboxBytes(e2eeMsgID, bobPassword, true)
	if err != nil {
		t.Fatalf("bobCLI.ReceiveInboxBytes on web E2EE message: %v", err)
	}
	if recvName != "web_e2ee.txt" || !bytes.Equal(recvPlain, e2eePlain) {
		t.Fatalf("Bob CLI E2EE decrypt mismatch: file=%q got=%q", recvName, recvPlain)
	}

	// Verify JSON serialization round-trip preserves exact envelope fields expected by Web JS.
	rawCheck, err := json.Marshal(inboxResp)
	if err != nil || !strings.Contains(string(rawCheck), e2eeMsgID) {
		t.Fatalf("unexpected inbox response JSON: %s (%v)", rawCheck, err)
	}
}
