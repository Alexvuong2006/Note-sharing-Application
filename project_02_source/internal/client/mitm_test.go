package client

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/e2ee"
)

func fastClientKDF() appcrypto.KDFParams {
	return appcrypto.KDFParams{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		KeyLength:   appcrypto.KeySize,
	}
}

func TestLoginRejectsServerForgedPublicKeyMITM(t *testing.T) {
	alicePriv, err := e2ee.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair alice: %v", err)
	}
	attackerPriv, err := e2ee.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair attacker: %v", err)
	}
	salt, _ := appcrypto.GenerateKDFSalt()
	mk, err := appcrypto.DeriveMasterKey("AlicePass2026!", salt, fastClientKDF())
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	defer appcrypto.ZeroBytes(mk)
	sealedPriv, err := e2ee.SealPrivateKey(mk, alicePriv, "alice")
	if err != nil {
		t.Fatalf("SealPrivateKey: %v", err)
	}

	// Malicious server returns attacker's public_key instead of Alice's real public key.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "fake-jwt-token",
			"token_type": "Bearer",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"user": map[string]any{
				"user_id":               "u1",
				"username":              "alice",
				"kdf_salt":              base64.RawURLEncoding.EncodeToString(salt),
				"public_key":            base64.RawURLEncoding.EncodeToString(attackerPriv.PublicKey().Bytes()),
				"encrypted_private_key": base64.StdEncoding.EncodeToString(sealedPriv),
			},
		})
	}))
	defer ts.Close()

	c := New(ts.URL, t.TempDir())
	c.KDFParams = fastClientKDF()
	if _, err := c.Login("alice", "AlicePass2026!"); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected MITM error when server forges own public_key on login, got: %v", err)
	}
}

func TestSendE2EERejectsKeySwapAfterFingerprintPinning(t *testing.T) {
	alicePriv, _ := e2ee.GenerateIdentityKeyPair()
	bobRealPriv, _ := e2ee.GenerateIdentityKeyPair()
	attackerPriv, _ := e2ee.GenerateIdentityKeyPair()

	bobRealPubB64 := base64.RawURLEncoding.EncodeToString(bobRealPriv.PublicKey().Bytes())
	attackerPubB64 := base64.RawURLEncoding.EncodeToString(attackerPriv.PublicKey().Bytes())

	var pubCalls atomic.Int32
	var inboxCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users/bob/pubkey":
			// Call 1 (during fingerprint verification): return Bob's real key.
			// Call 2 (during send): malicious server swaps to attacker's key!
			pub := bobRealPubB64
			if pubCalls.Add(1) > 1 {
				pub = attackerPubB64
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user_id":    "u2",
				"username":   "bob",
				"public_key": pub,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/inbox":
			inboxCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"message_id": "m1"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cfgDir := t.TempDir()
	c := New(ts.URL, cfgDir)
	if err := SaveSession(cfgDir, Session{
		ServerURL:         ts.URL,
		UserID:            "u1",
		Username:          "alice",
		Token:             "tok",
		ExpiresAt:         time.Now().Add(time.Hour),
		PublicKey:         base64.RawURLEncoding.EncodeToString(alicePriv.PublicKey().Bytes()),
		PublicKeyVerified: true,
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	// Step 1: Verify & pin Bob's real key.
	_, _, bobFP, _, err := c.GetKeyFingerprints("bob")
	if err != nil || bobFP == "" {
		t.Fatalf("GetKeyFingerprints(bob): %v", err)
	}

	// Step 2: Attempt to send file while malicious server serves attacker's key -> MUST BE BLOCKED!
	tmpFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(tmpFile, []byte("top secret"), 0o600)
	if _, err := c.SendFileE2EE(tmpFile, "bob", time.Hour); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected MITM block when server swaps peer key after pinning, got: %v", err)
	}
	if inboxCalls.Load() != 0 {
		t.Fatalf("expected 0 POST /api/inbox calls after MITM detection, got %d", inboxCalls.Load())
	}
}

func TestLoginRejectsDowngradeWhenServerOmitsEncryptedPrivateKey(t *testing.T) {
	attackerPriv, _ := e2ee.GenerateIdentityKeyPair()
	salt, _ := appcrypto.GenerateKDFSalt()

	// Malicious server omits encrypted_private_key and injects attacker's public_key.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "fake-jwt-token",
			"token_type": "Bearer",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"user": map[string]any{
				"user_id":               "u1",
				"username":              "alice",
				"kdf_salt":              base64.RawURLEncoding.EncodeToString(salt),
				"public_key":            base64.RawURLEncoding.EncodeToString(attackerPriv.PublicKey().Bytes()),
				"encrypted_private_key": "",
			},
		})
	}))
	defer ts.Close()

	cfgDir := t.TempDir()
	c := New(ts.URL, cfgDir)
	c.KDFParams = fastClientKDF()
	if _, err := c.Login("alice", "AlicePass2026!"); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected MITM error when server omits encrypted_private_key to downgrade verification, got: %v", err)
	}

	// Defense-in-depth: even if an unverified session exists on disk, GetKeyFingerprints must refuse.
	_ = SaveSession(cfgDir, Session{
		ServerURL:         ts.URL,
		UserID:            "u1",
		Username:          "alice",
		Token:             "tok",
		ExpiresAt:         time.Now().Add(time.Hour),
		PublicKey:         base64.RawURLEncoding.EncodeToString(attackerPriv.PublicKey().Bytes()),
		PublicKeyVerified: false,
	})
	if _, _, _, _, err := c.GetKeyFingerprints(""); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("expected unverified session error in GetKeyFingerprints, got: %v", err)
	}
}

func TestFingerprintRefusesToOverwritePinOnKeyChangeUnlessAccepted(t *testing.T) {
	alicePriv, _ := e2ee.GenerateIdentityKeyPair()
	bobRealPriv, _ := e2ee.GenerateIdentityKeyPair()
	attackerPriv, _ := e2ee.GenerateIdentityKeyPair()

	bobRealPubB64 := base64.RawURLEncoding.EncodeToString(bobRealPriv.PublicKey().Bytes())
	attackerPubB64 := base64.RawURLEncoding.EncodeToString(attackerPriv.PublicKey().Bytes())

	var swapActive atomic.Bool
	var inboxCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users/bob/pubkey":
			pub := bobRealPubB64
			if swapActive.Load() {
				pub = attackerPubB64
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user_id":    "u2",
				"username":   "bob",
				"public_key": pub,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/inbox":
			inboxCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"message_id": "m1"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cfgDir := t.TempDir()
	c := New(ts.URL, cfgDir)
	_ = SaveSession(cfgDir, Session{
		ServerURL:         ts.URL,
		UserID:            "u1",
		Username:          "alice",
		Token:             "tok",
		ExpiresAt:         time.Now().Add(time.Hour),
		PublicKey:         base64.RawURLEncoding.EncodeToString(alicePriv.PublicKey().Bytes()),
		PublicKeyVerified: true,
	})

	// 1. Initial pin of Bob's real key succeeds.
	_, _, realFP, _, err := c.GetKeyFingerprints("bob")
	if err != nil || realFP == "" {
		t.Fatalf("initial GetKeyFingerprints(bob): %v", err)
	}

	// 2. Server swaps Bob's key -> re-running GetKeyFingerprints MUST return KEY CHANGED and keep old pin!
	swapActive.Store(true)
	_, _, newFP, _, err := c.GetKeyFingerprints("bob")
	if err == nil || !strings.Contains(err.Error(), "KEY CHANGED") || !strings.Contains(err.Error(), realFP) || !strings.Contains(err.Error(), newFP) {
		t.Fatalf("expected KEY CHANGED error with old+new fingerprints, got: %v", err)
	}

	// 3. Subsequent send MUST still be blocked (pin was NOT overwritten).
	tmpFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(tmpFile, []byte("top secret"), 0o600)
	if _, err := c.SendFileE2EE(tmpFile, "bob", time.Hour); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected SendFileE2EE to remain blocked after rejected key change, got: %v", err)
	}
	if inboxCalls.Load() != 0 {
		t.Fatalf("expected 0 inbox POSTs when key change was not accepted, got %d", inboxCalls.Load())
	}

	// 4. Explicit --accept-new updates pin cleanly.
	if _, _, acceptedFP, _, err := c.GetKeyFingerprintsWithOptions("bob", true); err != nil || acceptedFP != newFP {
		t.Fatalf("GetKeyFingerprintsWithOptions(..., true) failed: %v (fp=%q)", err, acceptedFP)
	}
}

