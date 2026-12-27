package noteshare_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"noteshare/pkg/clientapp"
)

func TestClientCryptoAESGCMTamperAndNonceUniqueness(t *testing.T) {
	key, err := clientapp.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(key)

	aad := clientapp.NoteAAD("note_integration_001")
	plaintext := []byte("Lab 02 AES-256-GCM integration test payload")

	ct, nonce, err := clientapp.Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := clientapp.Decrypt(key, nonce, ct, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("roundtrip mismatch: got %q, want %q", got, plaintext)
	}

	// Wrong key fails.
	otherKey, _ := clientapp.GenerateKey()
	defer clientapp.ZeroBytes(otherKey)
	if _, err := clientapp.Decrypt(otherKey, nonce, ct, aad); !errors.Is(err, clientapp.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong key, got %v", err)
	}

	// Modified ciphertext fails.
	badCT := append([]byte(nil), ct...)
	badCT[len(badCT)-1] ^= 0x01
	if _, err := clientapp.Decrypt(key, nonce, badCT, aad); !errors.Is(err, clientapp.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ciphertext, got %v", err)
	}

	// Nonces never repeat across 100 encryptions.
	seen := make(map[string]struct{}, 100)
	for i := 0; i < 100; i++ {
		_, n, err := clientapp.Encrypt(key, plaintext, aad)
		if err != nil {
			t.Fatalf("Encrypt #%d: %v", i, err)
		}
		k := hex.EncodeToString(n)
		if _, dup := seen[k]; dup {
			t.Fatalf("duplicate nonce detected: %s", k)
		}
		seen[k] = struct{}{}
	}
}

func TestE2EEDiffieHellmanKeyExchangeAndSessionKeyIsolation(t *testing.T) {
	bobPriv, err := clientapp.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Bob: %v", err)
	}
	ephA, err := clientapp.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair ephA: %v", err)
	}
	ephB, err := clientapp.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair ephB: %v", err)
	}

	bobPubBytes := bobPriv.PublicKey().Bytes()
	ephAPubBytes := ephA.PublicKey().Bytes()
	ephBPubBytes := ephB.PublicKey().Bytes()

	sSender, err := clientapp.DeriveSessionKey(ephA, bobPriv.PublicKey(), ephAPubBytes, bobPubBytes, "session_msg_0001")
	if err != nil {
		t.Fatalf("DeriveSessionKey sender: %v", err)
	}
	sRecipient, err := clientapp.DeriveSessionKey(bobPriv, ephA.PublicKey(), ephAPubBytes, bobPubBytes, "session_msg_0001")
	if err != nil {
		t.Fatalf("DeriveSessionKey recipient: %v", err)
	}
	sSecondSession, err := clientapp.DeriveSessionKey(ephB, bobPriv.PublicKey(), ephBPubBytes, bobPubBytes, "session_msg_0002")
	if err != nil {
		t.Fatalf("DeriveSessionKey second session: %v", err)
	}
	defer clientapp.ZeroBytes(sSender)
	defer clientapp.ZeroBytes(sRecipient)
	defer clientapp.ZeroBytes(sSecondSession)

	if !bytes.Equal(sSender, sRecipient) {
		t.Fatal("sender and recipient must derive identical session_key")
	}
	if bytes.Equal(sSender, sSecondSession) {
		t.Fatal("separate sessions must produce distinct session keys")
	}
}

func TestEndToEndClientServerEncryptedNoteAndE2EEFlow(t *testing.T) {
	env := newTestEnv(t, 10)

	aliceDir := filepath.Join(t.TempDir(), "alice_cfg")
	bobDir := filepath.Join(t.TempDir(), "bob_cfg")
	alice := clientapp.NewClient(env.ts.URL, aliceDir)
	bob := clientapp.NewClient(env.ts.URL, bobDir)
	alice.KDFParams = clientapp.FastKDFParams()
	bob.KDFParams = clientapp.FastKDFParams()

	// 1. Register & login Alice and Bob.
	if _, err := alice.Register("alice", "AliceStrongPass2026!"); err != nil {
		t.Fatalf("alice.Register: %v", err)
	}
	if _, err := alice.Login("alice", "AliceStrongPass2026!"); err != nil {
		t.Fatalf("alice.Login: %v", err)
	}
	if _, err := bob.Register("bob", "BobStrongPass2026!"); err != nil {
		t.Fatalf("bob.Register: %v", err)
	}
	if _, err := bob.Login("bob", "BobStrongPass2026!"); err != nil {
		t.Fatalf("bob.Login: %v", err)
	}

	// 2. Alice encrypts and uploads a note containing a unique sentinel string + binary bytes.
	secretMarker := "ZERO_KNOWLEDGE_PLAINTEXT_SENTINEL_2026"
	payload := append([]byte(secretMarker+"\n"), make([]byte, 256)...)
	_, _ = rand.Read(payload[len(secretMarker)+1:])

	workDir := t.TempDir()
	srcFile := filepath.Join(workDir, "confidential.dat")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("WriteFile src: %v", err)
	}

	meta, err := alice.UploadFile(srcFile, "AliceStrongPass2026!")
	if err != nil {
		t.Fatalf("alice.UploadFile: %v", err)
	}

	// Verify zero-knowledge property: server disk storage never contains plaintext.
	blobRaw, err := os.ReadFile(filepath.Join(env.dataDir, "blobs", meta.NoteID+".bin"))
	if err != nil {
		t.Fatalf("read server blob: %v", err)
	}
	if strings.Contains(string(blobRaw), secretMarker) {
		t.Fatal("SECURITY FAILURE: plaintext sentinel found in server note blob")
	}

	// 3. Alice downloads and decrypts the note -> exact match; wrong password fails.
	dlFile := filepath.Join(workDir, "downloaded.dat")
	if _, err := alice.DownloadNote(meta.NoteID, "WrongPassword!", dlFile); err == nil {
		t.Fatal("expected error when decrypting note with wrong password")
	}
	if _, err := alice.DownloadNote(meta.NoteID, "AliceStrongPass2026!", dlFile); err != nil {
		t.Fatalf("alice.DownloadNote: %v", err)
	}
	gotDL, err := os.ReadFile(dlFile)
	if err != nil {
		t.Fatalf("ReadFile downloaded: %v", err)
	}
	if !bytes.Equal(gotDL, payload) {
		t.Fatal("downloaded decrypted file does not match original")
	}

	// 3b. UnwrapNoteKey returns the 32-byte note_key (for H5 share URL #k=...) and rejects wrong password.
	if _, err := alice.UnwrapNoteKey(meta.NoteID, "WrongPassword!"); err == nil {
		t.Fatal("expected error from UnwrapNoteKey with wrong password")
	}
	unwrappedKey, err := alice.UnwrapNoteKey(meta.NoteID, "AliceStrongPass2026!")
	if err != nil {
		t.Fatalf("alice.UnwrapNoteKey: %v", err)
	}
	if len(unwrappedKey) != clientapp.KeySize {
		t.Fatalf("expected %d-byte unwrapped note_key, got %d", clientapp.KeySize, len(unwrappedKey))
	}
	clientapp.ZeroBytes(unwrappedKey)

	// 3c. Re-login syncs updated encrypted_private_key from server if local file is stale.
	bobKeyPath := filepath.Join(bobDir, "keys", "bob.key.enc")
	if err := os.WriteFile(bobKeyPath, []byte("stale-local-key-bytes"), 0o600); err != nil {
		t.Fatalf("corrupt local bob key: %v", err)
	}
	if _, err := bob.Login("bob", "BobStrongPass2026!"); err != nil {
		t.Fatalf("bob re-login: %v", err)
	}

	// 4. Alice shares the note with Bob via E2EE (X25519 ephemeral + HKDF-SHA256).
	sentMeta, err := alice.SendNoteE2EE(meta.NoteID, "bob", "AliceStrongPass2026!", time.Hour)
	if err != nil {
		t.Fatalf("alice.SendNoteE2EE: %v", err)
	}

	// Verify server inbox blob never contains plaintext.
	inboxBlob, err := os.ReadFile(filepath.Join(env.dataDir, "inbox", sentMeta.MessageID+".bin"))
	if err != nil {
		t.Fatalf("read server inbox blob: %v", err)
	}
	if strings.Contains(string(inboxBlob), secretMarker) {
		t.Fatal("SECURITY FAILURE: plaintext sentinel found in server inbox blob")
	}

	// 5. Bob lists inbox, receives & decrypts the E2EE note, and auto-deletes from server.
	items, err := bob.ListInbox()
	if err != nil || len(items) != 1 || items[0].MessageID != sentMeta.MessageID {
		t.Fatalf("bob.ListInbox unexpected: %+v (%v)", items, err)
	}

	recvFile := filepath.Join(workDir, "bob_received.dat")
	if _, err := bob.ReceiveInbox(sentMeta.MessageID, "BobStrongPass2026!", recvFile, true); err != nil {
		t.Fatalf("bob.ReceiveInbox: %v", err)
	}
	gotRecv, err := os.ReadFile(recvFile)
	if err != nil {
		t.Fatalf("ReadFile received: %v", err)
	}
	if !bytes.Equal(gotRecv, payload) {
		t.Fatal("Bob's E2EE decrypted file does not match Alice's original file")
	}

	// Inbox should now be empty after auto-delete.
	itemsAfter, err := bob.ListInbox()
	if err != nil || len(itemsAfter) != 0 {
		t.Fatalf("expected empty inbox after receive+delete, got %+v (%v)", itemsAfter, err)
	}
}

func TestClientLogoutRemovesSessionAndRevokesToken(t *testing.T) {
	env := newTestEnv(t, 10)
	c := clientapp.NewClient(env.ts.URL, t.TempDir())
	c.KDFParams = clientapp.FastKDFParams()

	if _, err := c.Register("alice", "short"); err == nil {
		t.Fatal("expected the client to reject a password shorter than 8 characters")
	}
	if _, err := c.Register("alice", "AliceStrongPass2026!"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := c.Login("alice", "WrongPassword2026!"); err == nil {
		t.Fatal("expected login with a wrong password to fail")
	}
	sess, err := c.Login("alice", "AliceStrongPass2026!")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := c.Logout(); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := c.ListNotes(); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("expected no local session after logout, got %v", err)
	}
	if resp, _ := env.doJSON(t, http.MethodGet, "/api/me", sess.Token, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("copied token still works after logout (%d)", resp.StatusCode)
	}
}
