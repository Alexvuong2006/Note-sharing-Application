package e2ee

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	appcrypto "noteshare/internal/crypto"
)

func TestIdentityKeySealOpenAndDiskStorage(t *testing.T) {
	masterKey, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrongMasterKey, _ := appcrypto.GenerateKey()
	defer appcrypto.ZeroBytes(masterKey)
	defer appcrypto.ZeroBytes(wrongMasterKey)

	priv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair: %v", err)
	}

	sealed, err := SealPrivateKey(masterKey, priv, "alice")
	if err != nil {
		t.Fatalf("SealPrivateKey: %v", err)
	}

	keyPath := filepath.Join(t.TempDir(), "alice.key.enc")
	if err := SaveEncryptedPrivateKey(keyPath, sealed); err != nil {
		t.Fatalf("SaveEncryptedPrivateKey: %v", err)
	}
	loaded, err := LoadEncryptedPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadEncryptedPrivateKey: %v", err)
	}

	opened, err := OpenPrivateKey(masterKey, loaded, "alice")
	if err != nil {
		t.Fatalf("OpenPrivateKey: %v", err)
	}
	if !bytes.Equal(opened.PublicKey().Bytes(), priv.PublicKey().Bytes()) {
		t.Fatal("recovered X25519 keypair public key mismatch")
	}

	// Wrong master key or wrong username AAD must fail.
	if _, err := OpenPrivateKey(wrongMasterKey, loaded, "alice"); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for wrong master key, got %v", err)
	}
	if _, err := OpenPrivateKey(masterKey, loaded, "bob"); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for wrong username AAD, got %v", err)
	}
}

func TestX25519HKDFSessionKeyMatchAndUniqueness(t *testing.T) {
	bobPriv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Bob: %v", err)
	}
	bobPubBytes := bobPriv.PublicKey().Bytes()

	// Session 1
	eph1, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair eph1: %v", err)
	}
	eph1PubBytes := eph1.PublicKey().Bytes()

	aliceSess1, err := DeriveSessionKey(eph1, bobPriv.PublicKey(), eph1PubBytes, bobPubBytes, "msg_session_00001")
	if err != nil {
		t.Fatalf("DeriveSessionKey Alice 1: %v", err)
	}
	bobSess1, err := DeriveSessionKey(bobPriv, eph1.PublicKey(), eph1PubBytes, bobPubBytes, "msg_session_00001")
	if err != nil {
		t.Fatalf("DeriveSessionKey Bob 1: %v", err)
	}
	defer appcrypto.ZeroBytes(aliceSess1)
	defer appcrypto.ZeroBytes(bobSess1)

	if !bytes.Equal(aliceSess1, bobSess1) {
		t.Fatal("Alice and Bob derived different session keys")
	}

	// Session 2 with fresh ephemeral keypair must yield a distinct session key.
	eph2, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair eph2: %v", err)
	}
	eph2PubBytes := eph2.PublicKey().Bytes()
	aliceSess2, err := DeriveSessionKey(eph2, bobPriv.PublicKey(), eph2PubBytes, bobPubBytes, "msg_session_00002")
	if err != nil {
		t.Fatalf("DeriveSessionKey Alice 2: %v", err)
	}
	defer appcrypto.ZeroBytes(aliceSess2)

	if bytes.Equal(aliceSess1, aliceSess2) {
		t.Fatal("two distinct E2EE sessions must not share the same session key")
	}
}

func TestE2EEEncryptDecryptAndTamperRejection(t *testing.T) {
	bobPriv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Bob: %v", err)
	}
	charliePriv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Charlie: %v", err)
	}

	plaintext := []byte("Confidential E2EE message from Alice to Bob")
	env1, err := EncryptForRecipient(bobPriv.PublicKey().Bytes(), "e2ee_msg_00000001", plaintext)
	if err != nil {
		t.Fatalf("EncryptForRecipient 1: %v", err)
	}
	env2, err := EncryptForRecipient(bobPriv.PublicKey().Bytes(), "e2ee_msg_00000002", plaintext)
	if err != nil {
		t.Fatalf("EncryptForRecipient 2: %v", err)
	}

	if bytes.Equal(env1.EphemeralPublicKey, env2.EphemeralPublicKey) {
		t.Fatal("each E2EE transfer must use a fresh ephemeral keypair")
	}
	if bytes.Equal(env1.Ciphertext, env2.Ciphertext) {
		t.Fatal("ciphertexts across two sessions must differ")
	}

	// Bob decrypts successfully.
	got, err := DecryptFromSender(bobPriv, env1)
	if err != nil {
		t.Fatalf("DecryptFromSender Bob: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted E2EE plaintext mismatch: got %q, want %q", got, plaintext)
	}

	// Charlie (wrong recipient) cannot decrypt.
	if _, err := DecryptFromSender(charliePriv, env1); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for wrong recipient, got %v", err)
	}

	// Tampered ciphertext rejected.
	tampered := env1
	tampered.Ciphertext = append([]byte(nil), env1.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xFF
	if _, err := DecryptFromSender(bobPriv, tampered); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for tampered ciphertext, got %v", err)
	}

	// Swapped message_id (AAD/HKDF info mismatch) rejected.
	swappedID := env1
	swappedID.MessageID = "e2ee_msg_tampered"
	if _, err := DecryptFromSender(bobPriv, swappedID); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for swapped message_id, got %v", err)
	}
}

func TestKeyFingerprintAndSymmetricSafetyNumber(t *testing.T) {
	alicePriv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Alice: %v", err)
	}
	bobPriv, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("GenerateIdentityKeyPair Bob: %v", err)
	}
	alicePub := alicePriv.PublicKey().Bytes()
	bobPub := bobPriv.PublicKey().Bytes()

	fpAlice1, err := KeyFingerprint(alicePub)
	if err != nil {
		t.Fatalf("KeyFingerprint Alice: %v", err)
	}
	fpAlice2, err := KeyFingerprint(alicePub)
	if err != nil || fpAlice1 != fpAlice2 {
		t.Fatalf("KeyFingerprint must be deterministic: %q vs %q (%v)", fpAlice1, fpAlice2, err)
	}
	if len(fpAlice1) != 39 { // 8 groups of 4 hex chars + 7 hyphens
		t.Fatalf("unexpected fingerprint length %d: %q", len(fpAlice1), fpAlice1)
	}

	fpBob, err := KeyFingerprint(bobPub)
	if err != nil {
		t.Fatalf("KeyFingerprint Bob: %v", err)
	}
	if fpAlice1 == fpBob {
		t.Fatal("distinct public keys must have distinct fingerprints")
	}

	snAB, err := SafetyNumber(alicePub, bobPub)
	if err != nil {
		t.Fatalf("SafetyNumber(A,B): %v", err)
	}
	snBA, err := SafetyNumber(bobPub, alicePub)
	if err != nil {
		t.Fatalf("SafetyNumber(B,A): %v", err)
	}
	if snAB != snBA {
		t.Fatalf("SafetyNumber must be symmetric: %q != %q", snAB, snBA)
	}

	if _, err := KeyFingerprint([]byte("short")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for invalid length, got %v", err)
	}
}
