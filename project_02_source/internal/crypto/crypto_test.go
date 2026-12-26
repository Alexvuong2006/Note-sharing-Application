package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fastTestKDFParams() KDFParams {
	return KDFParams{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		KeyLength:   MasterKeySize,
	}
}

func TestAESGCMRoundTripAndArbitraryFile(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer ZeroBytes(key)

	aad := NoteAAD("note_unit_test_0001")
	plaintext := []byte("Top secret note content with UTF-8: Mật mã học Nhóm 10!")

	ct, nonce, err := Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Fatalf("expected %d-byte nonce, got %d", NonceSize, len(nonce))
	}
	if bytes.Contains(ct, plaintext) {
		t.Fatal("ciphertext must not contain plaintext")
	}

	recovered, err := Decrypt(key, nonce, ct, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(recovered, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}

	// Test arbitrary binary file (including null bytes and random bytes).
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "sample.bin")
	outPath := filepath.Join(tmpDir, "recovered.bin")
	binData := make([]byte, 4096)
	if _, err := rand.Read(binData); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(inPath, binData, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	fileCT, fileNonce, err := EncryptFile(key, inPath, aad)
	if err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	if err := DecryptToFile(key, fileNonce, fileCT, aad, outPath); err != nil {
		t.Fatalf("DecryptToFile: %v", err)
	}
	gotBin, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(gotBin, binData) {
		t.Fatal("decrypted binary file does not match original")
	}
}

func TestAESGCMDetectsWrongKeyTamperingAndWrongAAD(t *testing.T) {
	key, _ := GenerateKey()
	wrongKey, _ := GenerateKey()
	defer ZeroBytes(key)
	defer ZeroBytes(wrongKey)

	aad := NoteAAD("note_aad_check_0001")
	ct, nonce, err := Encrypt(key, []byte("integrity test payload"), aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Wrong key -> ErrDecryptionFailed.
	if _, err := Decrypt(wrongKey, nonce, ct, aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong key, got %v", err)
	}

	// Wrong AAD -> ErrDecryptionFailed.
	if _, err := Decrypt(key, nonce, ct, NoteAAD("different_note_id")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong AAD, got %v", err)
	}

	// Flip 1 bit in ciphertext -> ErrDecryptionFailed.
	tamperedCT := append([]byte(nil), ct...)
	tamperedCT[0] ^= 0x01
	if _, err := Decrypt(key, nonce, tamperedCT, aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ciphertext, got %v", err)
	}

	// Flip 1 bit in nonce -> ErrDecryptionFailed.
	tamperedNonce := append([]byte(nil), nonce...)
	tamperedNonce[len(tamperedNonce)-1] ^= 0x80
	if _, err := Decrypt(key, tamperedNonce, ct, aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered nonce, got %v", err)
	}
}

func TestAESGCMNonceUniqueness(t *testing.T) {
	key, _ := GenerateKey()
	defer ZeroBytes(key)

	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		_, nonce, err := Encrypt(key, []byte("same message"), nil)
		if err != nil {
			t.Fatalf("Encrypt iteration %d: %v", i, err)
		}
		h := hex.EncodeToString(nonce)
		if _, dup := seen[h]; dup {
			t.Fatalf("duplicate nonce detected at iteration %d: %s", i, h)
		}
		seen[h] = struct{}{}
	}
}

func TestMasterKeyDerivationWrapUnwrapAndZeroBytes(t *testing.T) {
	salt, err := GenerateKDFSalt()
	if err != nil {
		t.Fatalf("GenerateKDFSalt: %v", err)
	}

	masterKey, err := DeriveMasterKey("StrongPassword2026!", salt, fastTestKDFParams())
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	wrongMaster, err := DeriveMasterKey("WrongPassword2026!", salt, fastTestKDFParams())
	if err != nil {
		t.Fatalf("DeriveMasterKey wrong: %v", err)
	}
	defer ZeroBytes(wrongMaster)

	noteKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	origNoteKey := append([]byte(nil), noteKey...)

	aad := KeyWrapAAD("note_wrap_test_0001")
	wrapped, nonce, err := WrapKey(masterKey, noteKey, aad)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}

	unwrapped, err := UnwrapKey(masterKey, nonce, wrapped, aad)
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if !bytes.Equal(unwrapped, origNoteKey) {
		t.Fatal("unwrapped note_key does not match original")
	}

	// Wrong master key must fail to unwrap.
	if _, err := UnwrapKey(wrongMaster, nonce, wrapped, aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong master key, got %v", err)
	}

	// ZeroBytes wipes sensitive memory.
	ZeroBytes(masterKey)
	for i, b := range masterKey {
		if b != 0 {
			t.Fatalf("expected zero byte at index %d after ZeroBytes, got %d", i, b)
		}
	}
	ZeroBytes(noteKey)
	ZeroBytes(unwrapped)
}

func TestDeriveAuthKeyIsStableAndSeparateFromMasterKey(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, MasterKeySize)
	a, err := DeriveAuthKey(master)
	if err != nil {
		t.Fatalf("DeriveAuthKey: %v", err)
	}
	b, _ := DeriveAuthKey(master)
	if !bytes.Equal(a, b) || len(a) != AuthKeySize {
		t.Fatal("auth_key must be deterministic and 32 bytes long")
	}
	if bytes.Equal(a, master) {
		t.Fatal("auth_key must differ from master_key")
	}
	other, _ := DeriveAuthKey(bytes.Repeat([]byte{0x43}, MasterKeySize))
	if bytes.Equal(a, other) {
		t.Fatal("different master keys must give different auth keys")
	}
	if _, err := DeriveAuthKey(master[:16]); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}
