package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// KeySize is the AES-256 symmetric key length in bytes (256 bits).
	KeySize = 32
	// NonceSize is the standard AES-GCM nonce length in bytes (96 bits).
	NonceSize = 12
	// TagSize is the AES-GCM authentication tag length in bytes (128 bits).
	TagSize = 16
)

var (
	// ErrInvalidKeySize is returned when a symmetric key is not 32 bytes (AES-256).
	ErrInvalidKeySize = errors.New("crypto: key must be 32 bytes (AES-256)")
	// ErrInvalidNonceSize is returned when an AES-GCM nonce is not 12 bytes.
	ErrInvalidNonceSize = errors.New("crypto: nonce must be 12 bytes (96-bit GCM)")
	// ErrDecryptionFailed is returned when AES-GCM authentication fails (wrong key, wrong AAD, or tampered data).
	ErrDecryptionFailed = errors.New("crypto: decryption failed (authentication tag mismatch)")
)

// ZeroBytes overwrites all bytes in b with zeros to limit sensitive key residency in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// GenerateKey returns a cryptographically random 256-bit (32-byte) AES key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("crypto: generate key: %w", err)
	}
	return key, nil
}

// GenerateNonce returns a cryptographically random 96-bit (12-byte) AES-GCM nonce.
func GenerateNonce() ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}
	return nonce, nil
}

// NoteAAD returns the domain-separated Additional Authenticated Data bound to a note's ciphertext.
func NoteAAD(noteID string) []byte {
	return []byte("noteshare:note:v1:" + noteID)
}

// KeyWrapAAD returns the domain-separated Additional Authenticated Data bound to a wrapped note key.
func KeyWrapAAD(noteID string) []byte {
	return []byte("noteshare:keywrap:v1:" + noteID)
}

// Encrypt encrypts plaintext with AES-256-GCM using a freshly generated 96-bit random nonce
// and optional Associated Authenticated Data (aad). The returned ciphertext includes the 16-byte GCM tag.
func Encrypt(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	if len(key) != KeySize {
		return nil, nil, ErrInvalidKeySize
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: init gcm: %w", err)
	}

	nonce, err = GenerateNonce()
	if err != nil {
		return nil, nil, err
	}

	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Decrypt authenticates and decrypts an AES-256-GCM ciphertext using key, nonce, and aad.
// Any modification to ciphertext, nonce, tag, or aad causes ErrDecryptionFailed.
func Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonceSize
	}
	if len(ciphertext) < TagSize {
		return nil, ErrDecryptionFailed
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

// EncryptFile reads an arbitrary file from path and encrypts its contents using AES-256-GCM.
func EncryptFile(key []byte, path string, aad []byte) (ciphertext, nonce []byte, err error) {
	plaintext, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: read file %s: %w", path, err)
	}
	defer ZeroBytes(plaintext)

	return Encrypt(key, plaintext, aad)
}

// DecryptToFile decrypts ciphertext using AES-256-GCM and writes the recovered plaintext to outPath.
func DecryptToFile(key, nonce, ciphertext, aad []byte, outPath string) error {
	plaintext, err := Decrypt(key, nonce, ciphertext, aad)
	if err != nil {
		return err
	}
	defer ZeroBytes(plaintext)

	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("crypto: create output dir: %w", err)
		}
	}
	if err := os.WriteFile(outPath, plaintext, 0o600); err != nil {
		return fmt.Errorf("crypto: write decrypted file %s: %w", outPath, err)
	}
	return nil
}
