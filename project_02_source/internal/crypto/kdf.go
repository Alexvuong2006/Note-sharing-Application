package crypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// DefaultKDFSaltSize is the default 128-bit random salt length for client master key derivation.
	DefaultKDFSaltSize = 16
	// MinKDFSaltSize is the minimum accepted salt length in bytes.
	MinKDFSaltSize = 16
	// MaxKDFSaltSize is the maximum accepted salt length in bytes.
	MaxKDFSaltSize = 64
	// MasterKeySize is the derived 256-bit master key length in bytes.
	MasterKeySize = KeySize
	// AuthKeySize is the length of the login credential derived from master_key.
	AuthKeySize = 32

	authKeyInfo = "noteshare:auth-key:v1"
)

// KDFParams configures Argon2id parameters for deriving a client's master_key from their password.
type KDFParams struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	KeyLength   uint32
}

// DefaultKDFParams returns Argon2id parameters above the OWASP minimum (64 MiB, t=2, p=4, 32-byte key).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Memory:      64 * 1024,
		Iterations:  2,
		Parallelism: 4,
		KeyLength:   MasterKeySize,
	}
}

// GenerateKDFSalt generates a cryptographically random 16-byte KDF salt.
func GenerateKDFSalt() ([]byte, error) {
	salt := make([]byte, DefaultKDFSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("crypto: generate kdf salt: %w", err)
	}
	return salt, nil
}

// DeriveMasterKey derives a 256-bit master_key from password and salt using Argon2id.
// The caller MUST call ZeroBytes on the returned slice as soon as it is no longer needed.
func DeriveMasterKey(password string, salt []byte, params KDFParams) ([]byte, error) {
	if password == "" {
		return nil, errors.New("crypto: password must not be empty")
	}
	if len(salt) < MinKDFSaltSize || len(salt) > MaxKDFSaltSize {
		return nil, fmt.Errorf("crypto: kdf salt must be %d-%d bytes", MinKDFSaltSize, MaxKDFSaltSize)
	}
	if params.Memory == 0 || params.Iterations == 0 || params.Parallelism == 0 || params.KeyLength != MasterKeySize {
		return nil, errors.New("crypto: invalid Argon2id KDF parameters")
	}

	pwBytes := []byte(password)
	defer ZeroBytes(pwBytes)

	masterKey := argon2.IDKey(pwBytes, salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
	return masterKey, nil
}

// DeriveMasterKeyDefault derives a 256-bit master_key using DefaultKDFParams.
func DeriveMasterKeyDefault(password string, salt []byte) ([]byte, error) {
	return DeriveMasterKey(password, salt, DefaultKDFParams())
}

// DeriveAuthKey derives the login credential sent to the server from master_key using HKDF-SHA256.
// HKDF is one-way, so the server can verify auth_key without being able to recover master_key;
// neither the password nor master_key ever leaves the client.
func DeriveAuthKey(masterKey []byte) ([]byte, error) {
	if len(masterKey) != MasterKeySize {
		return nil, ErrInvalidKeySize
	}
	authKey, err := hkdf.Key(sha256.New, masterKey, nil, authKeyInfo, AuthKeySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive auth_key: %w", err)
	}
	return authKey, nil
}

// WrapKey encrypts a 256-bit note_key under masterKey using AES-256-GCM with optional AAD.
func WrapKey(masterKey, noteKey, aad []byte) (wrappedKey, nonce []byte, err error) {
	if len(masterKey) != KeySize {
		return nil, nil, ErrInvalidKeySize
	}
	if len(noteKey) != KeySize {
		return nil, nil, errors.New("crypto: note key must be 32 bytes")
	}
	return Encrypt(masterKey, noteKey, aad)
}

// UnwrapKey decrypts a wrapped 256-bit note_key using masterKey, nonce, and aad.
// The caller MUST call ZeroBytes on the returned note_key after use.
func UnwrapKey(masterKey, nonce, wrappedKey, aad []byte) ([]byte, error) {
	if len(masterKey) != KeySize {
		return nil, ErrInvalidKeySize
	}
	noteKey, err := Decrypt(masterKey, nonce, wrappedKey, aad)
	if err != nil {
		return nil, err
	}
	if len(noteKey) != KeySize {
		ZeroBytes(noteKey)
		return nil, ErrDecryptionFailed
	}
	return noteKey, nil
}
