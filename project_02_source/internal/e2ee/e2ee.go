package e2ee

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	appcrypto "noteshare/internal/crypto"
)

const (
	// PublicKeySize is the X25519 public key length in bytes (256 bits).
	PublicKeySize = 32
	// PrivateKeySize is the X25519 private key length in bytes (256 bits).
	PrivateKeySize = 32
	// SessionKeySize is the derived AES-256 session key length in bytes.
	SessionKeySize = appcrypto.KeySize
)

var (
	// ErrInvalidPublicKey is returned when a peer public key is not a valid 32-byte X25519 key.
	ErrInvalidPublicKey = errors.New("e2ee: invalid X25519 public key")
	// ErrInvalidPrivateKey is returned when a private key cannot be parsed or decrypted.
	ErrInvalidPrivateKey = errors.New("e2ee: invalid X25519 private key")
	// ErrInvalidEnvelope is returned when an E2EE message envelope is malformed or fails authentication.
	ErrInvalidEnvelope = errors.New("e2ee: invalid or corrupted E2EE envelope")
)

// Envelope contains all cryptographic fields needed to transmit or decrypt an E2EE shared note.
type Envelope struct {
	MessageID          string
	EphemeralPublicKey []byte
	EncryptedNoteKey   []byte
	KeyNonce           []byte
	Ciphertext         []byte
	Nonce              []byte
}

// GenerateIdentityKeyPair generates a new long-term X25519 keypair for a user.
func GenerateIdentityKeyPair() (*ecdh.PrivateKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("e2ee: generate X25519 keypair: %w", err)
	}
	return priv, nil
}

// ParsePublicKey parses a raw 32-byte X25519 public key.
func ParsePublicKey(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	return pub, nil
}

// ParsePrivateKey parses a raw 32-byte X25519 private key.
func ParsePrivateKey(raw []byte) (*ecdh.PrivateKey, error) {
	if len(raw) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	return priv, nil
}

func privateKeyAAD(username string) []byte {
	return []byte("noteshare:x25519-privkey:v1:" + strings.ToLower(strings.TrimSpace(username)))
}

func e2eeKeyAAD(messageID string) []byte {
	return []byte("noteshare:e2ee-key:v1:" + messageID)
}

func e2eePayloadAAD(messageID string) []byte {
	return []byte("noteshare:e2ee-payload:v1:" + messageID)
}

// SealPrivateKey encrypts a user's X25519 private key under masterKey using AES-256-GCM.
// Output format: nonce (12 bytes) || ciphertext (32 bytes + 16-byte GCM tag = 60 bytes total).
func SealPrivateKey(masterKey []byte, priv *ecdh.PrivateKey, username string) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidPrivateKey
	}
	rawPriv := priv.Bytes()
	defer appcrypto.ZeroBytes(rawPriv)

	ct, nonce, err := appcrypto.Encrypt(masterKey, rawPriv, privateKeyAAD(username))
	if err != nil {
		return nil, fmt.Errorf("e2ee: encrypt private key: %w", err)
	}

	sealed := make([]byte, 0, len(nonce)+len(ct))
	sealed = append(sealed, nonce...)
	sealed = append(sealed, ct...)
	return sealed, nil
}

// OpenPrivateKey decrypts a sealed X25519 private key (nonce || ciphertext) using masterKey.
func OpenPrivateKey(masterKey, sealed []byte, username string) (*ecdh.PrivateKey, error) {
	if len(sealed) < appcrypto.NonceSize+PrivateKeySize+appcrypto.TagSize {
		return nil, ErrInvalidPrivateKey
	}
	nonce := sealed[:appcrypto.NonceSize]
	ct := sealed[appcrypto.NonceSize:]

	rawPriv, err := appcrypto.Decrypt(masterKey, nonce, ct, privateKeyAAD(username))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	defer appcrypto.ZeroBytes(rawPriv)

	return ParsePrivateKey(rawPriv)
}

// SaveEncryptedPrivateKey writes the encrypted private key blob to disk with 0600 permissions.
func SaveEncryptedPrivateKey(path string, sealed []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("e2ee: create key directory: %w", err)
		}
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return fmt.Errorf("e2ee: save encrypted private key: %w", err)
	}
	return nil
}

// LoadEncryptedPrivateKey reads an encrypted private key blob from disk.
func LoadEncryptedPrivateKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("e2ee: load encrypted private key: %w", err)
	}
	return data, nil
}

// DeriveSessionKey computes X25519(priv, peerPub) and derives a unique 256-bit session key
// via HKDF-SHA256 bound to (ephemeralPub || recipientPub) as salt and messageID as info.
// The intermediate ECDH shared secret is wiped from memory before returning.
// The caller MUST call appcrypto.ZeroBytes on the returned session key immediately after use.
func DeriveSessionKey(
	priv *ecdh.PrivateKey,
	peerPub *ecdh.PublicKey,
	ephemeralPubBytes []byte,
	recipientPubBytes []byte,
	messageID string,
) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidPrivateKey
	}
	if peerPub == nil {
		return nil, ErrInvalidPublicKey
	}
	if len(ephemeralPubBytes) != PublicKeySize || len(recipientPubBytes) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	sharedSecret, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("e2ee: X25519 key agreement failed: %w", err)
	}
	defer appcrypto.ZeroBytes(sharedSecret)

	salt := make([]byte, 0, len(ephemeralPubBytes)+len(recipientPubBytes))
	salt = append(salt, ephemeralPubBytes...)
	salt = append(salt, recipientPubBytes...)

	info := "noteshare:e2ee:v1:" + messageID
	sessionKey, err := hkdf.Key(sha256.New, sharedSecret, salt, info, SessionKeySize)
	if err != nil {
		return nil, fmt.Errorf("e2ee: HKDF-SHA256 key derivation failed: %w", err)
	}
	return sessionKey, nil
}

// EncryptForRecipient creates a fresh ephemeral X25519 keypair, derives a one-time session_key
// with recipientPub using X25519 + HKDF-SHA256, encrypts a fresh 256-bit note_key under session_key,
// and encrypts plaintext under note_key with AES-256-GCM.
// Both the ephemeral session_key and note_key are zeroized before returning.
func EncryptForRecipient(recipientPubBytes []byte, messageID string, plaintext []byte) (Envelope, error) {
	recipientPub, err := ParsePublicKey(recipientPubBytes)
	if err != nil {
		return Envelope{}, err
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, fmt.Errorf("e2ee: generate ephemeral keypair: %w", err)
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()

	sessionKey, err := DeriveSessionKey(ephPriv, recipientPub, ephPubBytes, recipientPubBytes, messageID)
	if err != nil {
		return Envelope{}, err
	}
	defer appcrypto.ZeroBytes(sessionKey)

	noteKey, err := appcrypto.GenerateKey()
	if err != nil {
		return Envelope{}, err
	}
	defer appcrypto.ZeroBytes(noteKey)

	encNoteKey, keyNonce, err := appcrypto.WrapKey(sessionKey, noteKey, e2eeKeyAAD(messageID))
	if err != nil {
		return Envelope{}, fmt.Errorf("e2ee: encrypt note key with session key: %w", err)
	}

	ciphertext, nonce, err := appcrypto.Encrypt(noteKey, plaintext, e2eePayloadAAD(messageID))
	if err != nil {
		return Envelope{}, fmt.Errorf("e2ee: encrypt payload: %w", err)
	}

	return Envelope{
		MessageID:          messageID,
		EphemeralPublicKey: ephPubBytes,
		EncryptedNoteKey:   encNoteKey,
		KeyNonce:           keyNonce,
		Ciphertext:         ciphertext,
		Nonce:              nonce,
	}, nil
}

// DecryptFromSender recovers the one-time session_key using recipientPriv and env.EphemeralPublicKey,
// decrypts the note_key (if wrapped) and the note plaintext, and wipes all key material immediately.
func DecryptFromSender(recipientPriv *ecdh.PrivateKey, env Envelope) ([]byte, error) {
	if recipientPriv == nil {
		return nil, ErrInvalidPrivateKey
	}
	ephPub, err := ParsePublicKey(env.EphemeralPublicKey)
	if err != nil {
		return nil, err
	}
	recipientPubBytes := recipientPriv.PublicKey().Bytes()

	sessionKey, err := DeriveSessionKey(recipientPriv, ephPub, env.EphemeralPublicKey, recipientPubBytes, env.MessageID)
	if err != nil {
		return nil, err
	}
	defer appcrypto.ZeroBytes(sessionKey)

	if len(env.EncryptedNoteKey) > 0 {
		noteKey, err := appcrypto.UnwrapKey(sessionKey, env.KeyNonce, env.EncryptedNoteKey, e2eeKeyAAD(env.MessageID))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
		}
		defer appcrypto.ZeroBytes(noteKey)

		plaintext, err := appcrypto.Decrypt(noteKey, env.Nonce, env.Ciphertext, e2eePayloadAAD(env.MessageID))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
		}
		return plaintext, nil
	}

	// Direct-encryption fallback when encrypted_note_key is omitted.
	plaintext, err := appcrypto.Decrypt(sessionKey, env.Nonce, env.Ciphertext, e2eePayloadAAD(env.MessageID))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	return plaintext, nil
}
