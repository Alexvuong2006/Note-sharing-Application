package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/e2ee"
)

// RegistrationMaterial contains the client-generated salt and X25519 key material
// sent to POST /api/register. Plaintext passwords and raw private keys are never returned.
type RegistrationMaterial struct {
	AuthKey             string `json:"auth_key"`
	KDFSalt             string `json:"kdf_salt"`
	PublicKey           string `json:"public_key"`
	EncryptedPrivateKey string `json:"encrypted_private_key"`
}

// EncryptedNoteResult holds the JSON-ready fields for POST /api/notes.
type EncryptedNoteResult struct {
	NoteID          string `json:"note_id"`
	Ciphertext      string `json:"ciphertext"`
	Nonce           string `json:"nonce"`
	WrappedKey      string `json:"wrapped_key"`
	WrappedKeyNonce string `json:"wrapped_key_nonce"`
}

// EncryptedE2EEResult holds the JSON-ready fields for POST /api/inbox.
type EncryptedE2EEResult struct {
	MessageID          string `json:"message_id"`
	EphemeralPublicKey string `json:"ephemeral_public_key"`
	EncryptedNoteKey   string `json:"encrypted_note_key"`
	KeyNonce           string `json:"key_nonce"`
	Ciphertext         string `json:"ciphertext"`
	Nonce              string `json:"nonce"`
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}

func generateRandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// DeriveMasterKeyB64 derives the 256-bit Argon2id master_key (64 MiB, t=2, p=4)
// matching the CLI's DefaultKDFParams and returns it as standard base64.
func DeriveMasterKeyB64(password, kdfSaltB64 string) (string, error) {
	return deriveMasterKeyWithParams(password, kdfSaltB64, appcrypto.DefaultKDFParams())
}

func deriveMasterKeyWithParams(password, kdfSaltB64 string, params appcrypto.KDFParams) (string, error) {
	salt, err := decodeBase64Flexible(kdfSaltB64)
	if err != nil {
		return "", fmt.Errorf("invalid kdf_salt: %w", err)
	}
	masterKey, err := appcrypto.DeriveMasterKey(password, salt, params)
	if err != nil {
		return "", err
	}
	defer appcrypto.ZeroBytes(masterKey)
	return base64.StdEncoding.EncodeToString(masterKey), nil
}

// DeriveAuthKeyB64 derives the login credential from master_key (HKDF-SHA256), as in the CLI.
func DeriveAuthKeyB64(masterKeyB64 string) (string, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return "", fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)
	authKey, err := appcrypto.DeriveAuthKey(masterKey)
	if err != nil {
		return "", err
	}
	defer appcrypto.ZeroBytes(authKey)
	return base64.RawURLEncoding.EncodeToString(authKey), nil
}

// GenerateRegistrationMaterial creates a fresh 16-byte kdf_salt, derives master_key,
// generates an X25519 identity keypair, and seals the private key under master_key.
func GenerateRegistrationMaterial(username, password string) (RegistrationMaterial, error) {
	return generateRegistrationMaterialWithParams(username, password, appcrypto.DefaultKDFParams())
}

func generateRegistrationMaterialWithParams(username, password string, params appcrypto.KDFParams) (RegistrationMaterial, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return RegistrationMaterial{}, errors.New("username and password are required")
	}
	salt, err := appcrypto.GenerateKDFSalt()
	if err != nil {
		return RegistrationMaterial{}, err
	}
	masterKey, err := appcrypto.DeriveMasterKey(password, salt, params)
	if err != nil {
		return RegistrationMaterial{}, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	privKey, err := e2ee.GenerateIdentityKeyPair()
	if err != nil {
		return RegistrationMaterial{}, err
	}
	sealedPriv, err := e2ee.SealPrivateKey(masterKey, privKey, username)
	if err != nil {
		return RegistrationMaterial{}, err
	}

	authKey, err := appcrypto.DeriveAuthKey(masterKey)
	if err != nil {
		return RegistrationMaterial{}, err
	}
	defer appcrypto.ZeroBytes(authKey)

	return RegistrationMaterial{
		AuthKey:             base64.RawURLEncoding.EncodeToString(authKey),
		KDFSalt:             base64.RawURLEncoding.EncodeToString(salt),
		PublicKey:           base64.RawURLEncoding.EncodeToString(privKey.PublicKey().Bytes()),
		EncryptedPrivateKey: base64.StdEncoding.EncodeToString(sealedPriv),
	}, nil
}

// EncryptNote encrypts plaintext with a fresh 256-bit note_key (AES-256-GCM + NoteAAD)
// and wraps note_key under masterKeyB64 (AES-256-GCM + KeyWrapAAD), wiping all keys.
func EncryptNote(masterKeyB64, noteID string, plaintext []byte) (EncryptedNoteResult, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return EncryptedNoteResult{}, fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)

	noteID = strings.TrimSpace(noteID)
	if noteID == "" {
		noteID, err = generateRandomID()
		if err != nil {
			return EncryptedNoteResult{}, fmt.Errorf("generate note_id: %w", err)
		}
	}

	noteKey, err := appcrypto.GenerateKey()
	if err != nil {
		return EncryptedNoteResult{}, err
	}
	defer appcrypto.ZeroBytes(noteKey)

	ct, nonce, err := appcrypto.Encrypt(noteKey, plaintext, appcrypto.NoteAAD(noteID))
	if err != nil {
		return EncryptedNoteResult{}, err
	}
	wrappedKey, wrappedNonce, err := appcrypto.WrapKey(masterKey, noteKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return EncryptedNoteResult{}, err
	}

	return EncryptedNoteResult{
		NoteID:          noteID,
		Ciphertext:      base64.StdEncoding.EncodeToString(ct),
		Nonce:           base64.StdEncoding.EncodeToString(nonce),
		WrappedKey:      base64.StdEncoding.EncodeToString(wrappedKey),
		WrappedKeyNonce: base64.StdEncoding.EncodeToString(wrappedNonce),
	}, nil
}

// DecryptNote unwraps note_key using masterKeyB64 and decrypts ciphertext with AES-256-GCM.
func DecryptNote(masterKeyB64, noteID string, ciphertext []byte, nonceB64, wrappedKeyB64, wrappedKeyNonceB64 string) ([]byte, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return nil, fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)

	nonce, err := decodeBase64Flexible(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}
	wrappedKey, err := decodeBase64Flexible(wrappedKeyB64)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped_key: %w", err)
	}
	wrappedKeyNonce, err := decodeBase64Flexible(wrappedKeyNonceB64)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped_key_nonce: %w", err)
	}

	noteKey, err := appcrypto.UnwrapKey(masterKey, wrappedKeyNonce, wrappedKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return nil, fmt.Errorf("unwrap note_key failed: %w", err)
	}
	defer appcrypto.ZeroBytes(noteKey)

	plaintext, err := appcrypto.Decrypt(noteKey, nonce, ciphertext, appcrypto.NoteAAD(noteID))
	if err != nil {
		return nil, fmt.Errorf("decrypt note failed: %w", err)
	}
	return plaintext, nil
}

// UnwrapNoteKeyB64URL unwraps a note's 256-bit key and returns it as unpadded base64url
// ready to embed in the client-only URL fragment (#k=<base64url>).
func UnwrapNoteKeyB64URL(masterKeyB64, noteID, wrappedKeyB64, wrappedKeyNonceB64 string) (string, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return "", fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)

	wrappedKey, err := decodeBase64Flexible(wrappedKeyB64)
	if err != nil {
		return "", fmt.Errorf("invalid wrapped_key: %w", err)
	}
	wrappedKeyNonce, err := decodeBase64Flexible(wrappedKeyNonceB64)
	if err != nil {
		return "", fmt.Errorf("invalid wrapped_key_nonce: %w", err)
	}

	noteKey, err := appcrypto.UnwrapKey(masterKey, wrappedKeyNonce, wrappedKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return "", fmt.Errorf("unwrap note_key failed: %w", err)
	}
	defer appcrypto.ZeroBytes(noteKey)

	return base64.RawURLEncoding.EncodeToString(noteKey), nil
}

// DecryptWithRawKey decrypts a shared note using a raw base64/base64url-encoded 256-bit note_key
// extracted from the URL fragment (#k=...).
func DecryptWithRawKey(noteKeyB64, noteID string, ciphertext []byte, nonceB64 string) ([]byte, error) {
	noteKey, err := decodeBase64Flexible(noteKeyB64)
	if err != nil {
		return nil, fmt.Errorf("invalid note_key: %w", err)
	}
	defer appcrypto.ZeroBytes(noteKey)

	nonce, err := decodeBase64Flexible(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}

	plaintext, err := appcrypto.Decrypt(noteKey, nonce, ciphertext, appcrypto.NoteAAD(noteID))
	if err != nil {
		return nil, fmt.Errorf("decrypt shared note failed: %w", err)
	}
	return plaintext, nil
}

// EncryptE2EE encrypts plaintext for recipientPubB64 using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM.
func EncryptE2EE(recipientPubB64, messageID string, plaintext []byte) (EncryptedE2EEResult, error) {
	recipientPub, err := decodeBase64Flexible(recipientPubB64)
	if err != nil {
		return EncryptedE2EEResult{}, fmt.Errorf("invalid recipient public_key: %w", err)
	}
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		messageID, err = generateRandomID()
		if err != nil {
			return EncryptedE2EEResult{}, fmt.Errorf("generate message_id: %w", err)
		}
	}

	env, err := e2ee.EncryptForRecipient(recipientPub, messageID, plaintext)
	if err != nil {
		return EncryptedE2EEResult{}, err
	}

	return EncryptedE2EEResult{
		MessageID:          env.MessageID,
		EphemeralPublicKey: base64.RawURLEncoding.EncodeToString(env.EphemeralPublicKey),
		EncryptedNoteKey:   base64.StdEncoding.EncodeToString(env.EncryptedNoteKey),
		KeyNonce:           base64.StdEncoding.EncodeToString(env.KeyNonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(env.Ciphertext),
		Nonce:              base64.StdEncoding.EncodeToString(env.Nonce),
	}, nil
}

// DecryptE2EE unlocks the recipient's sealed X25519 private key using masterKeyB64,
// derives the one-time session key, decrypts the E2EE envelope, and wipes all keys.
func DecryptE2EE(
	masterKeyB64, username, sealedPrivB64 string,
	messageID, ephPubB64, encNoteKeyB64, keyNonceB64 string,
	ciphertext []byte, nonceB64 string,
) ([]byte, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return nil, fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)

	sealedPriv, err := decodeBase64Flexible(sealedPrivB64)
	if err != nil {
		return nil, fmt.Errorf("invalid encrypted_private_key: %w", err)
	}
	privKey, err := e2ee.OpenPrivateKey(masterKey, sealedPriv, username)
	if err != nil {
		return nil, fmt.Errorf("unlock private key failed: %w", err)
	}

	ephPub, err := decodeBase64Flexible(ephPubB64)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral_public_key: %w", err)
	}
	nonce, err := decodeBase64Flexible(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}

	var encNoteKey, keyNonce []byte
	if strings.TrimSpace(encNoteKeyB64) != "" {
		encNoteKey, err = decodeBase64Flexible(encNoteKeyB64)
		if err != nil {
			return nil, fmt.Errorf("invalid encrypted_note_key: %w", err)
		}
		keyNonce, err = decodeBase64Flexible(keyNonceB64)
		if err != nil {
			return nil, fmt.Errorf("invalid key_nonce: %w", err)
		}
	}

	return e2ee.DecryptFromSender(privKey, e2ee.Envelope{
		MessageID:          messageID,
		EphemeralPublicKey: ephPub,
		EncryptedNoteKey:   encNoteKey,
		KeyNonce:           keyNonce,
		Ciphertext:         ciphertext,
		Nonce:              nonce,
	})
}

// VerifiedOwnKeyResult holds the user's X25519 public key and fingerprint
// derived directly from their decrypted private key (never blindly trusting server).
type VerifiedOwnKeyResult struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

// VerifyOwnPublicKey decrypts the user's sealed X25519 private key under masterKeyB64,
// derives the true public key locally, checks it matches serverPubB64 (if provided),
// and returns the verified public key + 128-bit fingerprint.
func VerifyOwnPublicKey(masterKeyB64, username, sealedPrivB64, serverPubB64 string) (VerifiedOwnKeyResult, error) {
	masterKey, err := decodeBase64Flexible(masterKeyB64)
	if err != nil {
		return VerifiedOwnKeyResult{}, fmt.Errorf("invalid master_key: %w", err)
	}
	defer appcrypto.ZeroBytes(masterKey)

	sealedPriv, err := decodeBase64Flexible(sealedPrivB64)
	if err != nil {
		return VerifiedOwnKeyResult{}, fmt.Errorf("invalid encrypted_private_key: %w", err)
	}
	privKey, err := e2ee.OpenPrivateKey(masterKey, sealedPriv, username)
	if err != nil {
		return VerifiedOwnKeyResult{}, fmt.Errorf("unlock private key failed: %w", err)
	}
	derivedPub := privKey.PublicKey().Bytes()
	if strings.TrimSpace(serverPubB64) != "" {
		serverPub, err := decodeBase64Flexible(serverPubB64)
		if err != nil || subtle.ConstantTimeCompare(derivedPub, serverPub) != 1 {
			return VerifiedOwnKeyResult{}, errors.New("MITM warning: server public_key does not match decrypted X25519 private key")
		}
	}
	fp, err := e2ee.KeyFingerprint(derivedPub)
	if err != nil {
		return VerifiedOwnKeyResult{}, err
	}
	return VerifiedOwnKeyResult{
		PublicKey:   base64.RawURLEncoding.EncodeToString(derivedPub),
		Fingerprint: fp,
	}, nil
}

// KeyFingerprintB64 returns the deterministic 128-bit X25519 public key fingerprint
// matching the Go CLI (e2ee.KeyFingerprintBase64).
func KeyFingerprintB64(pubB64 string) (string, error) {
	return e2ee.KeyFingerprintBase64(pubB64)
}

// SafetyNumberB64 returns the symmetric 128-bit mutual Safety Number for two X25519 public keys.
func SafetyNumberB64(pubAB64, pubBB64 string) (string, error) {
	return e2ee.SafetyNumberBase64(pubAB64, pubBB64)
}
