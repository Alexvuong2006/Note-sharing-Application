package e2ee

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

const (
	fingerprintDomain  = "noteshare:x25519-fingerprint:v1:"
	safetyNumberDomain = "noteshare:safety-number:v1:"
)

func formatFingerprint128(digest [32]byte) string {
	upper := strings.ToUpper(hex.EncodeToString(digest[:16]))
	var b strings.Builder
	b.Grow(32 + 7)
	for i := 0; i < 32; i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(upper[i : i+4])
	}
	return b.String()
}

func decodePublicKeyBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrInvalidPublicKey
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, ErrInvalidPublicKey
}

// KeyFingerprint computes a deterministic 128-bit domain-separated SHA-256 fingerprint
// formatted as 8 uppercase 4-hex-character groups (e.g. 4F9A-1B2C-...) for out-of-band
// verification of a 32-byte X25519 public key against MITM / key-substitution attacks.
func KeyFingerprint(rawPubKey []byte) (string, error) {
	if _, err := ParsePublicKey(rawPubKey); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(rawPubKey)
	var sum [32]byte
	h.Sum(sum[:0])
	return formatFingerprint128(sum), nil
}

// KeyFingerprintBase64 decodes a base64/base64url X25519 public key and returns its fingerprint.
func KeyFingerprintBase64(pubKeyB64 string) (string, error) {
	raw, err := decodePublicKeyBase64(pubKeyB64)
	if err != nil {
		return "", err
	}
	return KeyFingerprint(raw)
}

// SafetyNumber computes a symmetric 128-bit mutual verification code for a pair of X25519
// public keys. Ordering is canonicalized so SafetyNumber(A, B) == SafetyNumber(B, A).
func SafetyNumber(pubA, pubB []byte) (string, error) {
	if _, err := ParsePublicKey(pubA); err != nil {
		return "", err
	}
	if _, err := ParsePublicKey(pubB); err != nil {
		return "", err
	}
	first, second := pubA, pubB
	if bytes.Compare(pubA, pubB) > 0 {
		first, second = pubB, pubA
	}
	h := sha256.New()
	h.Write([]byte(safetyNumberDomain))
	h.Write(first)
	h.Write(second)
	var sum [32]byte
	h.Sum(sum[:0])
	return formatFingerprint128(sum), nil
}

// SafetyNumberBase64 decodes two base64/base64url X25519 public keys and returns their mutual Safety Number.
func SafetyNumberBase64(pubAB64, pubBB64 string) (string, error) {
	rawA, err := decodePublicKeyBase64(pubAB64)
	if err != nil {
		return "", err
	}
	rawB, err := decodePublicKeyBase64(pubBB64)
	if err != nil {
		return "", err
	}
	return SafetyNumber(rawA, rawB)
}
