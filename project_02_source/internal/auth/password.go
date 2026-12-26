package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	MinPepperLen   = 16
	X25519KeyBytes = 32
	MinKDFSaltLen  = 16
	MaxKDFSaltLen  = 64
	AuthKeyBytes   = 32

	// maxConcurrentHashes bounds Argon2id memory use to 4 x 64 MiB however many requests arrive.
	maxConcurrentHashes = 4
	// hashQueueTimeout is how long a request may wait for a free Argon2id slot.
	hashQueueTimeout = 10 * time.Second
)

// ErrServerBusy is returned when no Argon2id slot frees up within hashQueueTimeout.
var ErrServerBusy = errors.New("auth: server is busy, try again later")

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)

// Argon2Params defines Argon2id cost parameters.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params returns Argon2id parameters above the OWASP minimum (64 MiB, t=2, p=4).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      64 * 1024,
		Iterations:  2,
		Parallelism: 4,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// PasswordHasher hashes and verifies passwords using Argon2id combined with a server-side pepper.
// The pepper is kept only in server memory (loaded from environment variables) and never persisted to disk.
type PasswordHasher struct {
	pepper    []byte
	params    Argon2Params
	dummyHash string
	slots     chan struct{}
	queueWait time.Duration
}

// NewPasswordHasher creates a PasswordHasher with the given pepper and Argon2id parameters.
func NewPasswordHasher(pepper string, params Argon2Params) (*PasswordHasher, error) {
	if len(pepper) < MinPepperLen {
		return nil, fmt.Errorf("auth: pepper must be at least %d bytes", MinPepperLen)
	}
	if params.Memory == 0 || params.Iterations == 0 || params.Parallelism == 0 || params.SaltLength < 16 || params.KeyLength < 16 {
		return nil, errors.New("auth: invalid Argon2id parameters")
	}

	h := &PasswordHasher{
		pepper:    append([]byte(nil), []byte(pepper)...),
		params:    params,
		slots:     make(chan struct{}, maxConcurrentHashes),
		queueWait: hashQueueTimeout,
	}
	// Precompute a dummy PHC hash so login attempts for unknown users spend comparable CPU time.
	dummy, err := h.Hash("dummy-timing-equalizer-password")
	if err != nil {
		return nil, err
	}
	h.dummyHash = dummy
	return h, nil
}

// idKey runs Argon2id while holding one of the limited concurrency slots.
func (h *PasswordHasher) idKey(input, salt []byte, p Argon2Params) ([]byte, error) {
	timer := time.NewTimer(h.queueWait)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-timer.C:
		return nil, ErrServerBusy
	}
	return argon2.IDKey(input, salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength), nil
}

// FakeKDFSalt returns a stable, unpredictable salt for a username that does not exist, so the
// pre-login endpoint does not reveal which accounts are registered.
func (h *PasswordHasher) FakeKDFSalt(username string) string {
	mac := hmac.New(sha256.New, h.pepper)
	mac.Write([]byte("noteshare-fake-kdf-salt-v1:"))
	mac.Write([]byte(strings.ToLower(username)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:MinKDFSaltLen])
}

// pepperedInput derives a fixed-length domain-separated key input using HMAC-SHA256(pepper, password).
func (h *PasswordHasher) pepperedInput(password string) []byte {
	mac := hmac.New(sha256.New, h.pepper)
	mac.Write([]byte("noteshare-auth-v1:"))
	mac.Write([]byte(password))
	return mac.Sum(nil)
}

// Hash hashes password with a fresh cryptographically random salt and server pepper,
// returning a standard PHC-encoded Argon2id string.
func (h *PasswordHasher) Hash(password string) (string, error) {
	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate salt: %w", err)
	}

	input := h.pepperedInput(password)
	defer zeroBytes(input)

	derived, err := h.idKey(input, salt, h.params)
	if err != nil {
		return "", err
	}
	defer zeroBytes(derived)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(derived)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, h.params.Memory, h.params.Iterations, h.params.Parallelism, b64Salt, b64Hash), nil
}

// Verify checks password against an Argon2id PHC hash string using constant-time comparison.
func (h *PasswordHasher) Verify(password, encodedHash string) (bool, error) {
	params, salt, expectedHash, err := decodePHCHash(encodedHash)
	if err != nil {
		return false, err
	}

	input := h.pepperedInput(password)
	defer zeroBytes(input)

	computed, err := h.idKey(input, salt, params)
	if err != nil {
		return false, err
	}
	defer zeroBytes(computed)

	if subtle.ConstantTimeCompare(computed, expectedHash) == 1 {
		return true, nil
	}
	return false, nil
}

// DummyVerify runs an Argon2id verification against a precomputed dummy hash
// to mitigate username-enumeration timing attacks.
func (h *PasswordHasher) DummyVerify(password string) error {
	_, err := h.Verify(password, h.dummyHash)
	return err
}

func decodePHCHash(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, errors.New("auth: invalid hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Argon2Params{}, nil, nil, errors.New("auth: unsupported argon2 version")
	}

	var mem, iters uint64
	var par uint64
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return Argon2Params{}, nil, nil, errors.New("auth: malformed argon2 params")
		}
		val, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return Argon2Params{}, nil, nil, errors.New("auth: invalid argon2 param value")
		}
		switch pair[0] {
		case "m":
			mem = val
		case "t":
			iters = val
		case "p":
			par = val
		default:
			return Argon2Params{}, nil, nil, errors.New("auth: unknown argon2 param")
		}
	}
	if mem == 0 || iters == 0 || par == 0 || par > 255 {
		return Argon2Params{}, nil, nil, errors.New("auth: out-of-range argon2 params")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return Argon2Params{}, nil, nil, errors.New("auth: invalid hash salt")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 {
		return Argon2Params{}, nil, nil, errors.New("auth: invalid hash digest")
	}

	return Argon2Params{
		Memory:      uint32(mem),
		Iterations:  uint32(iters),
		Parallelism: uint8(par),
		SaltLength:  uint32(len(salt)),
		KeyLength:   uint32(len(hash)),
	}, salt, hash, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ValidateUsername enforces username length and safe character set.
func ValidateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return errors.New("username must be 3-32 characters containing only letters, digits, '.', '_', or '-'")
	}
	return nil
}

// ValidateAuthKey checks that a login credential is a base64-encoded 32-byte auth_key and returns
// its canonical encoding. Password length rules are enforced on the client, because the server
// never receives the password.
func ValidateAuthKey(authKey string) (string, error) {
	raw, err := DecodeBase64Flexible(strings.TrimSpace(authKey))
	if err != nil || len(raw) != AuthKeyBytes {
		return "", fmt.Errorf("auth_key must be a base64-encoded %d-byte key derived on the client", AuthKeyBytes)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeBase64Flexible decodes standard, URL, padded, or raw base64 strings.
func DecodeBase64Flexible(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}

// GenerateRandomID returns a 128-bit cryptographically random hex identifier.
func GenerateRandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// GenerateKDFSalt generates a 16-byte cryptographically random KDF salt encoded in base64url.
func GenerateKDFSalt() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
