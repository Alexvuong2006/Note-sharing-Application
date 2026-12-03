package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"noteshare/internal/storage"
)

var (
	ErrInvalidInput       = errors.New("auth: invalid input")
	ErrUsernameTaken      = errors.New("auth: username already exists")
	ErrInvalidCredentials = errors.New("auth: invalid username or password")
	ErrRateLimited        = errors.New("auth: too many failed login attempts")
)

// RateLimitError wraps ErrRateLimited with a RetryAfter duration.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("too many failed login attempts; retry after %ds", int(e.RetryAfter.Seconds()))
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// RegisterInput contains validated fields for creating a user account.
type RegisterInput struct {
	Username            string
	Password            string
	KDFSalt             string
	PublicKey           string
	EncryptedPrivateKey string
}

// LoginInput contains credentials for user authentication.
type LoginInput struct {
	Username string
	Password string
}

// LoginResult holds the issued JWT and safe user metadata returned upon login.
type LoginResult struct {
	Token     string
	ExpiresAt time.Time
	User      storage.User
}

// Service coordinates user registration, login, JWT management, and brute-force rate limiting.
type Service struct {
	store   storage.Store
	hasher  *PasswordHasher
	tokens  *TokenManager
	limiter *LoginRateLimiter
}

// NewService creates an authentication service.
func NewService(store storage.Store, hasher *PasswordHasher, tokens *TokenManager, limiter *LoginRateLimiter) *Service {
	return &Service{
		store:   store,
		hasher:  hasher,
		tokens:  tokens,
		limiter: limiter,
	}
}

// Tokens exposes the underlying TokenManager for middleware JWT verification.
func (s *Service) Tokens() *TokenManager {
	return s.tokens
}

// Register validates input, hashes the password with Argon2id + salt + pepper, and persists the user.
func (s *Service) Register(in RegisterInput) (storage.User, error) {
	username := strings.TrimSpace(in.Username)
	if err := ValidateUsername(username); err != nil {
		return storage.User{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	if err := ValidatePassword(in.Password); err != nil {
		return storage.User{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}

	kdfSalt := strings.TrimSpace(in.KDFSalt)
	if kdfSalt == "" {
		generated, err := GenerateKDFSalt()
		if err != nil {
			return storage.User{}, fmt.Errorf("generate kdf_salt: %w", err)
		}
		kdfSalt = generated
	} else {
		raw, err := DecodeBase64Flexible(kdfSalt)
		if err != nil || len(raw) < MinKDFSaltLen || len(raw) > MaxKDFSaltLen {
			return storage.User{}, fmt.Errorf("%w: kdf_salt must be base64-encoded %d-%d bytes", ErrInvalidInput, MinKDFSaltLen, MaxKDFSaltLen)
		}
	}

	pubKey := strings.TrimSpace(in.PublicKey)
	if pubKey != "" {
		raw, err := DecodeBase64Flexible(pubKey)
		if err != nil || len(raw) != X25519KeyBytes {
			return storage.User{}, fmt.Errorf("%w: public_key must be a base64-encoded 32-byte X25519 public key", ErrInvalidInput)
		}
	}

	encPriv := strings.TrimSpace(in.EncryptedPrivateKey)
	if encPriv != "" {
		raw, err := DecodeBase64Flexible(encPriv)
		if err != nil || len(raw) > 4096 {
			return storage.User{}, fmt.Errorf("%w: encrypted_private_key must be valid base64 (<= 4096 bytes)", ErrInvalidInput)
		}
	}

	userID, err := GenerateRandomID()
	if err != nil {
		return storage.User{}, fmt.Errorf("generate user id: %w", err)
	}

	pwHash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return storage.User{}, fmt.Errorf("hash password: %w", err)
	}

	user := storage.User{
		ID:                  userID,
		Username:            username,
		PasswordHash:        pwHash,
		KDFSalt:             kdfSalt,
		PublicKey:           pubKey,
		EncryptedPrivateKey: encPriv,
		CreatedAt:           time.Now().UTC(),
	}

	if err := s.store.CreateUser(user); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			return storage.User{}, ErrUsernameTaken
		}
		return storage.User{}, err
	}
	return user, nil
}

// Login authenticates a user with constant-time Argon2id verification and rate limiting.
func (s *Service) Login(in LoginInput, clientIP string) (LoginResult, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" || in.Password == "" {
		return LoginResult{}, fmt.Errorf("%w: username and password are required", ErrInvalidInput)
	}

	ipKey := ""
	if clientIP != "" {
		ipKey = "ip:" + clientIP
	}
	userKey := "user:" + strings.ToLower(username)

	if s.limiter != nil {
		if ok, retry := s.limiter.Allow(ipKey); !ok {
			return LoginResult{}, &RateLimitError{RetryAfter: retry}
		}
		if ok, retry := s.limiter.Allow(userKey); !ok {
			return LoginResult{}, &RateLimitError{RetryAfter: retry}
		}
	}

	user, err := s.store.GetUserByUsername(username)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			// Equalize response timing to prevent username enumeration.
			s.hasher.DummyVerify(in.Password)
			if s.limiter != nil {
				s.limiter.RecordFailure(ipKey)
				s.limiter.RecordFailure(userKey)
			}
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, err
	}

	ok, err := s.hasher.Verify(in.Password, user.PasswordHash)
	if err != nil || !ok {
		if s.limiter != nil {
			s.limiter.RecordFailure(ipKey)
			s.limiter.RecordFailure(userKey)
		}
		return LoginResult{}, ErrInvalidCredentials
	}

	if s.limiter != nil {
		s.limiter.Reset(userKey)
	}

	token, exp, err := s.tokens.Issue(user.ID, user.Username)
	if err != nil {
		return LoginResult{}, err
	}

	return LoginResult{
		Token:     token,
		ExpiresAt: exp,
		User:      user,
	}, nil
}

// UpdateKeys validates and updates a user's X25519 public key and optional encrypted private key.
func (s *Service) UpdateKeys(userID, publicKey, encryptedPrivateKey string) (storage.User, error) {
	pubKey := strings.TrimSpace(publicKey)
	encPriv := strings.TrimSpace(encryptedPrivateKey)
	if pubKey == "" && encPriv == "" {
		return storage.User{}, fmt.Errorf("%w: public_key or encrypted_private_key is required", ErrInvalidInput)
	}
	if pubKey != "" {
		raw, err := DecodeBase64Flexible(pubKey)
		if err != nil || len(raw) != X25519KeyBytes {
			return storage.User{}, fmt.Errorf("%w: public_key must be a base64-encoded 32-byte X25519 public key", ErrInvalidInput)
		}
	}
	if encPriv != "" {
		raw, err := DecodeBase64Flexible(encPriv)
		if err != nil || len(raw) > 4096 {
			return storage.User{}, fmt.Errorf("%w: encrypted_private_key must be valid base64 (<= 4096 bytes)", ErrInvalidInput)
		}
	}
	return s.store.UpdateUserKeys(userID, pubKey, encPriv)
}
