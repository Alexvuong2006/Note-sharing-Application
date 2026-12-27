package auth

import (
	"encoding/base64"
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
	ErrRateLimited        = errors.New("auth: too many attempts")
)

// RateLimitError wraps ErrRateLimited with a RetryAfter duration.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("too many attempts; retry after %ds", int(e.RetryAfter.Seconds()))
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// RegisterInput contains validated fields for creating a user account.
type RegisterInput struct {
	Username            string
	AuthKey             string
	KDFSalt             string
	PublicKey           string
	EncryptedPrivateKey string
}

// LoginInput contains credentials for user authentication.
type LoginInput struct {
	Username string
	AuthKey  string
	// LegacyPassword is only sent when the user explicitly asks to migrate an account created
	// before auth_key existed. It is ignored for accounts already using auth_key.
	LegacyPassword string
}

// LoginResult holds the issued JWT and safe user metadata returned upon login.
type LoginResult struct {
	Token     string
	ExpiresAt time.Time
	User      storage.User
}

// Service coordinates user registration, login, JWT management, and brute-force rate limiting.
type Service struct {
	store           storage.Store
	hasher          *PasswordHasher
	tokens          *TokenManager
	limiter         *LoginRateLimiter
	registerLimiter *LoginRateLimiter
}

// NewService creates an authentication service.
func NewService(store storage.Store, hasher *PasswordHasher, tokens *TokenManager, limiter *LoginRateLimiter) *Service {
	if tokens != nil {
		tokens.SetRevocationList(store)
	}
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

// SetRegisterLimiter limits how many registrations one client IP may submit per window.
func (s *Service) SetRegisterLimiter(limiter *LoginRateLimiter) {
	s.registerLimiter = limiter
}

// KDFSalt returns the salt a client needs to derive master_key and auth_key before logging in.
// Unknown usernames get a stable fake salt instead of an error.
func (s *Service) KDFSalt(username string) (string, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	user, err := s.store.GetUserByUsername(username)
	if errors.Is(err, storage.ErrNotFound) {
		return s.hasher.FakeKDFSalt(username), nil
	}
	if err != nil {
		return "", err
	}
	return user.KDFSalt, nil
}

// Logout revokes the presented token so it cannot be used again before it expires.
func (s *Service) Logout(claims *Claims) error {
	if claims == nil || claims.ID == "" || claims.ExpiresAt == nil {
		return ErrInvalidToken
	}
	return s.store.RevokeToken(claims.ID, claims.ExpiresAt.Time)
}

// Register validates input, hashes auth_key with Argon2id + salt + pepper, and persists the user.
func (s *Service) Register(in RegisterInput, clientIP string) (storage.User, error) {
	username := strings.TrimSpace(in.Username)
	if err := ValidateUsername(username); err != nil {
		return storage.User{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	authKey, err := ValidateAuthKey(in.AuthKey)
	if err != nil {
		return storage.User{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}

	// auth_key only makes sense together with the salt it was derived from.
	saltRaw, err := DecodeBase64Flexible(strings.TrimSpace(in.KDFSalt))
	if err != nil || len(saltRaw) < MinKDFSaltLen || len(saltRaw) > MaxKDFSaltLen {
		return storage.User{}, fmt.Errorf("%w: kdf_salt must be base64-encoded %d-%d bytes", ErrInvalidInput, MinKDFSaltLen, MaxKDFSaltLen)
	}
	// Same encoding as FakeKDFSalt, so the format does not give away which users exist.
	kdfSalt := base64.RawURLEncoding.EncodeToString(saltRaw)

	pubKey := strings.TrimSpace(in.PublicKey)
	if pubKey != "" {
		raw, err := DecodeBase64Flexible(pubKey)
		if err != nil || len(raw) != X25519KeyBytes {
			return storage.User{}, fmt.Errorf("%w: public_key must be a base64-encoded 32-byte X25519 public key", ErrInvalidInput)
		}
		// One encoding for every client, so clients can compare pinned keys as text.
		pubKey = base64.RawURLEncoding.EncodeToString(raw)
	}

	encPriv := strings.TrimSpace(in.EncryptedPrivateKey)
	if encPriv != "" {
		raw, err := DecodeBase64Flexible(encPriv)
		if err != nil || len(raw) > 4096 {
			return storage.User{}, fmt.Errorf("%w: encrypted_private_key must be valid base64 (<= 4096 bytes)", ErrInvalidInput)
		}
	}

	release := func() {}
	if s.registerLimiter != nil && clientIP != "" {
		var retry time.Duration
		if release, retry = s.registerLimiter.Reserve("register:" + clientIP); release == nil {
			return storage.User{}, &RateLimitError{RetryAfter: retry}
		}
	}

	userID, err := GenerateRandomID()
	if err != nil {
		return storage.User{}, fmt.Errorf("generate user id: %w", err)
	}

	pwHash, err := s.hasher.Hash(authKey)
	if err != nil {
		if errors.Is(err, ErrServerBusy) {
			release()
		}
		return storage.User{}, fmt.Errorf("hash password: %w", err)
	}

	user := storage.User{
		ID:                  userID,
		Username:            username,
		PasswordHash:        pwHash,
		AuthScheme:          storage.AuthSchemeSplitKey,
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

// reserveLogin counts one login attempt against the client IP and the username.
func (s *Service) reserveLogin(username, clientIP string) (func(), error) {
	if s.limiter == nil {
		return func() {}, nil
	}
	ipKey := ""
	if clientIP != "" {
		ipKey = "ip:" + clientIP
	}
	release, retry := s.limiter.Reserve(ipKey, userLimiterKey(username))
	if release == nil {
		return nil, &RateLimitError{RetryAfter: retry}
	}
	return release, nil
}

func userLimiterKey(username string) string {
	return "user:" + strings.ToLower(username)
}

// Login authenticates a user with constant-time Argon2id verification and rate limiting.
func (s *Service) Login(in LoginInput, clientIP string) (LoginResult, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return LoginResult{}, fmt.Errorf("%w: username is required", ErrInvalidInput)
	}
	authKey, err := ValidateAuthKey(in.AuthKey)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}

	release, err := s.reserveLogin(username, clientIP)
	if err != nil {
		return LoginResult{}, err
	}

	user, err := s.store.GetUserByUsername(username)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			// Equalize response timing to prevent username enumeration.
			if err := s.hasher.DummyVerify(authKey); errors.Is(err, ErrServerBusy) {
				release()
				return LoginResult{}, err
			}
			return LoginResult{}, ErrInvalidCredentials
		}
		release()
		return LoginResult{}, err
	}

	migrating := user.AuthScheme == "" && in.LegacyPassword != ""
	credential := authKey
	if migrating {
		credential = in.LegacyPassword
	}

	ok, err := s.hasher.Verify(credential, user.PasswordHash)
	if errors.Is(err, ErrServerBusy) {
		release()
		return LoginResult{}, err
	}
	if err != nil || !ok {
		return LoginResult{}, ErrInvalidCredentials
	}

	release()
	if s.limiter != nil {
		s.limiter.Reset(userLimiterKey(username))
	}

	if migrating {
		newHash, err := s.hasher.Hash(authKey)
		if err != nil {
			return LoginResult{}, err
		}
		user, err = s.store.UpdateUserCredential(user.ID, newHash, storage.AuthSchemeSplitKey)
		if err != nil {
			return LoginResult{}, err
		}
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
// It requires auth_key again: a stolen JWT alone must not be enough to replace someone's identity key.
func (s *Service) UpdateKeys(userID, authKey, publicKey, encryptedPrivateKey, clientIP string) (storage.User, error) {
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
		// One encoding for every client, so clients can compare pinned keys as text.
		pubKey = base64.RawURLEncoding.EncodeToString(raw)
	}
	if encPriv != "" {
		raw, err := DecodeBase64Flexible(encPriv)
		if err != nil || len(raw) > 4096 {
			return storage.User{}, fmt.Errorf("%w: encrypted_private_key must be valid base64 (<= 4096 bytes)", ErrInvalidInput)
		}
	}

	canonicalKey, err := ValidateAuthKey(authKey)
	if err != nil {
		return storage.User{}, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	user, err := s.store.GetUserByID(userID)
	if err != nil {
		return storage.User{}, err
	}
	release, err := s.reserveLogin(user.Username, clientIP)
	if err != nil {
		return storage.User{}, err
	}
	ok, err := s.hasher.Verify(canonicalKey, user.PasswordHash)
	if errors.Is(err, ErrServerBusy) {
		release()
		return storage.User{}, err
	}
	if err != nil || !ok {
		return storage.User{}, ErrInvalidCredentials
	}
	release()
	return s.store.UpdateUserKeys(userID, pubKey, encPriv)
}
