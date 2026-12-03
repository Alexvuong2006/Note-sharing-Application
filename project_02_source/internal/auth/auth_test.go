package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"noteshare/internal/storage"
)

func testArgonParams() Argon2Params {
	// Lightweight parameters solely to keep unit tests fast while exercising full Argon2id code path.
	return Argon2Params{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func TestPasswordHasherSaltPepperAndConstantTimeVerify(t *testing.T) {
	if _, err := NewPasswordHasher("short", testArgonParams()); err == nil {
		t.Fatal("expected error for short pepper")
	}

	h1, err := NewPasswordHasher("server-pepper-one-1234567890", testArgonParams())
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	h2, err := NewPasswordHasher("server-pepper-two-0987654321", testArgonParams())
	if err != nil {
		t.Fatalf("NewPasswordHasher h2: %v", err)
	}

	hashA, err := h1.Hash("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("Hash A: %v", err)
	}
	hashB, err := h1.Hash("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("Hash B: %v", err)
	}
	if !strings.HasPrefix(hashA, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC hash format: %s", hashA)
	}
	if hashA == hashB {
		t.Fatal("two hashes of identical password must differ due to random salt")
	}

	if ok, err := h1.Verify("CorrectHorseBatteryStaple!", hashA); err != nil || !ok {
		t.Fatalf("expected valid password to verify, got ok=%v err=%v", ok, err)
	}
	if ok, err := h1.Verify("WrongPassword!", hashA); err != nil || ok {
		t.Fatalf("expected wrong password to fail, got ok=%v err=%v", ok, err)
	}
	// Wrong server pepper must fail verification even with correct password.
	if ok, err := h2.Verify("CorrectHorseBatteryStaple!", hashA); err != nil || ok {
		t.Fatalf("expected wrong pepper to fail verification, got ok=%v err=%v", ok, err)
	}
	// Malformed hash must return error.
	if _, err := h1.Verify("anything", "$bcrypt$invalid"); err == nil {
		t.Fatal("expected error on non-argon2id hash")
	}
}

func TestTokenManagerIssueVerifyExpiryAndAlgorithmCheck(t *testing.T) {
	secret := "super-secret-jwt-signing-key-32-bytes-minimum!"
	if _, err := NewTokenManager("too-short", time.Hour); err == nil {
		t.Fatal("expected error for short JWT secret")
	}

	tm, err := NewTokenManager(secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	fixedNow := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	tm.SetClock(func() time.Time { return fixedNow })

	tok, exp, err := tm.Issue("user-123", "alice")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !exp.Equal(fixedNow.Add(15 * time.Minute)) {
		t.Fatalf("unexpected exp: %v", exp)
	}

	claims, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("Verify valid token: %v", err)
	}
	if claims.Subject != "user-123" || claims.Username != "alice" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Expired token must be rejected.
	tm.SetClock(func() time.Time { return fixedNow.Add(16 * time.Minute) })
	if _, err := tm.Verify(tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired JWT, got %v", err)
	}

	// Reset clock and test wrong algorithm (alg: none and HS384).
	tm.SetClock(func() time.Time { return fixedNow })

	noneToken := jwt.NewWithClaims(jwt.SigningMethodNone, Claims{
		Username: "alice",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    JWTIssuer,
			Subject:   "user-123",
			ExpiresAt: jwt.NewNumericDate(fixedNow.Add(time.Hour)),
		},
	})
	noneStr, _ := noneToken.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := tm.Verify(noneStr); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for alg=none, got %v", err)
	}

	hs384Token := jwt.NewWithClaims(jwt.SigningMethodHS384, Claims{
		Username: "alice",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    JWTIssuer,
			Subject:   "user-123",
			ExpiresAt: jwt.NewNumericDate(fixedNow.Add(time.Hour)),
		},
	})
	hs384Str, _ := hs384Token.SignedString([]byte(secret))
	if _, err := tm.Verify(hs384Str); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for HS384, got %v", err)
	}

	// Token signed with different secret must be rejected.
	otherTM, _ := NewTokenManager("another-completely-different-secret-32-bytes!", time.Hour)
	otherTM.SetClock(func() time.Time { return fixedNow })
	forged, _, _ := otherTM.Issue("user-123", "alice")
	if _, err := tm.Verify(forged); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for forged signature, got %v", err)
	}
}

func TestLoginRateLimiterWindowAndReset(t *testing.T) {
	limiter := NewLoginRateLimiter(3, time.Minute)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	limiter.SetClock(func() time.Time { return now })

	for i := 0; i < 3; i++ {
		if ok, _ := limiter.Allow("user:alice"); !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		limiter.RecordFailure("user:alice")
	}
	if ok, retry := limiter.Allow("user:alice"); ok || retry <= 0 {
		t.Fatalf("expected block after 3 failures, got ok=%v retry=%v", ok, retry)
	}

	// Advancing past window unblocks.
	now = now.Add(61 * time.Second)
	if ok, _ := limiter.Allow("user:alice"); !ok {
		t.Fatal("expected allow after sliding window expired")
	}

	// Reset clears failures immediately.
	limiter.RecordFailure("user:bob")
	limiter.RecordFailure("user:bob")
	limiter.RecordFailure("user:bob")
	limiter.Reset("user:bob")
	if ok, _ := limiter.Allow("user:bob"); !ok {
		t.Fatal("expected allow after Reset")
	}

	// Periodic sweep evicts expired entries from other keys.
	limiter.RecordFailure("ip:10.0.0.1")
	now = now.Add(2 * time.Minute)
	limiter.RecordFailure("ip:10.0.0.2")
	limiter.mu.Lock()
	_, staleStillPresent := limiter.attempts["ip:10.0.0.1"]
	limiter.mu.Unlock()
	if staleStillPresent {
		t.Fatal("expected stale key ip:10.0.0.1 to be swept")
	}
}

func TestAuthServiceRegisterAndLogin(t *testing.T) {
	store, err := storage.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	hasher, _ := NewPasswordHasher("test-pepper-at-least-16-bytes!", testArgonParams())
	tokens, _ := NewTokenManager("test-jwt-secret-at-least-32-bytes-long!", time.Hour)
	limiter := NewLoginRateLimiter(3, time.Minute)
	svc := NewService(store, hasher, tokens, limiter)

	pubRaw := make([]byte, 32)
	_, _ = rand.Read(pubRaw)
	pubB64 := base64.RawURLEncoding.EncodeToString(pubRaw)

	// Invalid public key length rejected.
	if _, err := svc.Register(RegisterInput{
		Username:  "alice",
		Password:  "StrongPass123!",
		PublicKey: base64.RawURLEncoding.EncodeToString([]byte("too-short")),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad public_key, got %v", err)
	}

	user, err := svc.Register(RegisterInput{
		Username:  "alice",
		Password:  "StrongPass123!",
		PublicKey: pubB64,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.KDFSalt == "" || user.PublicKey != pubB64 {
		t.Fatalf("unexpected registered user: %+v", user)
	}

	// Duplicate username rejected.
	if _, err := svc.Register(RegisterInput{Username: "ALICE", Password: "AnotherPassword123!"}); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("expected ErrUsernameTaken, got %v", err)
	}

	// 3 wrong passwords trigger rate limit on 4th attempt.
	for i := 0; i < 3; i++ {
		if _, err := svc.Login(LoginInput{Username: "alice", Password: "WrongPassword!"}, "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials on attempt %d, got %v", i+1, err)
		}
	}
	if _, err := svc.Login(LoginInput{Username: "alice", Password: "StrongPass123!"}, "127.0.0.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

