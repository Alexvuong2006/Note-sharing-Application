package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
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

	allowed := func(keys ...string) bool {
		release, _ := limiter.Reserve(keys...)
		return release != nil
	}

	for i := 0; i < 3; i++ {
		if !allowed("user:alice") {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if release, retry := limiter.Reserve("user:alice"); release != nil || retry <= 0 {
		t.Fatalf("expected block after 3 attempts, got allowed=%v retry=%v", release != nil, retry)
	}
	// One blocked key blocks the whole reservation and must not consume the other key's slots.
	if allowed("ip:10.0.0.9", "user:alice") {
		t.Fatal("expected reservation to fail when one key is blocked")
	}
	limiter.mu.Lock()
	ipAttempts := len(limiter.attempts["ip:10.0.0.9"])
	limiter.mu.Unlock()
	if ipAttempts != 0 {
		t.Fatalf("blocked reservation consumed %d slots of another key", ipAttempts)
	}

	// Advancing past window unblocks.
	now = now.Add(61 * time.Second)
	if !allowed("user:alice") {
		t.Fatal("expected allow after sliding window expired")
	}

	// Releasing gives the slot back, but only once.
	first, _ := limiter.Reserve("user:carol")
	allowed("user:carol")
	allowed("user:carol")
	first()
	first()
	if !allowed("user:carol") {
		t.Fatal("expected a released slot to be reusable")
	}
	if allowed("user:carol") {
		t.Fatal("releasing twice must not free two slots")
	}

	// Reset clears attempts immediately.
	for i := 0; i < 3; i++ {
		allowed("user:bob")
	}
	limiter.Reset("user:bob")
	if !allowed("user:bob") {
		t.Fatal("expected allow after Reset")
	}

	// Periodic sweep evicts expired entries from other keys.
	allowed("ip:10.0.0.1")
	now = now.Add(2 * time.Minute)
	allowed("ip:10.0.0.2")
	limiter.mu.Lock()
	_, staleStillPresent := limiter.attempts["ip:10.0.0.1"]
	limiter.mu.Unlock()
	if staleStillPresent {
		t.Fatal("expected stale key ip:10.0.0.1 to be swept")
	}
}

func randomKeyB64(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func newTestService(t *testing.T, maxAttempts int) (*Service, *storage.FileStore) {
	t.Helper()
	store, err := storage.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	hasher, err := NewPasswordHasher("test-pepper-at-least-16-bytes!", testArgonParams())
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	tokens, err := NewTokenManager("test-jwt-secret-at-least-32-bytes-long!", time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	return NewService(store, hasher, tokens, NewLoginRateLimiter(maxAttempts, time.Minute)), store
}

func TestAuthServiceRegisterAndLogin(t *testing.T) {
	svc, _ := newTestService(t, 3)
	authKey, wrongKey := randomKeyB64(t, 32), randomKeyB64(t, 32)
	salt, pubB64 := randomKeyB64(t, 16), randomKeyB64(t, 32)

	bad := []struct {
		name string
		in   RegisterInput
	}{
		{"short public key", RegisterInput{Username: "alice", AuthKey: authKey, KDFSalt: salt, PublicKey: randomKeyB64(t, 9)}},
		{"raw password instead of auth_key", RegisterInput{Username: "alice", AuthKey: "StrongPass123!", KDFSalt: salt}},
		{"missing salt", RegisterInput{Username: "alice", AuthKey: authKey}},
	}
	for _, tc := range bad {
		if _, err := svc.Register(tc.in, ""); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: expected ErrInvalidInput, got %v", tc.name, err)
		}
	}

	// Padded standard base64 is accepted but stored in the canonical form.
	pubRaw, _ := base64.RawURLEncoding.DecodeString(pubB64)
	padded := base64.StdEncoding.EncodeToString(pubRaw)
	user, err := svc.Register(RegisterInput{Username: "alice", AuthKey: authKey, KDFSalt: salt, PublicKey: padded}, "")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.KDFSalt != salt || user.PublicKey != pubB64 {
		t.Fatalf("unexpected registered user: %+v", user)
	}

	updated, err := svc.UpdateKeys(user.ID, authKey, padded, "", "")
	if err != nil || updated.PublicKey != pubB64 {
		t.Fatalf("UpdateKeys stored %q, %v; want %q", updated.PublicKey, err, pubB64)
	}

	// Duplicate username rejected.
	if _, err := svc.Register(RegisterInput{Username: "ALICE", AuthKey: wrongKey, KDFSalt: salt}, ""); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("expected ErrUsernameTaken, got %v", err)
	}

	// Successful logins do not count towards the limit.
	for i := 0; i < 5; i++ {
		if _, err := svc.Login(LoginInput{Username: "alice", AuthKey: authKey}, "127.0.0.1"); err != nil {
			t.Fatalf("valid login %d: %v", i+1, err)
		}
	}
	// 3 wrong keys trigger rate limit on 4th attempt.
	for i := 0; i < 3; i++ {
		if _, err := svc.Login(LoginInput{Username: "alice", AuthKey: wrongKey}, "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials on attempt %d, got %v", i+1, err)
		}
	}
	if _, err := svc.Login(LoginInput{Username: "alice", AuthKey: authKey}, "127.0.0.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

func TestParallelLoginsCannotBypassRateLimit(t *testing.T) {
	const maxAttempts, requests = 3, 30
	svc, _ := newTestService(t, maxAttempts)
	if _, err := svc.Register(RegisterInput{Username: "alice", AuthKey: randomKeyB64(t, 32), KDFSalt: randomKeyB64(t, 16)}, ""); err != nil {
		t.Fatalf("Register: %v", err)
	}
	wrongKey := randomKeyB64(t, 32)

	var checked, limited atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.Login(LoginInput{Username: "alice", AuthKey: wrongKey}, "127.0.0.1")
			switch {
			case errors.Is(err, ErrInvalidCredentials):
				checked.Add(1)
			case errors.Is(err, ErrRateLimited):
				limited.Add(1)
			default:
				t.Errorf("unexpected login result: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if checked.Load() != maxAttempts || limited.Load() != requests-maxAttempts {
		t.Fatalf("checked=%d limited=%d, want %d and %d", checked.Load(), limited.Load(), maxAttempts, requests-maxAttempts)
	}
}

func TestHasherRefusesWorkWhenAllSlotsAreBusy(t *testing.T) {
	h, err := NewPasswordHasher("test-pepper-at-least-16-bytes!", testArgonParams())
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	h.queueWait = 10 * time.Millisecond
	for i := 0; i < maxConcurrentHashes; i++ {
		h.slots <- struct{}{}
	}
	if _, err := h.Hash("credential"); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("expected ErrServerBusy, got %v", err)
	}
	<-h.slots
	if _, err := h.Hash("credential"); err != nil {
		t.Fatalf("expected Hash to work once a slot is free, got %v", err)
	}

	// A registration refused because the server is busy does not use up the caller's only attempt.
	svc, _ := newTestService(t, 3)
	svc.hasher = h
	svc.SetRegisterLimiter(NewLoginRateLimiter(1, time.Minute))
	in := RegisterInput{Username: "alice", AuthKey: randomKeyB64(t, 32), KDFSalt: randomKeyB64(t, 16)}
	h.slots <- struct{}{}
	if _, err := svc.Register(in, "127.0.0.1"); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("expected ErrServerBusy, got %v", err)
	}
	<-h.slots
	if _, err := svc.Register(in, "127.0.0.1"); err != nil {
		t.Fatalf("Register after a busy reply: %v", err)
	}
}

func TestLegacyAccountMigratesOnlyOnRequest(t *testing.T) {
	svc, store := newTestService(t, 10)
	const password = "OldPassword2026!"
	legacyHash, err := svc.hasher.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if err := store.CreateUser(storage.User{ID: "u1", Username: "old", PasswordHash: legacyHash, KDFSalt: randomKeyB64(t, 16)}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	authKey := randomKeyB64(t, 32)

	if _, err := svc.Login(LoginInput{Username: "old", AuthKey: authKey}, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected a normal login to fail before migration, got %v", err)
	}
	if _, err := svc.Login(LoginInput{Username: "old", AuthKey: authKey, LegacyPassword: "wrong"}, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected migration with a wrong password to fail, got %v", err)
	}
	if _, err := svc.Login(LoginInput{Username: "old", AuthKey: authKey, LegacyPassword: password}, ""); err != nil {
		t.Fatalf("migration login: %v", err)
	}
	if _, err := svc.Login(LoginInput{Username: "old", AuthKey: authKey}, ""); err != nil {
		t.Fatalf("login with auth_key after migration: %v", err)
	}
	// Once migrated, the old password no longer works as a credential.
	if _, err := svc.Login(LoginInput{Username: "old", AuthKey: randomKeyB64(t, 32), LegacyPassword: password}, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected the raw password to be useless after migration, got %v", err)
	}
}
