package share

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"noteshare/internal/storage"
)

func TestGenerateAndVerifyShareID(t *testing.T) {
	svc, err := NewService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	id1, err := svc.GenerateShareID()
	if err != nil {
		t.Fatalf("GenerateShareID: %v", err)
	}
	id2, err := svc.GenerateShareID()
	if err != nil {
		t.Fatalf("GenerateShareID #2: %v", err)
	}
	if id1 == id2 {
		t.Fatalf("expected unique share IDs, got identical %q", id1)
	}
	if !svc.VerifyShareID(id1) {
		t.Fatalf("VerifyShareID(%q) = false, want true", id1)
	}

	// Tamper 1 character in random part and in HMAC part.
	tampered := []byte(id1)
	if tampered[0] == 'a' {
		tampered[0] = 'b'
	} else {
		tampered[0] = 'a'
	}
	if svc.VerifyShareID(string(tampered)) {
		t.Fatalf("expected tampered token to fail VerifyShareID")
	}

	tamperedSig := []byte(id1)
	last := len(tamperedSig) - 1
	if tamperedSig[last] == 'a' {
		tamperedSig[last] = 'b'
	} else {
		tamperedSig[last] = 'a'
	}
	if svc.VerifyShareID(string(tamperedSig)) {
		t.Fatalf("expected tampered HMAC tag to fail VerifyShareID")
	}
	if svc.VerifyShareID("not_valid_format") {
		t.Fatalf("expected malformed share ID to fail VerifyShareID")
	}
}

func TestBuildAndParseShareURL(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	rawURL := BuildShareURL("http://127.0.0.1:8080/", "abc_123", key)
	if !strings.Contains(rawURL, "#k=") {
		t.Fatalf("expected #k= fragment in %q", rawURL)
	}

	baseURL, shareID, gotKey, err := ParseShareURL(rawURL)
	if err != nil {
		t.Fatalf("ParseShareURL: %v", err)
	}
	if baseURL != "http://127.0.0.1:8080" || shareID != "abc_123" {
		t.Fatalf("unexpected parsed URL (%q, %q)", baseURL, shareID)
	}
	if string(gotKey) != string(key) {
		t.Fatalf("parsed key mismatch")
	}

	if _, _, _, err := ParseShareURL("http://127.0.0.1:8080/s/abc_123"); err == nil {
		t.Fatalf("expected error when #k= fragment is missing")
	}
	for _, badScheme := range []string{
		"file:///s/abc_123#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"javascript://host/s/abc_123#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"ftp://127.0.0.1/s/abc_123#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		if _, _, _, err := ParseShareURL(badScheme); err == nil {
			t.Fatalf("expected error for non-http/https scheme %q", badScheme)
		}
	}
}

func TestCleanupGoroutinePurgesExpiredShares(t *testing.T) {
	store, err := storage.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	defer store.Close()

	svc, err := NewService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	if err := store.CreateUser(storage.User{
		ID: "user_1", Username: "alice", PasswordHash: "h", KDFSalt: "s",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := store.CreateNote(storage.Note{
		ID: "note_1234567890abcdef", OwnerID: "user_1", Filename: "a.txt",
		Nonce: "nonce1234567", WrappedKey: "wk", WrappedKeyNonce: "wkn123456789",
	}, []byte("ciphertext")); err != nil {
		t.Fatalf("CreateNote: %v", err)
	}

	shID, _ := svc.GenerateShareID()
	if err := store.CreateShare(storage.Share{
		ID:        shID,
		NoteID:    "note_1234567890abcdef",
		OwnerID:   "user_1",
		ExpiresAt: now.Add(-1 * time.Minute), // already expired
		TokenHMAC: svc.ComputeRecordHMAC(shID, "note_1234567890abcdef", "user_1"),
		CreatedAt: now.Add(-10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := svc.StartCleanup(ctx, store, 15*time.Millisecond)
	defer func() {
		cancel()
		<-done
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := store.GetShare(shID); err == storage.ErrNotFound {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected expired share %q to be purged by cleanup goroutine", shID)
}
