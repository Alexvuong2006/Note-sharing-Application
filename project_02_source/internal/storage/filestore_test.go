package storage

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestFileStoreUsersAndPersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	u := User{
		ID:           "user_001",
		Username:     "Alice",
		PasswordHash: "$argon2id$v=19$m=65536,t=2,p=4$salt$hash",
		KDFSalt:      "c2FsdDEyMzQ1Njc4OTAxMjM0",
		PublicKey:    "pubkey1",
	}
	if err := store.CreateUser(u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Case-insensitive duplicate username must fail.
	dup := u
	dup.ID = "user_002"
	dup.Username = "alice"
	if err := store.CreateUser(dup); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for case-insensitive dup, got %v", err)
	}

	// Update keys and verify reload from disk preserves state.
	updated, err := store.UpdateUserKeys("user_001", "pubkey2", "encpriv2")
	if err != nil {
		t.Fatalf("UpdateUserKeys: %v", err)
	}
	if updated.PublicKey != "pubkey2" || updated.EncryptedPrivateKey != "encpriv2" {
		t.Fatalf("unexpected updated user: %+v", updated)
	}
	_ = store.Close()

	reloaded, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("reload FileStore: %v", err)
	}
	got, err := reloaded.GetUserByUsername("ALICE")
	if err != nil {
		t.Fatalf("GetUserByUsername after reload: %v", err)
	}
	if got.ID != "user_001" || got.PublicKey != "pubkey2" || got.EncryptedPrivateKey != "encpriv2" {
		t.Fatalf("reloaded user mismatch: %+v", got)
	}
}

func TestFileStoreNotesCascadeSharesAndPathSafety(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	if err := store.CreateUser(User{ID: "u1", Username: "alice", PasswordHash: "h"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Reject path-traversal note IDs.
	if err := store.CreateNote(Note{ID: "../escape", OwnerID: "u1", Filename: "a.txt"}, []byte("cipher")); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID for path traversal, got %v", err)
	}

	cipherBytes := []byte{0x01, 0x02, 0xde, 0xad, 0xbe, 0xef}
	note := Note{
		ID:              "note_0001",
		OwnerID:         "u1",
		Filename:        "secret.pdf",
		MimeType:        "application/pdf",
		Nonce:           "bm9uY2UxMjM0NTY=",
		WrappedKey:      "d3JhcHBlZA==",
		WrappedKeyNonce: "bm9uY2UxMjM0NTY=",
	}
	if err := store.CreateNote(note, cipherBytes); err != nil {
		t.Fatalf("CreateNote: %v", err)
	}

	gotMeta, gotCipher, err := store.GetNote("note_0001")
	if err != nil {
		t.Fatalf("GetNote: %v", err)
	}
	if gotMeta.SizeBytes != int64(len(cipherBytes)) || !bytes.Equal(gotCipher, cipherBytes) {
		t.Fatalf("ciphertext mismatch: got %x", gotCipher)
	}

	now := time.Now().UTC()
	share := Share{
		ID:        "share_0001",
		NoteID:    "note_0001",
		OwnerID:   "u1",
		ExpiresAt: now.Add(10 * time.Minute),
		MaxViews:  2,
	}
	if err := store.CreateShare(share); err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	// Increment views twice; 3rd must fail with ErrShareUnavailable.
	if s, err := store.IncrementShareViews("share_0001", now); err != nil || s.ViewCount != 1 {
		t.Fatalf("1st IncrementShareViews failed: %+v, %v", s, err)
	}
	if s, err := store.IncrementShareViews("share_0001", now); err != nil || s.ViewCount != 2 {
		t.Fatalf("2nd IncrementShareViews failed: %+v, %v", s, err)
	}
	if _, err := store.IncrementShareViews("share_0001", now); !errors.Is(err, ErrShareUnavailable) {
		t.Fatalf("expected ErrShareUnavailable on 3rd view, got %v", err)
	}

	// Deleting note cascades deletion of its shares.
	if err := store.DeleteNote("note_0001"); err != nil {
		t.Fatalf("DeleteNote: %v", err)
	}
	if _, err := store.GetShare("share_0001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected share to be cascade-deleted, got %v", err)
	}
	if _, _, err := store.GetNote("note_0001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected note to be deleted, got %v", err)
	}
}

func TestFileStorePurgeExpiredAndInbox(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	_ = store.CreateUser(User{ID: "u1", Username: "alice", PasswordHash: "h"})
	_ = store.CreateUser(User{ID: "u2", Username: "bob", PasswordHash: "h"})
	_ = store.CreateNote(Note{ID: "n1", OwnerID: "u1", Filename: "doc.txt"}, []byte("abc"))

	now := time.Now().UTC()
	_ = store.CreateShare(Share{ID: "s_active", NoteID: "n1", OwnerID: "u1", ExpiresAt: now.Add(time.Hour)})
	_ = store.CreateShare(Share{ID: "s_expired", NoteID: "n1", OwnerID: "u1", ExpiresAt: now.Add(-time.Minute)})

	purged, err := store.PurgeExpiredShares(now)
	if err != nil || purged != 1 {
		t.Fatalf("PurgeExpiredShares = (%d, %v), want (1, nil)", purged, err)
	}
	if _, err := store.GetShare("s_active"); err != nil {
		t.Fatalf("active share should remain: %v", err)
	}

	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)
	_ = store.CreateInboxMessage(InboxMessage{ID: "m_old", SenderID: "u1", RecipientID: "u2", Filename: "old.txt", ExpiresAt: &past}, []byte("c1"))
	_ = store.CreateInboxMessage(InboxMessage{ID: "m_new", SenderID: "u1", RecipientID: "u2", Filename: "new.txt", ExpiresAt: &future}, []byte("c2"))

	items, err := store.ListInboxByRecipient("u2", now)
	if err != nil || len(items) != 1 || items[0].ID != "m_new" {
		t.Fatalf("ListInboxByRecipient expected only m_new, got %+v (%v)", items, err)
	}

	meta, err := store.GetInboxMessageMeta("m_new")
	if err != nil || meta.ID != "m_new" || meta.Filename != "new.txt" {
		t.Fatalf("GetInboxMessageMeta unexpected: %+v (%v)", meta, err)
	}
	if _, err := store.GetInboxMessageMeta("../bad"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for invalid message id, got %v", err)
	}

	purgedInbox, err := store.PurgeExpiredInbox(now)
	if err != nil || purgedInbox != 1 {
		t.Fatalf("PurgeExpiredInbox = (%d, %v), want (1, nil)", purgedInbox, err)
	}
}

func TestFileStoreConcurrency(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	_ = store.CreateUser(User{ID: "u1", Username: "alice", PasswordHash: "h"})

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("note_concurrent_%02d", idx)
			if err := store.CreateNote(Note{ID: id, OwnerID: "u1", Filename: "f.txt"}, []byte("payload")); err != nil {
				t.Errorf("CreateNote %s: %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	notes, err := store.ListNotesByOwner("u1")
	if err != nil || len(notes) != 10 {
		t.Fatalf("expected 10 notes after concurrent writes, got %d (%v)", len(notes), err)
	}
}

