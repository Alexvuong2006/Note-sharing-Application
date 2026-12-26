package storage

import (
	"errors"
	"time"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("storage: record not found")
	// ErrAlreadyExists is returned when a unique constraint (ID or username) is violated.
	ErrAlreadyExists = errors.New("storage: record already exists")
	// ErrInvalidID is returned when an identifier contains disallowed characters.
	ErrInvalidID = errors.New("storage: invalid identifier")
	// ErrShareUnavailable is returned when a share is expired, revoked, or exceeded max views.
	ErrShareUnavailable = errors.New("storage: share is expired, revoked, or view limit reached")
)

// Store defines the persistence contract shared across auth, notes, share, and E2EE inbox modules.
type Store interface {
	Close() error

	// Users
	CreateUser(u User) error
	GetUserByID(id string) (User, error)
	GetUserByUsername(username string) (User, error)
	UpdateUserKeys(userID, publicKey, encryptedPrivateKey string) (User, error)
	UpdateUserCredential(userID, passwordHash, authScheme string) (User, error)

	// Revoked JWT IDs (kept until the token would have expired anyway)
	RevokeToken(jti string, expiresAt time.Time) error
	IsTokenRevoked(jti string) bool
	PurgeExpiredTokenRevocations(now time.Time) (int, error)

	// Notes
	CreateNote(n Note, ciphertext []byte) error
	GetNote(noteID string) (Note, []byte, error)
	GetNoteMeta(noteID string) (Note, error)
	ListNotesByOwner(ownerID string) ([]Note, error)
	DeleteNote(noteID string) error

	// Shares (time-limited URL sharing - consumed by internal/share)
	CreateShare(s Share) error
	GetShare(shareID string) (Share, error)
	ListSharesByNote(noteID string) ([]Share, error)
	ListSharesByOwner(ownerID string) ([]Share, error)
	CountActiveSharesByNote(noteID string, now time.Time) (int, error)
	IncrementShareViews(shareID string, now time.Time) (Share, error)
	RevokeShare(shareID string) error
	DeleteShare(shareID string) error
	PurgeExpiredShares(now time.Time) (int, error)

	// E2EE Inbox
	CreateInboxMessage(m InboxMessage, ciphertext []byte) error
	GetInboxMessage(messageID string) (InboxMessage, []byte, error)
	GetInboxMessageMeta(messageID string) (InboxMessage, error)
	ListInboxByRecipient(recipientID string, now time.Time) ([]InboxMessage, error)
	DeleteInboxMessage(messageID string) error
	PurgeExpiredInbox(now time.Time) (int, error)
}
