package storage

import "time"

// AuthSchemeSplitKey marks accounts that log in with a client-derived auth_key.
const AuthSchemeSplitKey = "hkdf-auth-key-v1"

// User represents a registered account stored on the server.
// PasswordHash is an Argon2id PHC string computed from (credential + server pepper).
// With AuthScheme == AuthSchemeSplitKey the credential is auth_key, derived by the client via
// HKDF, so the server never sees the password. An empty AuthScheme marks a legacy account
// whose hash was computed from the raw password.
type User struct {
	ID                  string    `json:"id"`
	Username            string    `json:"username"`
	PasswordHash        string    `json:"password_hash"`
	AuthScheme          string    `json:"auth_scheme,omitempty"`
	KDFSalt             string    `json:"kdf_salt"`
	PublicKey           string    `json:"public_key,omitempty"`
	EncryptedPrivateKey string    `json:"encrypted_private_key,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
}

// Note represents metadata for a client-encrypted note.
// Raw ciphertext bytes are stored as a binary blob file under <data_dir>/blobs/<id>.bin.
type Note struct {
	ID              string    `json:"id"`
	OwnerID         string    `json:"owner_id"`
	Filename        string    `json:"filename"`
	MimeType        string    `json:"mime_type"`
	Nonce           string    `json:"nonce"`
	WrappedKey      string    `json:"wrapped_key"`
	WrappedKeyNonce string    `json:"wrapped_key_nonce"`
	SizeBytes       int64     `json:"size_bytes"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Share represents time-limited URL sharing metadata for a note (used by internal/share).
// The decryption key is never stored here; it lives only in the URL fragment (#k=...).
type Share struct {
	ID          string    `json:"id"`
	NoteID      string    `json:"note_id"`
	OwnerID     string    `json:"owner_id"`
	ExpiresAt   time.Time `json:"expires_at"`
	MaxViews    int       `json:"max_views"`
	ViewCount   int       `json:"view_count"`
	RequireAuth bool      `json:"require_auth"`
	Revoked     bool      `json:"revoked"`
	TokenHMAC   string    `json:"token_hmac,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// IsActive returns true if the share has not been revoked, is not expired,
// and has not reached MaxViews (when MaxViews > 0).
func (s Share) IsActive(now time.Time) bool {
	if s.Revoked {
		return false
	}
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return false
	}
	if s.MaxViews > 0 && s.ViewCount >= s.MaxViews {
		return false
	}
	return true
}

// InboxMessage represents an end-to-end encrypted (Diffie-Hellman) note sent between users.
// Raw ciphertext bytes are stored under <data_dir>/inbox/<id>.bin.
type InboxMessage struct {
	ID                 string     `json:"id"`
	SenderID           string     `json:"sender_id"`
	SenderUsername     string     `json:"sender_username"`
	RecipientID        string     `json:"recipient_id"`
	RecipientUsername  string     `json:"recipient_username"`
	NoteID             string     `json:"note_id,omitempty"`
	Filename           string     `json:"filename"`
	MimeType           string     `json:"mime_type"`
	EphemeralPublicKey string     `json:"ephemeral_public_key"`
	EncryptedNoteKey   string     `json:"encrypted_note_key,omitempty"`
	KeyNonce           string     `json:"key_nonce,omitempty"`
	Nonce              string     `json:"nonce"`
	SizeBytes          int64      `json:"size_bytes"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

// IsExpired reports whether the inbox message has passed its optional expiration time.
func (m InboxMessage) IsExpired(now time.Time) bool {
	return m.ExpiresAt != nil && !m.ExpiresAt.IsZero() && !now.Before(*m.ExpiresAt)
}
