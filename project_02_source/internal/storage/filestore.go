package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var validIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// dbSnapshot represents the JSON-serialized metadata state on disk.
type dbSnapshot struct {
	Users  map[string]User         `json:"users"`
	Notes  map[string]Note         `json:"notes"`
	Shares map[string]Share        `json:"shares"`
	Inbox  map[string]InboxMessage `json:"inbox"`

	RevokedTokens map[string]time.Time `json:"revoked_tokens,omitempty"`
}

// FileStore is a concurrency-safe, zero-CGO persistent store backed by an atomically
// written JSON metadata database and binary ciphertext blob files.
type FileStore struct {
	mu       sync.RWMutex
	dataDir  string
	dbPath   string
	blobDir  string
	inboxDir string

	users       map[string]User
	userByLower map[string]string // lowercase username -> user ID
	notes       map[string]Note
	shares      map[string]Share
	inbox       map[string]InboxMessage
	revoked     map[string]time.Time // JWT ID -> token expiry
}

// NewFileStore initializes or loads a FileStore under dataDir.
func NewFileStore(dataDir string) (*FileStore, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("storage: dataDir must not be empty")
	}

	blobDir := filepath.Join(dataDir, "blobs")
	inboxDir := filepath.Join(dataDir, "inbox")
	for _, dir := range []string{dataDir, blobDir, inboxDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("storage: create dir %s: %w", dir, err)
		}
	}

	fs := &FileStore{
		dataDir:     dataDir,
		dbPath:      filepath.Join(dataDir, "db.json"),
		blobDir:     blobDir,
		inboxDir:    inboxDir,
		users:       make(map[string]User),
		userByLower: make(map[string]string),
		notes:       make(map[string]Note),
		shares:      make(map[string]Share),
		inbox:       make(map[string]InboxMessage),
		revoked:     make(map[string]time.Time),
	}

	if err := fs.load(); err != nil {
		return nil, err
	}
	return fs, nil
}

func (fs *FileStore) Close() error {
	return nil
}

func validateID(id string) error {
	if !validIDPattern.MatchString(id) {
		return ErrInvalidID
	}
	return nil
}

func (fs *FileStore) load() error {
	raw, err := os.ReadFile(fs.dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("storage: read db: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}

	var snap dbSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("storage: decode db: %w", err)
	}

	if snap.Users != nil {
		fs.users = snap.Users
		for id, u := range fs.users {
			fs.userByLower[strings.ToLower(u.Username)] = id
		}
	}
	if snap.Notes != nil {
		fs.notes = snap.Notes
	}
	if snap.Shares != nil {
		fs.shares = snap.Shares
	}
	if snap.Inbox != nil {
		fs.inbox = snap.Inbox
	}
	if snap.RevokedTokens != nil {
		fs.revoked = snap.RevokedTokens
	}
	return nil
}

// persistLocked writes metadata atomically via temp file + fsync + rename.
// Caller must hold fs.mu.Lock().
func (fs *FileStore) persistLocked() error {
	snap := dbSnapshot{
		Users:  fs.users,
		Notes:  fs.notes,
		Shares: fs.shares,
		Inbox:  fs.inbox,

		RevokedTokens: fs.revoked,
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("storage: encode db: %w", err)
	}
	return writeFileAtomic(fs.dbPath, data, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("storage: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("storage: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("storage: close temp file: %w", err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		// Best effort on Windows where POSIX mode bits are limited.
		_ = err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("storage: rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

func (fs *FileStore) blobPath(noteID string) string {
	return filepath.Join(fs.blobDir, noteID+".bin")
}

func (fs *FileStore) inboxBlobPath(messageID string) string {
	return filepath.Join(fs.inboxDir, messageID+".bin")
}

// --- Users ---

func (fs *FileStore) CreateUser(u User) error {
	if err := validateID(u.ID); err != nil {
		return err
	}
	lower := strings.ToLower(strings.TrimSpace(u.Username))
	if lower == "" {
		return errors.New("storage: username is empty")
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.users[u.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := fs.userByLower[lower]; exists {
		return ErrAlreadyExists
	}

	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	fs.users[u.ID] = u
	fs.userByLower[lower] = u.ID

	if err := fs.persistLocked(); err != nil {
		delete(fs.users, u.ID)
		delete(fs.userByLower, lower)
		return err
	}
	return nil
}

func (fs *FileStore) GetUserByID(id string) (User, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	u, ok := fs.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (fs *FileStore) GetUserByUsername(username string) (User, error) {
	lower := strings.ToLower(strings.TrimSpace(username))

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	id, ok := fs.userByLower[lower]
	if !ok {
		return User{}, ErrNotFound
	}
	u, ok := fs.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (fs *FileStore) UpdateUserKeys(userID, publicKey, encryptedPrivateKey string) (User, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	u, ok := fs.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	prev := u
	if publicKey != "" {
		u.PublicKey = publicKey
	}
	if encryptedPrivateKey != "" {
		u.EncryptedPrivateKey = encryptedPrivateKey
	}
	fs.users[userID] = u

	if err := fs.persistLocked(); err != nil {
		fs.users[userID] = prev
		return User{}, err
	}
	return u, nil
}

// UpdateUserCredential replaces the stored credential hash and its scheme.
func (fs *FileStore) UpdateUserCredential(userID, passwordHash, authScheme string) (User, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	u, ok := fs.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	prev := u
	u.PasswordHash = passwordHash
	u.AuthScheme = authScheme
	fs.users[userID] = u

	if err := fs.persistLocked(); err != nil {
		fs.users[userID] = prev
		return User{}, err
	}
	return u, nil
}

// --- Revoked tokens ---

// RevokeToken records a JWT ID as revoked until expiresAt. It is persisted so that a server
// restart does not bring a logged-out session back to life.
func (fs *FileStore) RevokeToken(jti string, expiresAt time.Time) error {
	if err := validateID(jti); err != nil {
		return err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.revoked[jti]; exists {
		return nil
	}
	// Stays revoked in memory even if persisting fails: failing closed is safer here.
	fs.revoked[jti] = expiresAt.UTC()
	return fs.persistLocked()
}

// IsTokenRevoked reports whether a JWT ID was revoked by a logout.
func (fs *FileStore) IsTokenRevoked(jti string) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	_, ok := fs.revoked[jti]
	return ok
}

// PurgeExpiredTokenRevocations drops entries whose token has expired on its own.
func (fs *FileStore) PurgeExpiredTokenRevocations(now time.Time) (int, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	removed := make(map[string]time.Time)
	for jti, exp := range fs.revoked {
		if !now.Before(exp) {
			removed[jti] = exp
			delete(fs.revoked, jti)
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := fs.persistLocked(); err != nil {
		for jti, exp := range removed {
			fs.revoked[jti] = exp
		}
		return 0, err
	}
	return len(removed), nil
}

// --- Notes ---

func (fs *FileStore) CreateNote(n Note, ciphertext []byte) error {
	if err := validateID(n.ID); err != nil {
		return err
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.notes[n.ID]; exists {
		return ErrAlreadyExists
	}
	if _, ownerExists := fs.users[n.OwnerID]; !ownerExists {
		return ErrNotFound
	}

	now := time.Now().UTC()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = now
	}
	if n.UpdatedAt.IsZero() {
		n.UpdatedAt = now
	}
	n.SizeBytes = int64(len(ciphertext))

	blobPath := fs.blobPath(n.ID)
	if err := writeFileAtomic(blobPath, ciphertext, 0o600); err != nil {
		return err
	}

	fs.notes[n.ID] = n
	if err := fs.persistLocked(); err != nil {
		delete(fs.notes, n.ID)
		_ = os.Remove(blobPath)
		return err
	}
	return nil
}

func (fs *FileStore) GetNoteMeta(noteID string) (Note, error) {
	if err := validateID(noteID); err != nil {
		return Note{}, ErrNotFound
	}

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	n, ok := fs.notes[noteID]
	if !ok {
		return Note{}, ErrNotFound
	}
	return n, nil
}

func (fs *FileStore) GetNote(noteID string) (Note, []byte, error) {
	if err := validateID(noteID); err != nil {
		return Note{}, nil, ErrNotFound
	}

	fs.mu.RLock()
	n, ok := fs.notes[noteID]
	fs.mu.RUnlock()
	if !ok {
		return Note{}, nil, ErrNotFound
	}

	ciphertext, err := os.ReadFile(fs.blobPath(noteID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Note{}, nil, ErrNotFound
		}
		return Note{}, nil, fmt.Errorf("storage: read note blob: %w", err)
	}
	return n, ciphertext, nil
}

func (fs *FileStore) ListNotesByOwner(ownerID string) ([]Note, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	result := make([]Note, 0)
	for _, n := range fs.notes {
		if n.OwnerID == ownerID {
			result = append(result, n)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result, nil
}

func (fs *FileStore) DeleteNote(noteID string) error {
	if err := validateID(noteID); err != nil {
		return ErrNotFound
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	prevNote, ok := fs.notes[noteID]
	if !ok {
		return ErrNotFound
	}

	// Cascade delete all shares referencing this note.
	removedShares := make(map[string]Share)
	for sid, s := range fs.shares {
		if s.NoteID == noteID {
			removedShares[sid] = s
			delete(fs.shares, sid)
		}
	}
	delete(fs.notes, noteID)

	if err := fs.persistLocked(); err != nil {
		fs.notes[noteID] = prevNote
		for sid, s := range removedShares {
			fs.shares[sid] = s
		}
		return err
	}

	if err := os.Remove(fs.blobPath(noteID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("storage: remove note blob: %w", err)
	}
	return nil
}

// --- Shares ---

func (fs *FileStore) CreateShare(s Share) error {
	if err := validateID(s.ID); err != nil {
		return err
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.shares[s.ID]; exists {
		return ErrAlreadyExists
	}
	if _, noteExists := fs.notes[s.NoteID]; !noteExists {
		return ErrNotFound
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}

	fs.shares[s.ID] = s
	if err := fs.persistLocked(); err != nil {
		delete(fs.shares, s.ID)
		return err
	}
	return nil
}

func (fs *FileStore) GetShare(shareID string) (Share, error) {
	if err := validateID(shareID); err != nil {
		return Share{}, ErrNotFound
	}

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	s, ok := fs.shares[shareID]
	if !ok {
		return Share{}, ErrNotFound
	}
	return s, nil
}

func (fs *FileStore) ListSharesByNote(noteID string) ([]Share, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	result := make([]Share, 0)
	for _, s := range fs.shares {
		if s.NoteID == noteID {
			result = append(result, s)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result, nil
}

func (fs *FileStore) ListSharesByOwner(ownerID string) ([]Share, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	result := make([]Share, 0)
	for _, s := range fs.shares {
		if s.OwnerID == ownerID {
			result = append(result, s)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result, nil
}

func (fs *FileStore) CountActiveSharesByNote(noteID string, now time.Time) (int, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	count := 0
	for _, s := range fs.shares {
		if s.NoteID == noteID && s.IsActive(now) {
			count++
		}
	}
	return count, nil
}

func (fs *FileStore) IncrementShareViews(shareID string, now time.Time) (Share, error) {
	if err := validateID(shareID); err != nil {
		return Share{}, ErrNotFound
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	s, ok := fs.shares[shareID]
	if !ok {
		return Share{}, ErrNotFound
	}
	if !s.IsActive(now) {
		return Share{}, ErrShareUnavailable
	}

	prev := s
	s.ViewCount++
	fs.shares[shareID] = s

	if err := fs.persistLocked(); err != nil {
		fs.shares[shareID] = prev
		return Share{}, err
	}
	return s, nil
}

func (fs *FileStore) RevokeShare(shareID string) error {
	if err := validateID(shareID); err != nil {
		return ErrNotFound
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	s, ok := fs.shares[shareID]
	if !ok {
		return ErrNotFound
	}
	prev := s
	s.Revoked = true
	fs.shares[shareID] = s

	if err := fs.persistLocked(); err != nil {
		fs.shares[shareID] = prev
		return err
	}
	return nil
}

func (fs *FileStore) DeleteShare(shareID string) error {
	if err := validateID(shareID); err != nil {
		return ErrNotFound
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	prev, ok := fs.shares[shareID]
	if !ok {
		return ErrNotFound
	}
	delete(fs.shares, shareID)

	if err := fs.persistLocked(); err != nil {
		fs.shares[shareID] = prev
		return err
	}
	return nil
}

func (fs *FileStore) PurgeExpiredShares(now time.Time) (int, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	removed := make(map[string]Share)
	for id, s := range fs.shares {
		if !s.IsActive(now) {
			removed[id] = s
			delete(fs.shares, id)
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := fs.persistLocked(); err != nil {
		for id, s := range removed {
			fs.shares[id] = s
		}
		return 0, err
	}
	return len(removed), nil
}

// --- E2EE Inbox ---

func (fs *FileStore) CreateInboxMessage(m InboxMessage, ciphertext []byte) error {
	if err := validateID(m.ID); err != nil {
		return err
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.inbox[m.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := fs.users[m.RecipientID]; !exists {
		return ErrNotFound
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	m.SizeBytes = int64(len(ciphertext))

	blobPath := fs.inboxBlobPath(m.ID)
	if err := writeFileAtomic(blobPath, ciphertext, 0o600); err != nil {
		return err
	}

	fs.inbox[m.ID] = m
	if err := fs.persistLocked(); err != nil {
		delete(fs.inbox, m.ID)
		_ = os.Remove(blobPath)
		return err
	}
	return nil
}

func (fs *FileStore) GetInboxMessageMeta(messageID string) (InboxMessage, error) {
	if err := validateID(messageID); err != nil {
		return InboxMessage{}, ErrNotFound
	}

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	m, ok := fs.inbox[messageID]
	if !ok {
		return InboxMessage{}, ErrNotFound
	}
	return m, nil
}

func (fs *FileStore) GetInboxMessage(messageID string) (InboxMessage, []byte, error) {
	if err := validateID(messageID); err != nil {
		return InboxMessage{}, nil, ErrNotFound
	}

	fs.mu.RLock()
	m, ok := fs.inbox[messageID]
	fs.mu.RUnlock()
	if !ok {
		return InboxMessage{}, nil, ErrNotFound
	}

	ciphertext, err := os.ReadFile(fs.inboxBlobPath(messageID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return InboxMessage{}, nil, ErrNotFound
		}
		return InboxMessage{}, nil, fmt.Errorf("storage: read inbox blob: %w", err)
	}
	return m, ciphertext, nil
}

func (fs *FileStore) ListInboxByRecipient(recipientID string, now time.Time) ([]InboxMessage, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	result := make([]InboxMessage, 0)
	for _, m := range fs.inbox {
		if m.RecipientID == recipientID && !m.IsExpired(now) {
			result = append(result, m)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result, nil
}

func (fs *FileStore) DeleteInboxMessage(messageID string) error {
	if err := validateID(messageID); err != nil {
		return ErrNotFound
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	prev, ok := fs.inbox[messageID]
	if !ok {
		return ErrNotFound
	}
	delete(fs.inbox, messageID)

	if err := fs.persistLocked(); err != nil {
		fs.inbox[messageID] = prev
		return err
	}
	if err := os.Remove(fs.inboxBlobPath(messageID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("storage: remove inbox blob: %w", err)
	}
	return nil
}

func (fs *FileStore) PurgeExpiredInbox(now time.Time) (int, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	removed := make(map[string]InboxMessage)
	for id, m := range fs.inbox {
		if m.IsExpired(now) {
			removed[id] = m
			delete(fs.inbox, id)
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := fs.persistLocked(); err != nil {
		for id, m := range removed {
			fs.inbox[id] = m
		}
		return 0, err
	}
	for id := range removed {
		_ = os.Remove(fs.inboxBlobPath(id))
	}
	return len(removed), nil
}
