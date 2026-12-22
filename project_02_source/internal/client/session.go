package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Session stores non-secret local client state (JWT and public metadata).
// Plaintext passwords, master_key, note_key, and raw private keys are NEVER stored here.
type Session struct {
	ServerURL           string    `json:"server_url"`
	UserID              string    `json:"user_id"`
	Username            string    `json:"username"`
	Token               string    `json:"token"`
	ExpiresAt           time.Time `json:"expires_at"`
	KDFSalt             string    `json:"kdf_salt"`
	PublicKey           string    `json:"public_key,omitempty"`
	PublicKeyVerified   bool      `json:"public_key_verified,omitempty"`
	EncryptedPrivateKey string    `json:"encrypted_private_key,omitempty"`
}

// DefaultConfigDir returns ~/.noteshare (or ./.noteshare if home dir cannot be resolved).
func DefaultConfigDir() string {
	if env := strings.TrimSpace(os.Getenv("NOTESHARE_CONFIG_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".noteshare"
	}
	return filepath.Join(home, ".noteshare")
}

// SessionPath returns the path to session.json inside configDir.
func SessionPath(configDir string) string {
	return filepath.Join(configDir, "session.json")
}

// PrivateKeyPath returns the local path for a user's master_key-encrypted X25519 private key.
func PrivateKeyPath(configDir, username string) string {
	safe := strings.ToLower(strings.TrimSpace(username))
	return filepath.Join(configDir, "keys", safe+".key.enc")
}

// SaveSession persists session metadata to disk with 0600 permissions.
func SaveSession(configDir string, s Session) error {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("client: create config dir: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("client: encode session: %w", err)
	}
	if err := os.WriteFile(SessionPath(configDir), data, 0o600); err != nil {
		return fmt.Errorf("client: write session: %w", err)
	}
	return nil
}

// LoadSession reads the saved session from disk.
func LoadSession(configDir string) (Session, error) {
	raw, err := os.ReadFile(SessionPath(configDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Session{}, errors.New("client: not logged in (run 'login' first)")
		}
		return Session{}, fmt.Errorf("client: read session: %w", err)
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return Session{}, fmt.Errorf("client: decode session: %w", err)
	}
	if s.Token == "" {
		return Session{}, errors.New("client: session has no active JWT token (run 'login' first)")
	}
	return s, nil
}
