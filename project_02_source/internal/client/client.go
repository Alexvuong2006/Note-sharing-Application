package client

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/e2ee"
)

// APIError represents an error JSON envelope returned by the Note-Sharing server.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("server error (%d %s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("server error (%d): %s", e.StatusCode, e.Message)
}

// NoteMeta represents note metadata returned by POST/GET /api/notes.
type NoteMeta struct {
	NoteID       string    `json:"note_id"`
	Filename     string    `json:"filename"`
	MimeType     string    `json:"mime_type"`
	SizeBytes    int64     `json:"size_bytes"`
	ActiveShares int       `json:"active_shares"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// InboxItemMeta represents E2EE inbox item metadata returned by POST/GET /api/inbox.
type InboxItemMeta struct {
	MessageID         string     `json:"message_id"`
	SenderUsername    string     `json:"sender_username"`
	RecipientUsername string     `json:"recipient_username"`
	NoteID            string     `json:"note_id,omitempty"`
	Filename          string     `json:"filename"`
	MimeType          string     `json:"mime_type"`
	SizeBytes         int64      `json:"size_bytes"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`

	// Set locally after sending. RecipientKeyIsNew means the key was pinned on first use and
	// nobody has compared its fingerprint out of band yet.
	RecipientFingerprint string `json:"-"`
	RecipientKeyIsNew    bool   `json:"-"`
}

// ErrServerCopyNotDeleted means a message was received and saved, but its encrypted copy is still
// on the server.
var ErrServerCopyNotDeleted = errors.New("client: message was received but could not be deleted from the server")

const (
	minPasswordLen = 8
	maxPasswordLen = 128
)

// RegisterResult holds the server response from POST /api/register.
type RegisterResult struct {
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	KDFSalt   string    `json:"kdf_salt"`
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
}

// Client handles authenticated HTTP requests and client-side AES-256-GCM / E2EE operations.
type Client struct {
	BaseURL    string
	ConfigDir  string
	HTTPClient *http.Client
	KDFParams  appcrypto.KDFParams
	// Overwrite allows decrypted output to replace an existing file.
	Overwrite bool
}

// New creates a Client targeting baseURL and persisting session/encrypted key files under configDir.
func New(baseURL, configDir string) *Client {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "http://127.0.0.1:8080"
	}
	if strings.TrimSpace(configDir) == "" {
		configDir = DefaultConfigDir()
	}
	return &Client{
		BaseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		ConfigDir: configDir,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		KDFParams: appcrypto.DefaultKDFParams(),
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}

func generateRandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// DoJSON sends an HTTP JSON request to path with an optional Bearer JWT token and decodes the response into out.
func (c *Client) DoJSON(method, path, token string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(reqBody); err != nil {
			return fmt.Errorf("client: encode request body: %w", err)
		}
		bodyReader = &buf
	}

	req, err := http.NewRequest(method, c.BaseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("client: build request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("client: request %s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("client: read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var env struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rawResp, &env); err == nil && (env.Error.Code != "" || env.Error.Message != "") {
			return &APIError{
				StatusCode: resp.StatusCode,
				Code:       env.Error.Code,
				Message:    env.Error.Message,
			}
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(rawResp)),
		}
	}

	if out != nil && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("client: decode response JSON: %w", err)
		}
	}
	return nil
}

// deriveLoginKeys derives master_key and auth_key. Only auth_key may be sent to the server.
func (c *Client) deriveLoginKeys(password string, salt []byte) (masterKey []byte, authKeyB64 string, err error) {
	masterKey, err = appcrypto.DeriveMasterKey(password, salt, c.KDFParams)
	if err != nil {
		return nil, "", fmt.Errorf("client: derive master_key: %w", err)
	}
	authKey, err := appcrypto.DeriveAuthKey(masterKey)
	if err != nil {
		appcrypto.ZeroBytes(masterKey)
		return nil, "", err
	}
	defer appcrypto.ZeroBytes(authKey)
	return masterKey, base64.RawURLEncoding.EncodeToString(authKey), nil
}

// Register creates a new account, generates an X25519 identity keypair, encrypts the private key
// with master_key derived from (password, kdf_salt), saves it locally, and registers on the server.
func (c *Client) Register(username, password string) (RegisterResult, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return RegisterResult{}, errors.New("client: username and password are required")
	}
	// The server never sees the password, so its length can only be checked here.
	if n := utf8.RuneCountInString(password); n < minPasswordLen || n > maxPasswordLen {
		return RegisterResult{}, fmt.Errorf("client: password must be %d-%d characters", minPasswordLen, maxPasswordLen)
	}

	salt, err := appcrypto.GenerateKDFSalt()
	if err != nil {
		return RegisterResult{}, err
	}
	masterKey, authKeyB64, err := c.deriveLoginKeys(password, salt)
	if err != nil {
		return RegisterResult{}, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	privKey, err := e2ee.GenerateIdentityKeyPair()
	if err != nil {
		return RegisterResult{}, err
	}
	sealedPriv, err := e2ee.SealPrivateKey(masterKey, privKey, username)
	if err != nil {
		return RegisterResult{}, err
	}

	kdfSaltB64 := base64.RawURLEncoding.EncodeToString(salt)
	pubKeyB64 := base64.RawURLEncoding.EncodeToString(privKey.PublicKey().Bytes())
	encPrivB64 := base64.StdEncoding.EncodeToString(sealedPriv)

	var res RegisterResult
	err = c.DoJSON(http.MethodPost, "/api/register", "", map[string]any{
		"username":              username,
		"auth_key":              authKeyB64,
		"kdf_salt":              kdfSaltB64,
		"public_key":            pubKeyB64,
		"encrypted_private_key": encPrivB64,
	}, &res)
	if err != nil {
		return RegisterResult{}, err
	}

	// Verify server echoed back our exact locally generated X25519 public key.
	if strings.TrimSpace(res.PublicKey) != "" {
		serverPub, decErr := decodeBase64Flexible(res.PublicKey)
		if decErr != nil || subtle.ConstantTimeCompare(serverPub, privKey.PublicKey().Bytes()) != 1 {
			return RegisterResult{}, errors.New("client: MITM warning — server returned a different public_key than generated locally")
		}
	}

	// Persist encrypted private key locally (mode 0600).
	if err := e2ee.SaveEncryptedPrivateKey(PrivateKeyPath(c.ConfigDir, username), sealedPriv); err != nil {
		return RegisterResult{}, err
	}
	return res, nil
}

// Login authenticates with the server, stores the JWT session locally, and syncs the encrypted
// X25519 private key if present on the server. The password is used only on this machine: the
// server receives auth_key = HKDF(master_key), which cannot be turned back into master_key.
func (c *Client) Login(username, password string) (Session, error) {
	return c.login(username, password, false)
}

// LoginMigrating logs in to an account created before auth_key existed and upgrades it. This
// sends the password to the server one last time, so it must only run on explicit user request.
func (c *Client) LoginMigrating(username, password string) (Session, error) {
	return c.login(username, password, true)
}

// Logout revokes the current token on the server and always removes the local session file.
// Pinned peer keys and the encrypted private key are kept.
func (c *Client) Logout() error {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return err
	}
	target := *c
	if sess.ServerURL != "" {
		target.BaseURL = sess.ServerURL
	}
	revokeErr := target.DoJSON(http.MethodPost, "/api/logout", sess.Token, nil, nil)
	var apiErr *APIError
	if errors.As(revokeErr, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
		revokeErr = nil // already expired or revoked
	}
	if err := os.Remove(SessionPath(c.ConfigDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("client: remove session: %w", err)
	}
	if revokeErr != nil {
		return fmt.Errorf("client: local session removed, but the server did not revoke the token (it stays valid until %s): %w",
			sess.ExpiresAt.Format(time.RFC3339), revokeErr)
	}
	return nil
}

func (c *Client) login(username, password string, migrate bool) (Session, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return Session{}, errors.New("client: username and password are required")
	}

	var resp struct {
		Token     string    `json:"token"`
		TokenType string    `json:"token_type"`
		ExpiresAt time.Time `json:"expires_at"`
		User      struct {
			UserID              string `json:"user_id"`
			Username            string `json:"username"`
			KDFSalt             string `json:"kdf_salt"`
			PublicKey           string `json:"public_key"`
			EncryptedPrivateKey string `json:"encrypted_private_key"`
		} `json:"user"`
	}

	var pre struct {
		KDFSalt string `json:"kdf_salt"`
	}
	if err := c.DoJSON(http.MethodPost, "/api/prelogin", "", map[string]any{"username": username}, &pre); err != nil {
		return Session{}, err
	}
	salt, err := decodeBase64Flexible(pre.KDFSalt)
	if err != nil {
		return Session{}, fmt.Errorf("client: decode kdf_salt: %w", err)
	}
	masterKey, authKeyB64, err := c.deriveLoginKeys(password, salt)
	if err != nil {
		return Session{}, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	reqBody := map[string]any{"username": username, "auth_key": authKeyB64}
	if migrate {
		reqBody["legacy_password"] = password
	}
	if err := c.DoJSON(http.MethodPost, "/api/login", "", reqBody, &resp); err != nil {
		return Session{}, err
	}
	if loginSalt, err := decodeBase64Flexible(resp.User.KDFSalt); err != nil || !bytes.Equal(loginSalt, salt) {
		return Session{}, errors.New("client: server returned a different kdf_salt after login")
	}

	// Verify that the server's public_key matches our own decrypted X25519 private key
	// so a malicious server cannot forge our own key fingerprint / Safety Number.
	// Prefer the AEAD-authenticated encrypted_private_key from the server (which can only
	// decrypt under our master_key), falling back to a local copy if the server omits it.
	keyPath := PrivateKeyPath(c.ConfigDir, resp.User.Username)
	var sealedPriv []byte
	if resp.User.EncryptedPrivateKey != "" {
		dec, decErr := decodeBase64Flexible(resp.User.EncryptedPrivateKey)
		if decErr != nil {
			return Session{}, fmt.Errorf("client: decode encrypted_private_key: %w", decErr)
		}
		sealedPriv = dec
	} else if localSealed, readErr := os.ReadFile(keyPath); readErr == nil && len(localSealed) > 0 {
		sealedPriv = localSealed
	}

	verifiedPubKey := ""
	pubKeyVerified := false
	if len(sealedPriv) > 0 {
		privKey, openErr := e2ee.OpenPrivateKey(masterKey, sealedPriv, resp.User.Username)
		if openErr != nil {
			return Session{}, fmt.Errorf("client: failed to unlock X25519 private key during login: %w", openErr)
		}
		derivedPub := privKey.PublicKey().Bytes()
		if strings.TrimSpace(resp.User.PublicKey) != "" {
			serverPub, pubErr := decodeBase64Flexible(resp.User.PublicKey)
			if pubErr != nil || subtle.ConstantTimeCompare(derivedPub, serverPub) != 1 {
				return Session{}, errors.New("client: MITM warning — server public_key does not match your decrypted X25519 private key")
			}
		}
		verifiedPubKey = base64.RawURLEncoding.EncodeToString(derivedPub)
		pubKeyVerified = true
	} else if strings.TrimSpace(resp.User.PublicKey) != "" {
		// Prevent silent downgrade where a malicious server omits encrypted_private_key
		// on a fresh client to inject an unverified/forged public_key.
		return Session{}, errors.New("client: MITM warning — server returned public_key without encrypted_private_key and no local key exists to verify ownership")
	}

	sess := Session{
		ServerURL:           c.BaseURL,
		UserID:              resp.User.UserID,
		Username:            resp.User.Username,
		Token:               resp.Token,
		ExpiresAt:           resp.ExpiresAt,
		KDFSalt:             resp.User.KDFSalt,
		PublicKey:           verifiedPubKey,
		PublicKeyVerified:   pubKeyVerified,
		EncryptedPrivateKey: resp.User.EncryptedPrivateKey,
	}

	if err := SaveSession(c.ConfigDir, sess); err != nil {
		return Session{}, err
	}

	// Sync encrypted private key locally when missing on disk.
	if len(sealedPriv) > 0 {
		existing, readErr := os.ReadFile(keyPath)
		if readErr != nil || !bytes.Equal(existing, sealedPriv) {
			_ = e2ee.SaveEncryptedPrivateKey(keyPath, sealedPriv)
		}
	}

	return sess, nil
}

func (c *Client) deriveSessionMasterKey(sess Session, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("client: password is required to derive master_key")
	}
	salt, err := decodeBase64Flexible(sess.KDFSalt)
	if err != nil {
		return nil, fmt.Errorf("client: decode session kdf_salt: %w", err)
	}
	return appcrypto.DeriveMasterKey(password, salt, c.KDFParams)
}

// UploadFile encrypts a local file with a fresh 256-bit note_key (AES-256-GCM + AAD=note_id),
// wraps note_key with master_key, wipes keys from memory, and uploads to POST /api/notes.
func (c *Client) UploadFile(filePath, password string) (NoteMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return NoteMeta{}, err
	}

	masterKey, err := c.deriveSessionMasterKey(sess, password)
	if err != nil {
		return NoteMeta{}, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	noteID, err := generateRandomID()
	if err != nil {
		return NoteMeta{}, fmt.Errorf("client: generate note_id: %w", err)
	}

	noteKey, err := appcrypto.GenerateKey()
	if err != nil {
		return NoteMeta{}, err
	}
	defer appcrypto.ZeroBytes(noteKey)

	ciphertext, nonce, err := appcrypto.EncryptFile(noteKey, filePath, appcrypto.NoteAAD(noteID))
	if err != nil {
		return NoteMeta{}, err
	}

	wrappedKey, wrappedKeyNonce, err := appcrypto.WrapKey(masterKey, noteKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return NoteMeta{}, err
	}

	filename := filepath.Base(filePath)
	mimeType := mime.TypeByExtension(filepath.Ext(filename))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	var meta NoteMeta
	err = c.DoJSON(http.MethodPost, "/api/notes", sess.Token, map[string]any{
		"note_id":           noteID,
		"filename":          filename,
		"mime_type":         mimeType,
		"ciphertext":        base64.StdEncoding.EncodeToString(ciphertext),
		"nonce":             base64.StdEncoding.EncodeToString(nonce),
		"wrapped_key":       base64.StdEncoding.EncodeToString(wrappedKey),
		"wrapped_key_nonce": base64.StdEncoding.EncodeToString(wrappedKeyNonce),
	}, &meta)
	if err != nil {
		return NoteMeta{}, err
	}
	return meta, nil
}

// DownloadNoteBytes fetches an encrypted note, unwraps its note_key with master_key,
// decrypts the AES-256-GCM ciphertext, and returns (filename, mimeType, plaintext, nil).
func (c *Client) DownloadNoteBytes(noteID, password string) (string, string, []byte, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return "", "", nil, err
	}

	masterKey, err := c.deriveSessionMasterKey(sess, password)
	if err != nil {
		return "", "", nil, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	var resp struct {
		NoteID          string `json:"note_id"`
		Filename        string `json:"filename"`
		MimeType        string `json:"mime_type"`
		Ciphertext      string `json:"ciphertext"`
		Nonce           string `json:"nonce"`
		WrappedKey      string `json:"wrapped_key"`
		WrappedKeyNonce string `json:"wrapped_key_nonce"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/notes/"+url.PathEscape(noteID), sess.Token, nil, &resp); err != nil {
		return "", "", nil, err
	}

	ct, err := decodeBase64Flexible(resp.Ciphertext)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: decode ciphertext: %w", err)
	}
	nonce, err := decodeBase64Flexible(resp.Nonce)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: decode nonce: %w", err)
	}
	wrappedKey, err := decodeBase64Flexible(resp.WrappedKey)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: decode wrapped_key: %w", err)
	}
	wrappedKeyNonce, err := decodeBase64Flexible(resp.WrappedKeyNonce)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: decode wrapped_key_nonce: %w", err)
	}

	noteKey, err := appcrypto.UnwrapKey(masterKey, wrappedKeyNonce, wrappedKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return "", "", nil, fmt.Errorf("client: unwrap note_key (wrong password or corrupted key): %w", err)
	}
	defer appcrypto.ZeroBytes(noteKey)

	plaintext, err := appcrypto.Decrypt(noteKey, nonce, ct, appcrypto.NoteAAD(noteID))
	if err != nil {
		return "", "", nil, fmt.Errorf("client: decrypt note (tampered data or wrong key): %w", err)
	}
	return resp.Filename, resp.MimeType, plaintext, nil
}

// UnwrapNoteKey fetches a note owned by the current user and unwraps its 256-bit note_key
// using master_key derived from password (useful for temporary URL sharing #k=...).
// The caller MUST call ZeroBytes on the returned slice immediately after use.
func (c *Client) UnwrapNoteKey(noteID, password string) ([]byte, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return nil, err
	}

	masterKey, err := c.deriveSessionMasterKey(sess, password)
	if err != nil {
		return nil, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	var resp struct {
		WrappedKey      string `json:"wrapped_key"`
		WrappedKeyNonce string `json:"wrapped_key_nonce"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/notes/"+url.PathEscape(noteID), sess.Token, nil, &resp); err != nil {
		return nil, err
	}

	wrappedKey, err := decodeBase64Flexible(resp.WrappedKey)
	if err != nil {
		return nil, fmt.Errorf("client: decode wrapped_key: %w", err)
	}
	wrappedKeyNonce, err := decodeBase64Flexible(resp.WrappedKeyNonce)
	if err != nil {
		return nil, fmt.Errorf("client: decode wrapped_key_nonce: %w", err)
	}

	noteKey, err := appcrypto.UnwrapKey(masterKey, wrappedKeyNonce, wrappedKey, appcrypto.KeyWrapAAD(noteID))
	if err != nil {
		return nil, fmt.Errorf("client: unwrap note_key (wrong password or corrupted key): %w", err)
	}
	return noteKey, nil
}

// DownloadNote downloads and decrypts noteID, writing the recovered file to outPath
// (or to the note's original filename in the current working directory if outPath is empty).
func (c *Client) DownloadNote(noteID, password, outPath string) (string, error) {
	if err := c.prepareOutputPath(outPath); err != nil {
		return "", err
	}
	filename, _, plaintext, err := c.DownloadNoteBytes(noteID, password)
	if err != nil {
		return "", err
	}
	defer appcrypto.ZeroBytes(plaintext)
	return c.writeOutput(outPath, filename, noteID, plaintext)
}

// ListNotes returns metadata for all notes owned by the logged-in user.
func (c *Client) ListNotes() ([]NoteMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Notes []NoteMeta `json:"notes"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/notes", sess.Token, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Notes, nil
}

// DeleteNote deletes a note owned by the logged-in user.
func (c *Client) DeleteNote(noteID string) error {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return err
	}
	return c.DoJSON(http.MethodDelete, "/api/notes/"+url.PathEscape(noteID), sess.Token, nil, nil)
}

func (c *Client) fetchRecipientPublicKey(token, recipientUsername string) ([]byte, error) {
	var resp struct {
		UserID    string `json:"user_id"`
		Username  string `json:"username"`
		PublicKey string `json:"public_key"`
	}
	path := "/api/users/" + url.PathEscape(recipientUsername) + "/pubkey"
	if err := c.DoJSON(http.MethodGet, path, token, nil, &resp); err != nil {
		return nil, err
	}
	pubRaw, err := decodeBase64Flexible(resp.PublicKey)
	if err != nil || len(pubRaw) != e2ee.PublicKeySize {
		return nil, errors.New("client: recipient has an invalid X25519 public key")
	}
	return pubRaw, nil
}

// GetKeyFingerprints returns the logged-in user's verified X25519 key fingerprint, and if peerUsername
// is non-empty, also fetches and pins the peer's public key in known_peers.json (refusing to silently
// overwrite a changed pin unless GetKeyFingerprintsWithOptions(..., true) is called).
func (c *Client) GetKeyFingerprints(peerUsername string) (username, ownFP, peerFP, safetyNumber string, err error) {
	return c.GetKeyFingerprintsWithOptions(peerUsername, false)
}

// GetKeyFingerprintsWithOptions checks the user's verified fingerprint and optionally fetches/pins
// peerUsername's public key. If peerUsername was previously pinned with a different key, it returns
// a KEY CHANGED error without modifying known_peers.json unless acceptNew is true.
func (c *Client) GetKeyFingerprintsWithOptions(peerUsername string, acceptNew bool) (username, ownFP, peerFP, safetyNumber string, err error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return "", "", "", "", err
	}
	username = sess.Username
	if !sess.PublicKeyVerified || strings.TrimSpace(sess.PublicKey) == "" {
		return username, "", "", "", errors.New("client: own X25519 public key is not verified from your private key (please re-login)")
	}
	ownPub, err := decodeBase64Flexible(sess.PublicKey)
	if err != nil {
		return username, "", "", "", fmt.Errorf("client: decode session public_key: %w", err)
	}
	ownFP, err = e2ee.KeyFingerprint(ownPub)
	if err != nil {
		return username, "", "", "", err
	}

	peerUsername = strings.TrimSpace(peerUsername)
	if peerUsername == "" {
		return username, ownFP, "", "", nil
	}
	peerPub, err := c.fetchRecipientPublicKey(sess.Token, peerUsername)
	if err != nil {
		return username, ownFP, "", "", err
	}
	peerFP, err = e2ee.KeyFingerprint(peerPub)
	if err != nil {
		return username, ownFP, "", "", err
	}
	safetyNumber, err = e2ee.SafetyNumber(ownPub, peerPub)
	if err != nil {
		return username, ownFP, peerFP, "", err
	}

	existing, hasPin, err := c.loadPinnedPeer(c.BaseURL, peerUsername)
	if err != nil {
		return username, ownFP, peerFP, safetyNumber, err
	}
	if hasPin {
		if existing.matches(peerPub) {
			return username, ownFP, peerFP, safetyNumber, nil
		}
		if !acceptNew {
			return username, ownFP, peerFP, safetyNumber, fmt.Errorf(
				"client: KEY CHANGED (possible MITM) for %q — pinned=%s, server=%s; refusing to overwrite pin (verify out-of-band and re-run with --accept-new only if legitimate)",
				peerUsername, existing.Fingerprint, peerFP,
			)
		}
	}

	if err := c.savePinnedPeer(c.BaseURL, peerUsername, peerPub, peerFP); err != nil {
		return username, ownFP, peerFP, safetyNumber, fmt.Errorf("client: save pinned peer key: %w", err)
	}
	return username, ownFP, peerFP, safetyNumber, nil
}

// SendNoteE2EE downloads an existing note owned by the current user, decrypts it locally,
// re-encrypts it for recipientUsername using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM,
// and posts it to POST /api/inbox. All session and note keys are wiped immediately after use.
func (c *Client) SendNoteE2EE(noteID, recipientUsername, password string, ttl time.Duration) (InboxItemMeta, error) {
	return c.SendNoteE2EEWithExpectedFingerprint(noteID, recipientUsername, password, ttl, "")
}

// SendNoteE2EEWithExpectedFingerprint works like SendNoteE2EE and additionally verifies
// recipient's public key against expectedFingerprint (if non-empty) and any pinned key in known_peers.json.
func (c *Client) SendNoteE2EEWithExpectedFingerprint(noteID, recipientUsername, password string, ttl time.Duration, expectedFingerprint string) (InboxItemMeta, error) {
	filename, mimeType, plaintext, err := c.DownloadNoteBytes(noteID, password)
	if err != nil {
		return InboxItemMeta{}, err
	}
	defer appcrypto.ZeroBytes(plaintext)

	return c.sendPlaintextE2EE(noteID, filename, mimeType, plaintext, recipientUsername, ttl, expectedFingerprint)
}

// SendFileE2EE reads a local file and sends it directly to recipientUsername via E2EE inbox.
func (c *Client) SendFileE2EE(filePath, recipientUsername string, ttl time.Duration) (InboxItemMeta, error) {
	return c.SendFileE2EEWithExpectedFingerprint(filePath, recipientUsername, ttl, "")
}

// SendFileE2EEWithExpectedFingerprint works like SendFileE2EE and additionally verifies
// recipient's public key against expectedFingerprint (if non-empty) and any pinned key in known_peers.json.
func (c *Client) SendFileE2EEWithExpectedFingerprint(filePath, recipientUsername string, ttl time.Duration, expectedFingerprint string) (InboxItemMeta, error) {
	plaintext, err := os.ReadFile(filePath)
	if err != nil {
		return InboxItemMeta{}, fmt.Errorf("client: read file %s: %w", filePath, err)
	}
	defer appcrypto.ZeroBytes(plaintext)

	filename := filepath.Base(filePath)
	mimeType := mime.TypeByExtension(filepath.Ext(filename))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return c.sendPlaintextE2EE("", filename, mimeType, plaintext, recipientUsername, ttl, expectedFingerprint)
}

func (c *Client) sendPlaintextE2EE(noteID, filename, mimeType string, plaintext []byte, recipientUsername string, ttl time.Duration, expectedFingerprint string) (InboxItemMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return InboxItemMeta{}, err
	}

	recipientPub, err := c.fetchRecipientPublicKey(sess.Token, recipientUsername)
	if err != nil {
		return InboxItemMeta{}, err
	}
	actualFP, err := e2ee.KeyFingerprint(recipientPub)
	if err != nil {
		return InboxItemMeta{}, err
	}
	if exp := strings.TrimSpace(expectedFingerprint); exp != "" && !strings.EqualFold(actualFP, exp) {
		return InboxItemMeta{}, fmt.Errorf("client: MITM warning — recipient %q fingerprint mismatch (expected=%s, server=%s)", recipientUsername, exp, actualFP)
	}
	pinned, hasPin, err := c.loadPinnedPeer(c.BaseURL, recipientUsername)
	if err != nil {
		return InboxItemMeta{}, err
	}
	if hasPin && !pinned.matches(recipientPub) {
		return InboxItemMeta{}, fmt.Errorf("client: MITM warning — recipient %q public key changed since verification (pinned=%s, server=%s); refusing to send", recipientUsername, pinned.Fingerprint, actualFP)
	}
	if !hasPin {
		// Trust on first use: from now on a different key for this recipient is rejected.
		if err := c.savePinnedPeer(c.BaseURL, recipientUsername, recipientPub, actualFP); err != nil {
			return InboxItemMeta{}, fmt.Errorf("client: save pinned peer key: %w", err)
		}
	}

	msgID, err := generateRandomID()
	if err != nil {
		return InboxItemMeta{}, fmt.Errorf("client: generate message_id: %w", err)
	}

	env, err := e2ee.EncryptForRecipient(recipientPub, msgID, plaintext)
	if err != nil {
		return InboxItemMeta{}, err
	}

	reqBody := map[string]any{
		"message_id":           env.MessageID,
		"recipient_username":   recipientUsername,
		"filename":             filename,
		"mime_type":            mimeType,
		"ephemeral_public_key": base64.RawURLEncoding.EncodeToString(env.EphemeralPublicKey),
		"encrypted_note_key":   base64.StdEncoding.EncodeToString(env.EncryptedNoteKey),
		"key_nonce":            base64.StdEncoding.EncodeToString(env.KeyNonce),
		"ciphertext":           base64.StdEncoding.EncodeToString(env.Ciphertext),
		"nonce":                base64.StdEncoding.EncodeToString(env.Nonce),
	}
	if noteID != "" {
		reqBody["note_id"] = noteID
	}
	if ttl > 0 {
		reqBody["expires_at"] = time.Now().UTC().Add(ttl).Format(time.RFC3339)
	}

	var meta InboxItemMeta
	if err := c.DoJSON(http.MethodPost, "/api/inbox", sess.Token, reqBody, &meta); err != nil {
		return InboxItemMeta{}, err
	}
	meta.RecipientFingerprint = actualFP
	meta.RecipientKeyIsNew = !hasPin && strings.TrimSpace(expectedFingerprint) == ""
	return meta, nil
}

// ListInbox returns all non-expired E2EE messages sent to the current user.
func (c *Client) ListInbox() ([]InboxItemMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Items []InboxItemMeta `json:"items"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/inbox", sess.Token, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

func (c *Client) loadSealedPrivateKey(sess Session) ([]byte, error) {
	keyPath := PrivateKeyPath(c.ConfigDir, sess.Username)
	if sealed, err := e2ee.LoadEncryptedPrivateKey(keyPath); err == nil && len(sealed) > 0 {
		return sealed, nil
	}
	if sess.EncryptedPrivateKey != "" {
		if sealed, err := decodeBase64Flexible(sess.EncryptedPrivateKey); err == nil {
			return sealed, nil
		}
	}
	// Fallback: fetch latest profile from /api/me.
	var me struct {
		EncryptedPrivateKey string `json:"encrypted_private_key"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/me", sess.Token, nil, &me); err == nil && me.EncryptedPrivateKey != "" {
		if sealed, decErr := decodeBase64Flexible(me.EncryptedPrivateKey); decErr == nil {
			_ = e2ee.SaveEncryptedPrivateKey(keyPath, sealed)
			return sealed, nil
		}
	}
	return nil, errors.New("client: encrypted X25519 private key not found locally or on server")
}

// deleteInboxMessage removes a received message, treating "already gone" as success.
func (c *Client) deleteInboxMessage(messageID string) error {
	sess, err := LoadSession(c.ConfigDir)
	if err == nil {
		err = c.DoJSON(http.MethodDelete, "/api/inbox/"+url.PathEscape(messageID), sess.Token, nil, nil)
	}
	var apiErr *APIError
	if err == nil || (errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound) {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrServerCopyNotDeleted, err)
}

// ReceiveInboxBytes fetches and decrypts an E2EE inbox item in memory. With deleteAfter the server
// copy is deleted once decryption succeeds; if only that step fails, the plaintext is returned
// together with ErrServerCopyNotDeleted. Use ReceiveInbox to save to disk safely.
func (c *Client) ReceiveInboxBytes(messageID, password string, deleteAfter bool) (string, []byte, error) {
	filename, plaintext, err := c.fetchInboxMessage(messageID, password)
	if err != nil {
		return "", nil, err
	}
	if deleteAfter {
		err = c.deleteInboxMessage(messageID)
	}
	return filename, plaintext, err
}

// fetchInboxMessage fetches an E2EE inbox item, unlocks the user's X25519 private key with
// master_key, computes the one-time session key, and decrypts the note. It deletes nothing.
func (c *Client) fetchInboxMessage(messageID, password string) (string, []byte, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return "", nil, err
	}

	masterKey, err := c.deriveSessionMasterKey(sess, password)
	if err != nil {
		return "", nil, err
	}
	defer appcrypto.ZeroBytes(masterKey)

	sealedPriv, err := c.loadSealedPrivateKey(sess)
	if err != nil {
		return "", nil, err
	}
	privKey, err := e2ee.OpenPrivateKey(masterKey, sealedPriv, sess.Username)
	if err != nil {
		return "", nil, fmt.Errorf("client: unlock X25519 private key (wrong password?): %w", err)
	}

	var resp struct {
		MessageID          string `json:"message_id"`
		Filename           string `json:"filename"`
		EphemeralPublicKey string `json:"ephemeral_public_key"`
		EncryptedNoteKey   string `json:"encrypted_note_key"`
		KeyNonce           string `json:"key_nonce"`
		Ciphertext         string `json:"ciphertext"`
		Nonce              string `json:"nonce"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/inbox/"+url.PathEscape(messageID), sess.Token, nil, &resp); err != nil {
		return "", nil, err
	}

	// The message ID is bound into the encryption, so a swapped but otherwise valid message would
	// decrypt fine under its own ID. Insist on the one the user asked for.
	if resp.MessageID != messageID {
		return "", nil, fmt.Errorf("client: server returned message %q instead of the requested %q", SafeDisplay(resp.MessageID), messageID)
	}

	ephPub, err := decodeBase64Flexible(resp.EphemeralPublicKey)
	if err != nil {
		return "", nil, fmt.Errorf("client: decode ephemeral_public_key: %w", err)
	}
	ct, err := decodeBase64Flexible(resp.Ciphertext)
	if err != nil {
		return "", nil, fmt.Errorf("client: decode ciphertext: %w", err)
	}
	nonce, err := decodeBase64Flexible(resp.Nonce)
	if err != nil {
		return "", nil, fmt.Errorf("client: decode nonce: %w", err)
	}

	var encNoteKey, keyNonce []byte
	if resp.EncryptedNoteKey != "" {
		encNoteKey, err = decodeBase64Flexible(resp.EncryptedNoteKey)
		if err != nil {
			return "", nil, fmt.Errorf("client: decode encrypted_note_key: %w", err)
		}
		keyNonce, err = decodeBase64Flexible(resp.KeyNonce)
		if err != nil {
			return "", nil, fmt.Errorf("client: decode key_nonce: %w", err)
		}
	}

	plaintext, err := e2ee.DecryptFromSender(privKey, e2ee.Envelope{
		MessageID:          messageID,
		EphemeralPublicKey: ephPub,
		EncryptedNoteKey:   encNoteKey,
		KeyNonce:           keyNonce,
		Ciphertext:         ct,
		Nonce:              nonce,
	})
	if err != nil {
		return "", nil, err
	}

	return resp.Filename, plaintext, nil
}

// ReceiveInbox fetches, decrypts, and writes an E2EE inbox message to outPath
// (or to the original filename in the current working directory if outPath is empty).
// The server copy is deleted only after the file is safely on disk. If that deletion fails, the
// saved path is returned together with ErrServerCopyNotDeleted.
func (c *Client) ReceiveInbox(messageID, password, outPath string, deleteAfter bool) (string, error) {
	if err := c.prepareOutputPath(outPath); err != nil {
		return "", err
	}
	filename, plaintext, err := c.fetchInboxMessage(messageID, password)
	if err != nil {
		return "", err
	}
	defer appcrypto.ZeroBytes(plaintext)

	savedPath, err := c.writeOutput(outPath, filename, messageID, plaintext)
	if err != nil {
		return "", err
	}
	if deleteAfter {
		return savedPath, c.deleteInboxMessage(messageID)
	}
	return savedPath, nil
}
