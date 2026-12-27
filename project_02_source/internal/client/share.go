package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/share"
)

// ShareMeta represents temporary URL sharing metadata returned by the server.
type ShareMeta struct {
	ShareID     string    `json:"share_id"`
	NoteID      string    `json:"note_id"`
	SharePath   string    `json:"share_path"`
	ShareURL    string    `json:"share_url,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	MaxViews    int       `json:"max_views"`
	ViewCount   int       `json:"view_count"`
	RequireAuth bool      `json:"require_auth"`
	Revoked     bool      `json:"revoked"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

// CreateShare unwraps the note's AES-256-GCM key locally, creates a temporary share link
// on the server, and returns ShareMeta with ShareURL containing #k=<base64url(note_key)>.
func (c *Client) CreateShare(noteID, password string, expiresIn time.Duration, maxViews int, requireAuth bool) (ShareMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return ShareMeta{}, err
	}

	noteKey, err := c.UnwrapNoteKey(noteID, password)
	if err != nil {
		return ShareMeta{}, err
	}
	defer appcrypto.ZeroBytes(noteKey)

	reqBody := map[string]any{
		"max_views":    maxViews,
		"require_auth": requireAuth,
	}
	if expiresIn > 0 {
		reqBody["expires_in"] = expiresIn.String()
	}

	var meta ShareMeta
	if err := c.DoJSON(http.MethodPost, "/api/notes/"+url.PathEscape(noteID)+"/share", sess.Token, reqBody, &meta); err != nil {
		return ShareMeta{}, err
	}
	meta.ShareURL = share.BuildShareURL(c.BaseURL, meta.ShareID, noteKey)
	return meta, nil
}

// ListShares returns all temporary share links for noteID owned by the logged-in user.
func (c *Client) ListShares(noteID string) ([]ShareMeta, error) {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Shares []ShareMeta `json:"shares"`
	}
	if err := c.DoJSON(http.MethodGet, "/api/notes/"+url.PathEscape(noteID)+"/shares", sess.Token, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Shares, nil
}

// RevokeShare revokes an active share link by shareID.
func (c *Client) RevokeShare(shareID string) error {
	sess, err := LoadSession(c.ConfigDir)
	if err != nil {
		return err
	}
	return c.DoJSON(http.MethodDelete, "/api/shares/"+url.PathEscape(shareID), sess.Token, nil, nil)
}

func (c *Client) openShareURLBytes(rawURL string) (noteID, filename, mimeType string, plaintext []byte, err error) {
	baseURL, shareID, noteKey, err := share.ParseShareURL(rawURL)
	if err != nil {
		return "", "", "", nil, err
	}
	defer appcrypto.ZeroBytes(noteKey)

	req, err := http.NewRequest(http.MethodGet, baseURL+"/s/"+url.PathEscape(shareID), nil)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: build share request: %w", err)
	}
	// Only send the user's JWT when the share URL targets the same server as the saved session.
	// Loopback names count as one server, as they do for pinned keys.
	if sess, sessErr := LoadSession(c.ConfigDir); sessErr == nil && sess.Token != "" {
		if normalizeServerURL(baseURL) == normalizeServerURL(sess.ServerURL) {
			req.Header.Set("Authorization", "Bearer "+sess.Token)
		}
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: request share link failed: %w", err)
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: read share response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(rawBody, &errEnv) == nil && (errEnv.Error.Code != "" || errEnv.Error.Message != "") {
			return "", "", "", nil, &APIError{
				StatusCode: resp.StatusCode,
				Code:       errEnv.Error.Code,
				Message:    errEnv.Error.Message,
			}
		}
		return "", "", "", nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(rawBody)),
		}
	}

	var payload struct {
		NoteID     string `json:"note_id"`
		Filename   string `json:"filename"`
		MimeType   string `json:"mime_type"`
		Ciphertext string `json:"ciphertext"`
		Nonce      string `json:"nonce"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return "", "", "", nil, fmt.Errorf("client: decode share response: %w", err)
	}

	ct, err := decodeBase64Flexible(payload.Ciphertext)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: decode share ciphertext: %w", err)
	}
	nonce, err := decodeBase64Flexible(payload.Nonce)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: decode share nonce: %w", err)
	}

	plaintext, err = appcrypto.Decrypt(noteKey, nonce, ct, appcrypto.NoteAAD(payload.NoteID))
	if err != nil {
		return "", "", "", nil, fmt.Errorf("client: decrypt shared note (wrong key or tampered data): %w", err)
	}
	return payload.NoteID, payload.Filename, payload.MimeType, plaintext, nil
}

// OpenShareURLBytes fetches an encrypted note via a temporary share URL and decrypts it
// locally using the key from the URL fragment (#k=...).
func (c *Client) OpenShareURLBytes(rawURL string) (string, string, []byte, error) {
	_, filename, mimeType, plaintext, err := c.openShareURLBytes(rawURL)
	return filename, mimeType, plaintext, err
}

// OpenShareURL fetches, decrypts, and writes a shared note to outPath
// (or to the note's original filename in the current working directory if outPath is empty).
func (c *Client) OpenShareURL(rawURL, outPath string) (string, error) {
	// Check first: opening the link may use up one of its limited views.
	if err := c.prepareOutputPath(outPath); err != nil {
		return "", err
	}
	noteID, filename, _, plaintext, err := c.openShareURLBytes(rawURL)
	if err != nil {
		return "", err
	}
	defer appcrypto.ZeroBytes(plaintext)
	return c.writeOutput(outPath, filename, noteID, plaintext)
}
