package share

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"noteshare/internal/api"
	"noteshare/internal/storage"
)

const (
	// DefaultShareTTL is used when a share request omits both expires_in and expires_at.
	DefaultShareTTL = 24 * time.Hour
	// MaxShareTTL caps share lifetime to 365 days.
	MaxShareTTL = 365 * 24 * time.Hour

	tokenRandomBytes = 16 // 128-bit random token
	tokenHMACBytes   = 16 // 128-bit truncated HMAC tag
	maxJSONBodyBytes = 1 << 20
)

// DeriveSecret derives a 32-byte domain-separated HMAC key from an existing server secret.
func DeriveSecret(masterSecret string) []byte {
	mac := hmac.New(sha256.New, []byte(masterSecret))
	_, _ = mac.Write([]byte("noteshare:share-hmac-key:v1"))
	return mac.Sum(nil)
}

// Service implements temporary share URL creation, HMAC verification, access control,
// revocation, and periodic cleanup of expired shares.
type Service struct {
	hmacSecret []byte

	mu           sync.RWMutex
	now          func() time.Time
	webSharePage http.HandlerFunc
}

// NewService constructs a share Service using hmacSecret (must be >= 16 bytes).
func NewService(hmacSecret []byte) (*Service, error) {
	if len(hmacSecret) < 16 {
		return nil, errors.New("share: hmacSecret must be at least 16 bytes")
	}
	secretCopy := append([]byte(nil), hmacSecret...)
	return &Service{
		hmacSecret: secretCopy,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetClock overrides the time source used for expiration checks (intended for deterministic tests).
func (s *Service) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.now = func() time.Time { return time.Now().UTC() }
		return
	}
	s.now = fn
}

func (s *Service) currentTime() time.Time {
	s.mu.RLock()
	fn := s.now
	s.mu.RUnlock()
	return fn().UTC()
}

// SetWebSharePage configures an optional HTML page handler served when a browser
// navigates directly to GET /s/{share_id} (Accept: text/html), without consuming a view.
func (s *Service) SetWebSharePage(fn http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.webSharePage = fn
}

func (s *Service) getWebSharePage() http.HandlerFunc {
	s.mu.RLock()
	fn := s.webSharePage
	s.mu.RUnlock()
	return fn
}

// wantsHTML reports whether the request is a browser page navigation expecting HTML
// rather than a CLI or JS fetch requesting the encrypted note JSON payload.
func wantsHTML(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if accept == "" {
		return false
	}
	htmlIdx := strings.Index(accept, "text/html")
	if htmlIdx < 0 {
		return false
	}
	jsonIdx := strings.Index(accept, "application/json")
	if jsonIdx >= 0 && jsonIdx < htmlIdx {
		return false
	}
	return true
}

// GenerateShareID creates a 128-bit random token signed with HMAC-SHA256:
// <32-hex-random>_<32-hex-hmac>.
func (s *Service) GenerateShareID() (string, error) {
	raw := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("share: generate random token: %w", err)
	}
	tokenHex := hex.EncodeToString(raw)
	tag := s.computeTokenTag(tokenHex)
	return tokenHex + "_" + hex.EncodeToString(tag), nil
}

func (s *Service) computeTokenTag(tokenHex string) []byte {
	mac := hmac.New(sha256.New, s.hmacSecret)
	_, _ = mac.Write([]byte("noteshare:share-token:v1:"))
	_, _ = mac.Write([]byte(tokenHex))
	return mac.Sum(nil)[:tokenHMACBytes]
}

// VerifyShareID checks that shareID has valid format and a valid HMAC signature.
func (s *Service) VerifyShareID(shareID string) bool {
	parts := strings.Split(shareID, "_")
	if len(parts) != 2 {
		return false
	}
	tokenHex, tagHex := parts[0], parts[1]
	if len(tokenHex) != tokenRandomBytes*2 || len(tagHex) != tokenHMACBytes*2 {
		return false
	}
	if _, err := hex.DecodeString(tokenHex); err != nil {
		return false
	}
	gotTag, err := hex.DecodeString(tagHex)
	if err != nil {
		return false
	}
	expectedTag := s.computeTokenTag(tokenHex)
	return hmac.Equal(gotTag, expectedTag)
}

// ComputeRecordHMAC authenticates every immutable field of a share record, including the access
// policy (expires_at, max_views, require_auth), so editing db.json cannot extend a link.
// Fields are length-prefixed to keep the encoding unambiguous. view_count and revoked change
// during normal use and are therefore not covered.
func (s *Service) ComputeRecordHMAC(sh storage.Share) string {
	mac := hmac.New(sha256.New, s.hmacSecret)
	for _, field := range []string{
		"noteshare:share-record:v2",
		sh.ID,
		sh.NoteID,
		sh.OwnerID,
		sh.ExpiresAt.UTC().Format(time.RFC3339Nano),
		strconv.Itoa(sh.MaxViews),
		strconv.FormatBool(sh.RequireAuth),
	} {
		_, _ = fmt.Fprintf(mac, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRecordHMAC verifies the stored TokenHMAC in constant time.
func (s *Service) VerifyRecordHMAC(sh storage.Share) bool {
	if sh.TokenHMAC == "" {
		return false
	}
	expected := s.ComputeRecordHMAC(sh)
	gotBytes, err1 := hex.DecodeString(sh.TokenHMAC)
	expBytes, err2 := hex.DecodeString(expected)
	if err1 != nil || err2 != nil {
		return false
	}
	return hmac.Equal(gotBytes, expBytes)
}

// RegisterRoutes plugs the temporary-URL share endpoints into mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux, store storage.Store, requireAuth, optionalAuth func(http.Handler) http.Handler) {
	wrapAuth := func(fn http.HandlerFunc) http.Handler {
		return requireAuth(fn)
	}
	mux.Handle("POST /api/notes/{id}/share", wrapAuth(s.handleCreateShare(store)))
	mux.Handle("GET /api/notes/{id}/shares", wrapAuth(s.handleListNoteShares(store)))
	mux.Handle("DELETE /api/shares/{share_id}", wrapAuth(s.handleRevokeShare(store)))
	mux.Handle("GET /s/{share_id}", optionalAuth(http.HandlerFunc(s.handleAccessShare(store))))
}

// StartCleanup runs a background goroutine that periodically purges expired/revoked shares
// and expired E2EE inbox items until ctx is canceled.
func (s *Service) StartCleanup(ctx context.Context, store storage.Store, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := s.currentTime()
				_, _ = store.PurgeExpiredShares(now)
				_, _ = store.PurgeExpiredInbox(now)
				_, _ = store.PurgeExpiredTokenRevocations(now)
			}
		}
	}()
	return done
}

type createShareRequest struct {
	ExpiresIn   string `json:"expires_in"`
	ExpiresAt   string `json:"expires_at"`
	MaxViews    int    `json:"max_views"`
	RequireAuth bool   `json:"require_auth"`
}

type shareMetaResponse struct {
	ShareID     string    `json:"share_id"`
	NoteID      string    `json:"note_id"`
	SharePath   string    `json:"share_path"`
	ExpiresAt   time.Time `json:"expires_at"`
	MaxViews    int       `json:"max_views"`
	ViewCount   int       `json:"view_count"`
	RequireAuth bool      `json:"require_auth"`
	Revoked     bool      `json:"revoked"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

type shareAccessResponse struct {
	ShareID    string    `json:"share_id"`
	NoteID     string    `json:"note_id"`
	Filename   string    `json:"filename"`
	MimeType   string    `json:"mime_type"`
	SizeBytes  int64     `json:"size_bytes"`
	Ciphertext string    `json:"ciphertext"`
	Nonce      string    `json:"nonce"`
	ExpiresAt  time.Time `json:"expires_at"`
	MaxViews   int       `json:"max_views"`
	ViewCount  int       `json:"view_count"`
}

func (s *Service) handleCreateShare(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := api.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
			return
		}
		noteID := strings.TrimSpace(r.PathValue("id"))
		note, err := store.GetNoteMeta(noteID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load note")
			return
		}
		if note.OwnerID != userID {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not own this note")
			return
		}

		var req createShareRequest
		if r.Body != nil && r.ContentLength != 0 {
			if err := decodeJSON(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body exceeds maximum allowed size")
					return
				}
				writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
				return
			}
		}

		if req.MaxViews < 0 {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "max_views must be >= 0")
			return
		}

		now := s.currentTime()
		var expiresAt time.Time
		hasIn := strings.TrimSpace(req.ExpiresIn) != ""
		hasAt := strings.TrimSpace(req.ExpiresAt) != ""
		switch {
		case hasIn && hasAt:
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "specify either expires_in or expires_at, not both")
			return
		case hasIn:
			d, err := time.ParseDuration(strings.TrimSpace(req.ExpiresIn))
			if err != nil || d <= 0 || d > MaxShareTTL {
				writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expires_in must be a positive duration up to 8760h")
				return
			}
			expiresAt = now.Add(d)
		case hasAt:
			parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
			if err != nil {
				writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expires_at must be a valid RFC 3339 timestamp")
				return
			}
			expiresAt = parsed.UTC()
			if !expiresAt.After(now) || expiresAt.Sub(now) > MaxShareTTL {
				writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expires_at must be in the future and within 365 days")
				return
			}
		default:
			expiresAt = now.Add(DefaultShareTTL)
		}

		shareID, err := s.GenerateShareID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate share token")
			return
		}

		sh := storage.Share{
			ID:          shareID,
			NoteID:      note.ID,
			OwnerID:     userID,
			ExpiresAt:   expiresAt,
			MaxViews:    req.MaxViews,
			ViewCount:   0,
			RequireAuth: req.RequireAuth,
			Revoked:     false,
			CreatedAt:   now,
		}
		sh.TokenHMAC = s.ComputeRecordHMAC(sh)
		if err := store.CreateShare(sh); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to save share link")
			return
		}

		writeJSON(w, http.StatusCreated, toShareMetaResponse(sh, now))
	}
}

func (s *Service) handleListNoteShares(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := api.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
			return
		}
		noteID := strings.TrimSpace(r.PathValue("id"))
		note, err := store.GetNoteMeta(noteID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load note")
			return
		}
		if note.OwnerID != userID {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not own this note")
			return
		}

		shares, err := store.ListSharesByNote(noteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list shares")
			return
		}
		now := s.currentTime()
		items := make([]shareMetaResponse, 0, len(shares))
		for _, sh := range shares {
			items = append(items, toShareMetaResponse(sh, now))
		}
		writeJSON(w, http.StatusOK, map[string]any{"shares": items})
	}
}

func (s *Service) handleRevokeShare(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := api.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
			return
		}
		shareID := strings.TrimSpace(r.PathValue("share_id"))
		sh, err := store.GetShare(shareID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "share link not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load share link")
			return
		}
		if sh.OwnerID != userID {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not own this share link")
			return
		}
		if err := store.RevokeShare(shareID); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "share link not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to revoke share link")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"revoked":  true,
			"share_id": shareID,
		})
	}
}

func (s *Service) handleAccessShare(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if page := s.getWebSharePage(); page != nil && wantsHTML(r) {
			page(w, r)
			return
		}

		shareID := strings.TrimSpace(r.PathValue("share_id"))
		if !s.VerifyShareID(shareID) {
			writeError(w, http.StatusForbidden, "INVALID_SHARE_TOKEN", "invalid or tampered share token")
			return
		}

		sh, err := store.GetShare(shareID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeSharePurged(w)
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load share link")
			return
		}

		if !s.VerifyRecordHMAC(sh) {
			writeError(w, http.StatusForbidden, "INVALID_SHARE_TOKEN", "share integrity verification failed")
			return
		}

		if sh.RequireAuth {
			if _, ok := api.UserIDFromContext(r.Context()); !ok {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required to access this share link")
				return
			}
		}

		now := s.currentTime()
		if !sh.IsActive(now) {
			writeShareInactive(w, sh, now)
			return
		}

		updated, err := store.IncrementShareViews(shareID, now)
		if err != nil {
			if errors.Is(err, storage.ErrShareUnavailable) {
				// Another request changed the share after we read it: reload to report the real reason.
				if latest, getErr := store.GetShare(shareID); getErr == nil {
					sh = latest
				}
				writeShareInactive(w, sh, now)
				return
			}
			if errors.Is(err, storage.ErrNotFound) {
				writeSharePurged(w)
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update share views")
			return
		}

		note, ciphertext, err := store.GetNote(sh.NoteID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "shared note no longer exists")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load shared note")
			return
		}

		writeJSON(w, http.StatusOK, shareAccessResponse{
			ShareID:    updated.ID,
			NoteID:     note.ID,
			Filename:   note.Filename,
			MimeType:   note.MimeType,
			SizeBytes:  note.SizeBytes,
			Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
			Nonce:      note.Nonce,
			ExpiresAt:  updated.ExpiresAt,
			MaxViews:   updated.MaxViews,
			ViewCount:  updated.ViewCount,
		})
	}
}

// writeSharePurged answers for a share_id that has a valid signature but no record. Only this
// server can sign a share_id, so the link did exist and has since been cleaned up: 410, not 404.
func writeSharePurged(w http.ResponseWriter) {
	writeError(w, http.StatusGone, "SHARE_GONE", "share link has expired, was revoked, or was deleted")
}

func writeShareInactive(w http.ResponseWriter, sh storage.Share, now time.Time) {
	switch {
	case sh.Revoked:
		writeError(w, http.StatusGone, "SHARE_REVOKED", "share link has been revoked")
	case !sh.ExpiresAt.IsZero() && !now.Before(sh.ExpiresAt):
		writeError(w, http.StatusGone, "SHARE_EXPIRED", "share link has expired")
	default:
		writeError(w, http.StatusGone, "SHARE_VIEW_LIMIT_REACHED", "share link has reached its maximum view limit")
	}
}

func toShareMetaResponse(sh storage.Share, now time.Time) shareMetaResponse {
	return shareMetaResponse{
		ShareID:     sh.ID,
		NoteID:      sh.NoteID,
		SharePath:   "/s/" + sh.ID,
		ExpiresAt:   sh.ExpiresAt,
		MaxViews:    sh.MaxViews,
		ViewCount:   sh.ViewCount,
		RequireAuth: sh.RequireAuth,
		Revoked:     sh.Revoked,
		Active:      sh.IsActive(now),
		CreatedAt:   sh.CreatedAt,
	}
}

// BuildShareURL formats a zero-knowledge temporary share URL with the note key in the fragment (#k=...).
func BuildShareURL(baseURL, shareID string, noteKey []byte) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return fmt.Sprintf("%s/s/%s#k=%s", base, shareID, base64.RawURLEncoding.EncodeToString(noteKey))
}

// ParseShareURL extracts the server base URL, share_id, and 256-bit note_key from a share URL.
func ParseShareURL(rawURL string) (baseURL, shareID string, noteKey []byte, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", nil, fmt.Errorf("share: invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", nil, errors.New("share: URL scheme must be http or https")
	}
	if u.Host == "" {
		return "", "", nil, errors.New("share: URL must include host")
	}
	const prefix = "/s/"
	if !strings.HasPrefix(u.Path, prefix) {
		return "", "", nil, errors.New("share: URL path must start with /s/")
	}
	shareID = strings.TrimPrefix(u.Path, prefix)
	if shareID == "" || strings.Contains(shareID, "/") {
		return "", "", nil, errors.New("share: invalid share_id in URL")
	}

	frag := strings.TrimSpace(u.Fragment)
	if !strings.HasPrefix(frag, "k=") {
		return "", "", nil, errors.New("share: URL fragment must contain #k=<base64url_key>")
	}
	keyB64 := strings.TrimPrefix(frag, "k=")
	noteKey, err = base64.RawURLEncoding.DecodeString(keyB64)
	if err != nil {
		noteKey, err = base64.URLEncoding.DecodeString(keyB64)
	}
	if err != nil || len(noteKey) != 32 {
		return "", "", nil, errors.New("share: invalid note key in URL fragment")
	}

	baseURL = scheme + "://" + u.Host
	return baseURL, shareID, noteKey, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
