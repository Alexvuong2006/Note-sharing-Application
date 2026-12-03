package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

var noteIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,64}$`)

type createNoteRequest struct {
	NoteID          string `json:"note_id"`
	Filename        string `json:"filename"`
	MimeType        string `json:"mime_type"`
	Ciphertext      string `json:"ciphertext"`
	Nonce           string `json:"nonce"`
	WrappedKey      string `json:"wrapped_key"`
	WrappedKeyNonce string `json:"wrapped_key_nonce"`
}

type noteMetaResponse struct {
	NoteID       string    `json:"note_id"`
	Filename     string    `json:"filename"`
	MimeType     string    `json:"mime_type"`
	SizeBytes    int64     `json:"size_bytes"`
	ActiveShares int       `json:"active_shares"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type noteFullResponse struct {
	NoteID          string    `json:"note_id"`
	Filename        string    `json:"filename"`
	MimeType        string    `json:"mime_type"`
	SizeBytes       int64     `json:"size_bytes"`
	Ciphertext      string    `json:"ciphertext"`
	Nonce           string    `json:"nonce"`
	WrappedKey      string    `json:"wrapped_key"`
	WrappedKeyNonce string    `json:"wrapped_key_nonce"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (s *Server) handleCreateNote(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	var req createNoteRequest
	if err := decodeJSON(w, r, MaxNoteBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "note payload exceeds maximum allowed size")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}

	filename := strings.TrimSpace(req.Filename)
	if filename == "" || len(filename) > 255 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "filename must be 1-255 characters")
		return
	}

	mimeType := strings.TrimSpace(req.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	if len(mimeType) > 128 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "mime_type is too long")
		return
	}

	noteID := strings.TrimSpace(req.NoteID)
	if noteID == "" {
		var err error
		noteID, err = auth.GenerateRandomID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate note_id")
			return
		}
	} else if !noteIDPattern.MatchString(noteID) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "note_id must be 16-64 characters matching [a-zA-Z0-9_-]")
		return
	}

	ciphertext, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.Ciphertext))
	if err != nil || len(ciphertext) == 0 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "ciphertext must be a non-empty base64 string")
		return
	}

	nonceRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.Nonce))
	if err != nil || len(nonceRaw) != GCMNonceBytes {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "nonce must be a base64-encoded 12-byte GCM nonce")
		return
	}

	wrappedKeyRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.WrappedKey))
	if err != nil || len(wrappedKeyRaw) == 0 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "wrapped_key must be a non-empty base64 string")
		return
	}

	wrappedKeyNonceRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.WrappedKeyNonce))
	if err != nil || len(wrappedKeyNonceRaw) != GCMNonceBytes {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "wrapped_key_nonce must be a base64-encoded 12-byte GCM nonce")
		return
	}

	now := time.Now().UTC()
	note := storage.Note{
		ID:              noteID,
		OwnerID:         userID,
		Filename:        filename,
		MimeType:        mimeType,
		Nonce:           base64.StdEncoding.EncodeToString(nonceRaw),
		WrappedKey:      base64.StdEncoding.EncodeToString(wrappedKeyRaw),
		WrappedKeyNonce: base64.StdEncoding.EncodeToString(wrappedKeyNonceRaw),
		SizeBytes:       int64(len(ciphertext)),
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if err := s.store.CreateNote(note, ciphertext); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "NOTE_EXISTS", "a note with this note_id already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to save note")
		return
	}

	writeJSON(w, http.StatusCreated, noteMetaResponse{
		NoteID:    note.ID,
		Filename:  note.Filename,
		MimeType:  note.MimeType,
		SizeBytes: note.SizeBytes,
		CreatedAt: note.CreatedAt,
		UpdatedAt: note.UpdatedAt,
	})
}

func (s *Server) handleListNotes(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	notes, err := s.store.ListNotesByOwner(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list notes")
		return
	}

	now := time.Now().UTC()
	resp := make([]noteMetaResponse, 0, len(notes))
	for _, n := range notes {
		activeShares, _ := s.store.CountActiveSharesByNote(n.ID, now)
		resp = append(resp, noteMetaResponse{
			NoteID:       n.ID,
			Filename:     n.Filename,
			MimeType:     n.MimeType,
			SizeBytes:    n.SizeBytes,
			ActiveShares: activeShares,
			CreatedAt:    n.CreatedAt,
			UpdatedAt:    n.UpdatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"notes": resp,
	})
}

func (s *Server) handleGetNote(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	noteID := r.PathValue("id")
	meta, err := s.store.GetNoteMeta(noteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to retrieve note")
		return
	}

	if meta.OwnerID != userID {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not have permission to access this note")
		return
	}

	note, ciphertext, err := s.store.GetNote(noteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to retrieve note")
		return
	}

	writeJSON(w, http.StatusOK, noteFullResponse{
		NoteID:          note.ID,
		Filename:        note.Filename,
		MimeType:        note.MimeType,
		SizeBytes:       note.SizeBytes,
		Ciphertext:      base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:           note.Nonce,
		WrappedKey:      note.WrappedKey,
		WrappedKeyNonce: note.WrappedKeyNonce,
		CreatedAt:       note.CreatedAt,
		UpdatedAt:       note.UpdatedAt,
	})
}

func (s *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	noteID := r.PathValue("id")
	meta, err := s.store.GetNoteMeta(noteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up note")
		return
	}

	if meta.OwnerID != userID {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not have permission to delete this note")
		return
	}

	if err := s.store.DeleteNote(noteID); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to delete note")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"note_id": noteID,
	})
}

