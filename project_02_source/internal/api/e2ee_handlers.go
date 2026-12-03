package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

type sendInboxRequest struct {
	MessageID          string `json:"message_id"`
	RecipientUsername  string `json:"recipient_username"`
	NoteID             string `json:"note_id"`
	Filename           string `json:"filename"`
	MimeType           string `json:"mime_type"`
	EphemeralPublicKey string `json:"ephemeral_public_key"`
	EncryptedNoteKey   string `json:"encrypted_note_key"`
	KeyNonce           string `json:"key_nonce"`
	Ciphertext         string `json:"ciphertext"`
	Nonce              string `json:"nonce"`
	ExpiresAt          string `json:"expires_at"`
}

type inboxMetaResponse struct {
	MessageID         string     `json:"message_id"`
	SenderUsername    string     `json:"sender_username"`
	RecipientUsername string     `json:"recipient_username"`
	NoteID            string     `json:"note_id,omitempty"`
	Filename          string     `json:"filename"`
	MimeType          string     `json:"mime_type"`
	SizeBytes         int64      `json:"size_bytes"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

type inboxFullResponse struct {
	MessageID          string     `json:"message_id"`
	SenderUsername     string     `json:"sender_username"`
	RecipientUsername  string     `json:"recipient_username"`
	NoteID             string     `json:"note_id,omitempty"`
	Filename           string     `json:"filename"`
	MimeType           string     `json:"mime_type"`
	SizeBytes          int64      `json:"size_bytes"`
	EphemeralPublicKey string     `json:"ephemeral_public_key"`
	EncryptedNoteKey   string     `json:"encrypted_note_key,omitempty"`
	KeyNonce           string     `json:"key_nonce,omitempty"`
	Ciphertext         string     `json:"ciphertext"`
	Nonce              string     `json:"nonce"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

func (s *Server) handleGetUserPubKey(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "username is required")
		return
	}

	user, err := s.store.GetUserByUsername(username)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up user")
		return
	}

	if user.PublicKey == "" {
		writeError(w, http.StatusNotFound, "PUBLIC_KEY_NOT_FOUND", "user has not registered an X25519 public key")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":    user.ID,
		"username":   user.Username,
		"public_key": user.PublicKey,
	})
}

func (s *Server) handleSendInbox(w http.ResponseWriter, r *http.Request) {
	senderID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	senderUsername, _ := UsernameFromContext(r.Context())

	var req sendInboxRequest
	if err := decodeJSON(w, r, MaxNoteBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "inbox payload exceeds maximum allowed size")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}

	recipientName := strings.TrimSpace(req.RecipientUsername)
	if recipientName == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "recipient_username is required")
		return
	}

	recipient, err := s.store.GetUserByUsername(recipientName)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "RECIPIENT_NOT_FOUND", "recipient user does not exist")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up recipient")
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
	if noteID != "" && !noteIDPattern.MatchString(noteID) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "note_id must be 16-64 characters matching [a-zA-Z0-9_-]")
		return
	}

	msgID := strings.TrimSpace(req.MessageID)
	if msgID == "" {
		var err error
		msgID, err = auth.GenerateRandomID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate message_id")
			return
		}
	} else if !noteIDPattern.MatchString(msgID) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "message_id must be 16-64 characters matching [a-zA-Z0-9_-]")
		return
	}

	ephPubRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.EphemeralPublicKey))
	if err != nil || len(ephPubRaw) != auth.X25519KeyBytes {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "ephemeral_public_key must be a base64-encoded 32-byte X25519 key")
		return
	}

	var encNoteKeyB64, keyNonceB64 string
	if strings.TrimSpace(req.EncryptedNoteKey) != "" {
		encKeyRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.EncryptedNoteKey))
		if err != nil || len(encKeyRaw) == 0 {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "encrypted_note_key must be valid base64")
			return
		}
		keyNonceRaw, err := auth.DecodeBase64Flexible(strings.TrimSpace(req.KeyNonce))
		if err != nil || len(keyNonceRaw) != GCMNonceBytes {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "key_nonce must be a base64-encoded 12-byte GCM nonce")
			return
		}
		encNoteKeyB64 = base64.StdEncoding.EncodeToString(encKeyRaw)
		keyNonceB64 = base64.StdEncoding.EncodeToString(keyNonceRaw)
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

	var expiresAt *time.Time
	if rawExp := strings.TrimSpace(req.ExpiresAt); rawExp != "" {
		t, err := time.Parse(time.RFC3339, rawExp)
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expires_at must be a valid RFC3339 timestamp")
			return
		}
		t = t.UTC()
		if !t.After(time.Now().UTC()) {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expires_at must be in the future")
			return
		}
		expiresAt = &t
	}

	msg := storage.InboxMessage{
		ID:                 msgID,
		SenderID:           senderID,
		SenderUsername:     senderUsername,
		RecipientID:        recipient.ID,
		RecipientUsername:  recipient.Username,
		NoteID:             noteID,
		Filename:           filename,
		MimeType:           mimeType,
		EphemeralPublicKey: base64.RawURLEncoding.EncodeToString(ephPubRaw),
		EncryptedNoteKey:   encNoteKeyB64,
		KeyNonce:           keyNonceB64,
		Nonce:              base64.StdEncoding.EncodeToString(nonceRaw),
		SizeBytes:          int64(len(ciphertext)),
		ExpiresAt:          expiresAt,
		CreatedAt:          time.Now().UTC(),
	}

	if err := s.store.CreateInboxMessage(msg, ciphertext); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "MESSAGE_EXISTS", "an inbox message with this message_id already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to store inbox message")
		return
	}

	writeJSON(w, http.StatusCreated, inboxMetaResponse{
		MessageID:         msg.ID,
		SenderUsername:    msg.SenderUsername,
		RecipientUsername: msg.RecipientUsername,
		NoteID:            msg.NoteID,
		Filename:          msg.Filename,
		MimeType:          msg.MimeType,
		SizeBytes:         msg.SizeBytes,
		ExpiresAt:         msg.ExpiresAt,
		CreatedAt:         msg.CreatedAt,
	})
}

func (s *Server) handleListInbox(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	items, err := s.store.ListInboxByRecipient(userID, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list inbox")
		return
	}

	resp := make([]inboxMetaResponse, 0, len(items))
	for _, m := range items {
		resp = append(resp, inboxMetaResponse{
			MessageID:         m.ID,
			SenderUsername:    m.SenderUsername,
			RecipientUsername: m.RecipientUsername,
			NoteID:            m.NoteID,
			Filename:          m.Filename,
			MimeType:          m.MimeType,
			SizeBytes:         m.SizeBytes,
			ExpiresAt:         m.ExpiresAt,
			CreatedAt:         m.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items": resp,
	})
}

func (s *Server) handleGetInboxItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	msgID := r.PathValue("id")
	meta, err := s.store.GetInboxMessageMeta(msgID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "inbox message not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to read inbox message")
		return
	}

	if meta.RecipientID != userID {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "only the intended recipient can read this message")
		return
	}

	if meta.IsExpired(time.Now().UTC()) {
		writeError(w, http.StatusGone, "GONE", "inbox message has expired")
		return
	}

	msg, ciphertext, err := s.store.GetInboxMessage(msgID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "inbox message not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to read inbox message")
		return
	}

	writeJSON(w, http.StatusOK, inboxFullResponse{
		MessageID:          msg.ID,
		SenderUsername:     msg.SenderUsername,
		RecipientUsername:  msg.RecipientUsername,
		NoteID:             msg.NoteID,
		Filename:           msg.Filename,
		MimeType:           msg.MimeType,
		SizeBytes:          msg.SizeBytes,
		EphemeralPublicKey: msg.EphemeralPublicKey,
		EncryptedNoteKey:   msg.EncryptedNoteKey,
		KeyNonce:           msg.KeyNonce,
		Ciphertext:         base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:              msg.Nonce,
		ExpiresAt:          msg.ExpiresAt,
		CreatedAt:          msg.CreatedAt,
	})
}

func (s *Server) handleDeleteInboxItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	msgID := r.PathValue("id")
	msg, err := s.store.GetInboxMessageMeta(msgID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "inbox message not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up inbox message")
		return
	}

	if msg.RecipientID != userID && msg.SenderID != userID {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "you do not have permission to delete this message")
		return
	}

	if err := s.store.DeleteInboxMessage(msgID); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to delete inbox message")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":    true,
		"message_id": msgID,
	})
}

