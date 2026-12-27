package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"noteshare/internal/auth"
	"noteshare/internal/storage"
)

// The API has no field for the account password: clients send auth_key = HKDF(master_key), and
// decodeJSON rejects unknown fields, so a client that still sends "password" gets a 400.
type registerRequest struct {
	Username            string `json:"username"`
	AuthKey             string `json:"auth_key"`
	KDFSalt             string `json:"kdf_salt"`
	PublicKey           string `json:"public_key"`
	EncryptedPrivateKey string `json:"encrypted_private_key"`
}

type userResponse struct {
	UserID              string    `json:"user_id"`
	Username            string    `json:"username"`
	KDFSalt             string    `json:"kdf_salt"`
	PublicKey           string    `json:"public_key,omitempty"`
	EncryptedPrivateKey string    `json:"encrypted_private_key,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
}

type preloginRequest struct {
	Username string `json:"username"`
}

type loginRequest struct {
	Username string `json:"username"`
	AuthKey  string `json:"auth_key"`
	// LegacyPassword is sent once, on explicit user request, to migrate an old account.
	LegacyPassword string `json:"legacy_password"`
}

type loginResponse struct {
	Token     string       `json:"token"`
	TokenType string       `json:"token_type"`
	ExpiresAt time.Time    `json:"expires_at"`
	User      userResponse `json:"user"`
}

type updateKeysRequest struct {
	AuthKey             string `json:"auth_key"`
	PublicKey           string `json:"public_key"`
	EncryptedPrivateKey string `json:"encrypted_private_key"`
}

func toUserResponse(u storage.User) userResponse {
	return userResponse{
		UserID:              u.ID,
		Username:            u.Username,
		KDFSalt:             u.KDFSalt,
		PublicKey:           u.PublicKey,
		EncryptedPrivateKey: u.EncryptedPrivateKey,
		CreatedAt:           u.CreatedAt,
	}
}

// writeAuthError maps errors shared by every credential-checking endpoint and reports whether
// it handled err.
func writeAuthError(w http.ResponseWriter, err error) bool {
	var rlErr *auth.RateLimitError
	switch {
	case errors.As(err, &rlErr):
		secs := int(rlErr.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", rlErr.Error())
	case errors.Is(err, auth.ErrServerBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "SERVER_BUSY", "server is busy, try again later")
	case errors.Is(err, auth.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
	default:
		return false
	}
	return true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(w, r, DefaultMaxBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}

	user, err := s.authSvc.Register(auth.RegisterInput{
		Username:            req.Username,
		AuthKey:             req.AuthKey,
		KDFSalt:             req.KDFSalt,
		PublicKey:           req.PublicKey,
		EncryptedPrivateKey: req.EncryptedPrivateKey,
	}, clientIPWithTrustedProxies(r, s.trustedProxies))
	if err != nil {
		switch {
		case writeAuthError(w, err):
		case errors.Is(err, auth.ErrUsernameTaken):
			writeError(w, http.StatusConflict, "USERNAME_TAKEN", "username is already taken")
		default:
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to register user")
		}
		return
	}

	writeJSON(w, http.StatusCreated, toUserResponse(user))
}

// handlePrelogin returns the kdf_salt needed to derive auth_key. The username travels in the body
// rather than the URL so it does not end up in access logs.
func (s *Server) handlePrelogin(w http.ResponseWriter, r *http.Request) {
	var req preloginRequest
	if err := decodeJSON(w, r, DefaultMaxBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}
	salt, err := s.authSvc.KDFSalt(req.Username)
	if err != nil {
		if !writeAuthError(w, err) {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load kdf_salt")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kdf_salt": salt})
}

// handleLogout revokes the JWT used for this request.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	if err := s.authSvc.Logout(claims); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to revoke session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, DefaultMaxBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}

	res, err := s.authSvc.Login(auth.LoginInput{
		Username:       req.Username,
		AuthKey:        req.AuthKey,
		LegacyPassword: req.LegacyPassword,
	}, clientIPWithTrustedProxies(r, s.trustedProxies))
	if err != nil {
		if !writeAuthError(w, err) {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to process login")
		}
		return
	}

	writeJSON(w, http.StatusOK, loginResponse{
		Token:     res.Token,
		TokenType: "Bearer",
		ExpiresAt: res.ExpiresAt,
		User:      toUserResponse(res.User),
	})
}

func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	user, err := s.store.GetUserByID(userID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load profile")
		return
	}

	writeJSON(w, http.StatusOK, toUserResponse(user))
}

func (s *Server) handleUpdateKeys(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}

	var req updateKeysRequest
	if err := decodeJSON(w, r, DefaultMaxBodyBytes, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request body")
		return
	}

	user, err := s.authSvc.UpdateKeys(userID, req.AuthKey, req.PublicKey, req.EncryptedPrivateKey, clientIPWithTrustedProxies(r, s.trustedProxies))
	if err != nil {
		switch {
		case writeAuthError(w, err):
		case errors.Is(err, storage.ErrNotFound):
			writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
		default:
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update keys")
		}
		return
	}

	writeJSON(w, http.StatusOK, toUserResponse(user))
}
