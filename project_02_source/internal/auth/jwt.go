package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	MinJWTSecretLen = 32
	JWTIssuer       = "noteshare-server"
)

var (
	// ErrInvalidToken indicates a malformed, expired, wrongly signed, or disallowed-algorithm JWT.
	ErrInvalidToken = errors.New("auth: invalid or expired token")
)

// Claims defines the JWT payload carried by authenticated sessions.
type Claims struct {
	Username string `json:"usr"`
	jwt.RegisteredClaims
}

// RevocationList tells whether a JWT ID was revoked before its natural expiry.
type RevocationList interface {
	IsTokenRevoked(jti string) bool
}

// TokenManager issues and validates HS256 JSON Web Tokens.
type TokenManager struct {
	secret  []byte
	ttl     time.Duration
	now     func() time.Time
	revoked RevocationList
}

// NewTokenManager constructs a TokenManager with a signing secret (>= 32 bytes) and token TTL.
func NewTokenManager(secret string, ttl time.Duration) (*TokenManager, error) {
	if len(secret) < MinJWTSecretLen {
		return nil, fmt.Errorf("auth: JWT secret must be at least %d bytes", MinJWTSecretLen)
	}
	if ttl <= 0 {
		return nil, errors.New("auth: JWT TTL must be positive")
	}
	return &TokenManager{
		secret: append([]byte(nil), []byte(secret)...),
		ttl:    ttl,
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetClock overrides the internal clock (intended for deterministic unit tests).
func (tm *TokenManager) SetClock(fn func() time.Time) {
	if fn != nil {
		tm.now = fn
	}
}

// SetRevocationList makes Verify reject tokens found in list.
func (tm *TokenManager) SetRevocationList(list RevocationList) {
	tm.revoked = list
}

// Issue creates a signed HS256 JWT for the given user.
func (tm *TokenManager) Issue(userID, username string) (string, time.Time, error) {
	if userID == "" || username == "" {
		return "", time.Time{}, errors.New("auth: userID and username are required")
	}

	jti, err := GenerateRandomID()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("auth: generate jti: %w", err)
	}

	now := tm.now().UTC()
	exp := now.Add(tm.ttl)
	claims := Claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    JWTIssuer,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        jti,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(tm.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("auth: sign jwt: %w", err)
	}
	return signed, exp, nil
}

// Verify parses and validates an HS256 JWT, rejecting expired tokens, wrong issuers,
// forged signatures, and non-HS256 algorithms (such as "none" or RS256).
func (tm *TokenManager) Verify(tokenStr string) (*Claims, error) {
	if tokenStr == "" {
		return nil, ErrInvalidToken
	}

	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method: %s", t.Method.Alg())
			}
			return tm.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(JWTIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(tm.now),
	)
	if err != nil || !parsed.Valid {
		return nil, ErrInvalidToken
	}
	if claims.Subject == "" || claims.Username == "" || claims.ID == "" {
		return nil, ErrInvalidToken
	}
	if tm.revoked != nil && tm.revoked.IsTokenRevoked(claims.ID) {
		return nil, ErrInvalidToken
	}
	return claims, nil
}
