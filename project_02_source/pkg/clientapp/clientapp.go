package clientapp

import (
	"crypto/ecdh"
	"time"

	"noteshare/internal/client"
	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/e2ee"
)

// Re-exported constants and types for integration tests in project_02_test.
const (
	KeySize        = appcrypto.KeySize
	NonceSize      = appcrypto.NonceSize
	TagSize        = appcrypto.TagSize
	PublicKeySize  = e2ee.PublicKeySize
	SessionKeySize = e2ee.SessionKeySize
)

var (
	ErrDecryptionFailed = appcrypto.ErrDecryptionFailed
	ErrInvalidKeySize   = appcrypto.ErrInvalidKeySize
	ErrInvalidNonceSize = appcrypto.ErrInvalidNonceSize
	ErrInvalidEnvelope  = e2ee.ErrInvalidEnvelope

	ErrOutputExists         = client.ErrOutputExists
	ErrServerCopyNotDeleted = client.ErrServerCopyNotDeleted
)

type (
	KDFParams     = appcrypto.KDFParams
	Envelope      = e2ee.Envelope
	Client        = client.Client
	Session       = client.Session
	NoteMeta      = client.NoteMeta
	InboxItemMeta = client.InboxItemMeta
	ShareMeta     = client.ShareMeta
	APIError      = client.APIError
)

// NewClient creates a Note-Sharing client targeting baseURL with local state in configDir.
func NewClient(baseURL, configDir string) *Client {
	return client.New(baseURL, configDir)
}

// FastKDFParams returns lightweight Argon2id parameters intended only for unit/integration tests.
func FastKDFParams() KDFParams {
	return KDFParams{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		KeyLength:   KeySize,
	}
}

// AES-256-GCM & Key Wrapping wrappers.
func GenerateKey() ([]byte, error)                        { return appcrypto.GenerateKey() }
func GenerateKDFSalt() ([]byte, error)                    { return appcrypto.GenerateKDFSalt() }
func ZeroBytes(b []byte)                                  { appcrypto.ZeroBytes(b) }
func NoteAAD(noteID string) []byte                        { return appcrypto.NoteAAD(noteID) }
func KeyWrapAAD(noteID string) []byte                     { return appcrypto.KeyWrapAAD(noteID) }
func Encrypt(key, pt, aad []byte) ([]byte, []byte, error) { return appcrypto.Encrypt(key, pt, aad) }
func Decrypt(key, nonce, ct, aad []byte) ([]byte, error) {
	return appcrypto.Decrypt(key, nonce, ct, aad)
}
func EncryptFile(key []byte, path string, aad []byte) ([]byte, []byte, error) {
	return appcrypto.EncryptFile(key, path, aad)
}
func DecryptToFile(key, nonce, ct, aad []byte, outPath string) error {
	return appcrypto.DecryptToFile(key, nonce, ct, aad, outPath)
}
func DeriveMasterKey(password string, salt []byte, p KDFParams) ([]byte, error) {
	return appcrypto.DeriveMasterKey(password, salt, p)
}
func DeriveAuthKey(masterKey []byte) ([]byte, error) { return appcrypto.DeriveAuthKey(masterKey) }
func WrapKey(masterKey, noteKey, aad []byte) ([]byte, []byte, error) {
	return appcrypto.WrapKey(masterKey, noteKey, aad)
}
func UnwrapKey(masterKey, nonce, wrapped, aad []byte) ([]byte, error) {
	return appcrypto.UnwrapKey(masterKey, nonce, wrapped, aad)
}

// E2EE X25519 + HKDF-SHA256 wrappers.
func GenerateIdentityKeyPair() (*ecdh.PrivateKey, error) { return e2ee.GenerateIdentityKeyPair() }
func ParsePublicKey(raw []byte) (*ecdh.PublicKey, error) { return e2ee.ParsePublicKey(raw) }
func SealPrivateKey(masterKey []byte, priv *ecdh.PrivateKey, username string) ([]byte, error) {
	return e2ee.SealPrivateKey(masterKey, priv, username)
}
func OpenPrivateKey(masterKey, sealed []byte, username string) (*ecdh.PrivateKey, error) {
	return e2ee.OpenPrivateKey(masterKey, sealed, username)
}
func DeriveSessionKey(priv *ecdh.PrivateKey, peerPub *ecdh.PublicKey, ephPub, recPub []byte, msgID string) ([]byte, error) {
	return e2ee.DeriveSessionKey(priv, peerPub, ephPub, recPub, msgID)
}
func EncryptForRecipient(recipientPub []byte, messageID string, plaintext []byte) (Envelope, error) {
	return e2ee.EncryptForRecipient(recipientPub, messageID, plaintext)
}
func DecryptFromSender(recipientPriv *ecdh.PrivateKey, env Envelope) ([]byte, error) {
	return e2ee.DecryptFromSender(recipientPriv, env)
}

// SendNoteE2EEWithTTL is a convenience alias matching Client.SendNoteE2EE.
func SendNoteE2EEWithTTL(c *Client, noteID, recipient, password string, ttl time.Duration) (InboxItemMeta, error) {
	return c.SendNoteE2EE(noteID, recipient, password, ttl)
}
