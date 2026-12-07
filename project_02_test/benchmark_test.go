package noteshare_test

import (
	"crypto/rand"
	"testing"

	"noteshare/pkg/clientapp"
)

func makeRandomPayload(b *testing.B, size int) []byte {
	b.Helper()
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		b.Fatalf("rand.Read: %v", err)
	}
	return buf
}

func BenchmarkAESGCM_Encrypt_1MiB(b *testing.B) {
	key, err := clientapp.GenerateKey()
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(key)
	payload := makeRandomPayload(b, 1<<20)
	aad := clientapp.NoteAAD("bench_note_1mib_0001")

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := clientapp.Encrypt(key, payload, aad); err != nil {
			b.Fatalf("Encrypt: %v", err)
		}
	}
}

func BenchmarkAESGCM_Decrypt_1MiB(b *testing.B) {
	key, err := clientapp.GenerateKey()
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(key)
	payload := makeRandomPayload(b, 1<<20)
	aad := clientapp.NoteAAD("bench_note_1mib_0002")
	ct, nonce, err := clientapp.Encrypt(key, payload, aad)
	if err != nil {
		b.Fatalf("Encrypt: %v", err)
	}

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := clientapp.Decrypt(key, nonce, ct, aad); err != nil {
			b.Fatalf("Decrypt: %v", err)
		}
	}
}

func BenchmarkAESGCM_Encrypt_10MiB(b *testing.B) {
	key, err := clientapp.GenerateKey()
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(key)
	payload := makeRandomPayload(b, 10<<20)
	aad := clientapp.NoteAAD("bench_note_10mib_001")

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := clientapp.Encrypt(key, payload, aad); err != nil {
			b.Fatalf("Encrypt: %v", err)
		}
	}
}

func BenchmarkAESGCM_Decrypt_10MiB(b *testing.B) {
	key, err := clientapp.GenerateKey()
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	defer clientapp.ZeroBytes(key)
	payload := makeRandomPayload(b, 10<<20)
	aad := clientapp.NoteAAD("bench_note_10mib_002")
	ct, nonce, err := clientapp.Encrypt(key, payload, aad)
	if err != nil {
		b.Fatalf("Encrypt: %v", err)
	}

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := clientapp.Decrypt(key, nonce, ct, aad); err != nil {
			b.Fatalf("Decrypt: %v", err)
		}
	}
}

func BenchmarkArgon2id_MasterKey_Default64MiB(b *testing.B) {
	salt, err := clientapp.GenerateKDFSalt()
	if err != nil {
		b.Fatalf("GenerateKDFSalt: %v", err)
	}
	params := clientapp.KDFParams{
		Memory:      64 * 1024,
		Iterations:  2,
		Parallelism: 4,
		KeyLength:   clientapp.KeySize,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mk, err := clientapp.DeriveMasterKey("BenchStrongPassword2026!", salt, params)
		if err != nil {
			b.Fatalf("DeriveMasterKey: %v", err)
		}
		clientapp.ZeroBytes(mk)
	}
}

func BenchmarkE2EE_X25519_HKDF_RoundTrip_1MiB(b *testing.B) {
	bobPriv, err := clientapp.GenerateIdentityKeyPair()
	if err != nil {
		b.Fatalf("GenerateIdentityKeyPair: %v", err)
	}
	bobPub := bobPriv.PublicKey().Bytes()
	payload := makeRandomPayload(b, 1<<20)

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := clientapp.EncryptForRecipient(bobPub, "bench_e2ee_msg_00001", payload)
		if err != nil {
			b.Fatalf("EncryptForRecipient: %v", err)
		}
		if _, err := clientapp.DecryptFromSender(bobPriv, env); err != nil {
			b.Fatalf("DecryptFromSender: %v", err)
		}
	}
}
