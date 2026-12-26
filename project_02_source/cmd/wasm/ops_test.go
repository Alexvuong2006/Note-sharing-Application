package main

import (
	"bytes"
	"encoding/base64"
	"testing"

	appcrypto "noteshare/internal/crypto"
)

func fastKDF() appcrypto.KDFParams {
	return appcrypto.KDFParams{
		Memory:      8 * 1024,
		Iterations:  1,
		Parallelism: 1,
		KeyLength:   appcrypto.KeySize,
	}
}

func TestWasmOpsNoteEncryptDecryptAndShareUnwrap(t *testing.T) {
	reg, err := generateRegistrationMaterialWithParams("alice", "StrongPass2026!", fastKDF())
	if err != nil {
		t.Fatalf("generateRegistrationMaterialWithParams: %v", err)
	}
	mk, err := deriveMasterKeyWithParams("alice-wrong", reg.KDFSalt, fastKDF())
	if err != nil {
		t.Fatalf("derive wrong mk: %v", err)
	}
	goodMK, err := deriveMasterKeyWithParams("StrongPass2026!", reg.KDFSalt, fastKDF())
	if err != nil {
		t.Fatalf("derive good mk: %v", err)
	}

	// Logging in later must reproduce the auth_key sent at registration.
	authKey, err := DeriveAuthKeyB64(goodMK)
	if err != nil || authKey != reg.AuthKey {
		t.Fatalf("auth_key mismatch between registration and login: %q vs %q (%v)", authKey, reg.AuthKey, err)
	}

	plaintext := []byte("WebAssembly AES-256-GCM note compatible with CLI!")
	enc, err := EncryptNote(goodMK, "", plaintext)
	if err != nil {
		t.Fatalf("EncryptNote: %v", err)
	}
	if len(enc.NoteID) != 32 {
		t.Fatalf("unexpected note_id length: %d", len(enc.NoteID))
	}

	ctRaw, err := base64.StdEncoding.DecodeString(enc.Ciphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}

	// Decrypt with correct master key succeeds.
	got, err := DecryptNote(goodMK, enc.NoteID, ctRaw, enc.Nonce, enc.WrappedKey, enc.WrappedKeyNonce)
	if err != nil {
		t.Fatalf("DecryptNote: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plaintext)
	}

	// Wrong master key fails.
	if _, err := DecryptNote(mk, enc.NoteID, ctRaw, enc.Nonce, enc.WrappedKey, enc.WrappedKeyNonce); err == nil {
		t.Fatal("expected error when decrypting with wrong master key")
	}

	// Unwrap note_key for #k=... share URL and decrypt with raw key.
	rawKeyB64URL, err := UnwrapNoteKeyB64URL(goodMK, enc.NoteID, enc.WrappedKey, enc.WrappedKeyNonce)
	if err != nil {
		t.Fatalf("UnwrapNoteKeyB64URL: %v", err)
	}
	sharedGot, err := DecryptWithRawKey(rawKeyB64URL, enc.NoteID, ctRaw, enc.Nonce)
	if err != nil {
		t.Fatalf("DecryptWithRawKey: %v", err)
	}
	if !bytes.Equal(sharedGot, plaintext) {
		t.Fatalf("shared decrypt mismatch: got %q, want %q", sharedGot, plaintext)
	}
}

func TestWasmOpsE2EERoundTrip(t *testing.T) {
	bobReg, err := generateRegistrationMaterialWithParams("bob", "BobStrongPass2026!", fastKDF())
	if err != nil {
		t.Fatalf("bob registration material: %v", err)
	}
	bobMK, err := deriveMasterKeyWithParams("BobStrongPass2026!", bobReg.KDFSalt, fastKDF())
	if err != nil {
		t.Fatalf("bob master key: %v", err)
	}

	secret := []byte("E2EE payload from Web WASM to Bob")
	env, err := EncryptE2EE(bobReg.PublicKey, "", secret)
	if err != nil {
		t.Fatalf("EncryptE2EE: %v", err)
	}

	ctRaw, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode E2EE ciphertext: %v", err)
	}
	got, err := DecryptE2EE(
		bobMK, "bob", bobReg.EncryptedPrivateKey,
		env.MessageID, env.EphemeralPublicKey, env.EncryptedNoteKey, env.KeyNonce,
		ctRaw, env.Nonce,
	)
	if err != nil {
		t.Fatalf("DecryptE2EE: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("E2EE plaintext mismatch: got %q, want %q", got, secret)
	}

	aliceReg, err := generateRegistrationMaterialWithParams("alice", "AliceStrongPass2026!", fastKDF())
	if err != nil {
		t.Fatalf("alice registration material: %v", err)
	}
	fpBob, err := KeyFingerprintB64(bobReg.PublicKey)
	if err != nil || len(fpBob) != 39 {
		t.Fatalf("KeyFingerprintB64 failed: %q (%v)", fpBob, err)
	}
	sn1, err := SafetyNumberB64(aliceReg.PublicKey, bobReg.PublicKey)
	if err != nil {
		t.Fatalf("SafetyNumberB64(alice,bob): %v", err)
	}
	sn2, err := SafetyNumberB64(bobReg.PublicKey, aliceReg.PublicKey)
	if err != nil || sn1 != sn2 {
		t.Fatalf("SafetyNumberB64 must be symmetric: %q vs %q (%v)", sn1, sn2, err)
	}

	// VerifyOwnPublicKey succeeds with real public key and rejects a server-forged key (MITM).
	verified, err := VerifyOwnPublicKey(bobMK, "bob", bobReg.EncryptedPrivateKey, bobReg.PublicKey)
	if err != nil {
		t.Fatalf("VerifyOwnPublicKey valid: %v", err)
	}
	if verified.PublicKey != bobReg.PublicKey || verified.Fingerprint != fpBob {
		t.Fatalf("VerifyOwnPublicKey mismatch: got %+v", verified)
	}
	if _, err := VerifyOwnPublicKey(bobMK, "bob", bobReg.EncryptedPrivateKey, aliceReg.PublicKey); err == nil {
		t.Fatal("VerifyOwnPublicKey must reject mismatched server public key (MITM)")
	}
}
