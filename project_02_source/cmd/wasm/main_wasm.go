//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	appcrypto "noteshare/internal/crypto"
)

func jsOK(val any) js.Value {
	return js.ValueOf(map[string]any{
		"ok":   true,
		"data": val,
	})
}

func jsJSONResult(v any) js.Value {
	b, err := json.Marshal(v)
	if err != nil {
		return jsErr(err.Error())
	}
	return jsOK(string(b))
}

func jsErr(msg string) js.Value {
	return js.ValueOf(map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func bytesFromJS(v js.Value) []byte {
	if v.IsUndefined() || v.IsNull() {
		return nil
	}
	bl := v.Get("byteLength")
	if bl.IsUndefined() || bl.IsNull() {
		return nil
	}
	n := bl.Int()
	buf := make([]byte, n)
	js.CopyBytesToGo(buf, v)
	return buf
}

func bytesToJS(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

func main() {
	g := js.Global()

	// nsDeriveMasterKey(password, kdfSaltB64) -> { ok, data: masterKeyB64 }
	g.Set("nsDeriveMasterKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return jsErr("nsDeriveMasterKey requires (password, kdfSaltB64)")
		}
		mk, err := DeriveMasterKeyB64(args[0].String(), args[1].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsOK(mk)
	}))

	// nsDeriveAuthKey(masterKeyB64) -> { ok, data: authKeyB64URL }
	g.Set("nsDeriveAuthKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return jsErr("nsDeriveAuthKey requires (masterKeyB64)")
		}
		authKey, err := DeriveAuthKeyB64(args[0].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsOK(authKey)
	}))

	// nsGenerateRegistrationMaterial(username, password) -> { ok, data: JSON }
	g.Set("nsGenerateRegistrationMaterial", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return jsErr("nsGenerateRegistrationMaterial requires (username, password)")
		}
		res, err := GenerateRegistrationMaterial(args[0].String(), args[1].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsJSONResult(res)
	}))

	// nsEncryptNote(masterKeyB64, noteID, plainUint8Array) -> { ok, data: JSON }
	g.Set("nsEncryptNote", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 3 {
			return jsErr("nsEncryptNote requires (masterKeyB64, noteID, plainBytes)")
		}
		plain := bytesFromJS(args[2])
		defer appcrypto.ZeroBytes(plain)

		res, err := EncryptNote(args[0].String(), args[1].String(), plain)
		if err != nil {
			return jsErr(err.Error())
		}
		return jsJSONResult(res)
	}))

	// nsDecryptNote(masterKeyB64, noteID, cipherUint8Array, nonceB64, wrappedKeyB64, wrappedNonceB64) -> { ok, data: Uint8Array }
	g.Set("nsDecryptNote", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 6 {
			return jsErr("nsDecryptNote requires (masterKeyB64, noteID, cipherBytes, nonceB64, wrappedKeyB64, wrappedNonceB64)")
		}
		ct := bytesFromJS(args[2])
		plain, err := DecryptNote(
			args[0].String(),
			args[1].String(),
			ct,
			args[3].String(),
			args[4].String(),
			args[5].String(),
		)
		if err != nil {
			return jsErr(err.Error())
		}
		out := bytesToJS(plain)
		appcrypto.ZeroBytes(plain)
		return jsOK(out)
	}))

	// nsUnwrapNoteKey(masterKeyB64, noteID, wrappedKeyB64, wrappedNonceB64) -> { ok, data: noteKeyB64URL }
	g.Set("nsUnwrapNoteKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 4 {
			return jsErr("nsUnwrapNoteKey requires (masterKeyB64, noteID, wrappedKeyB64, wrappedNonceB64)")
		}
		keyB64URL, err := UnwrapNoteKeyB64URL(args[0].String(), args[1].String(), args[2].String(), args[3].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsOK(keyB64URL)
	}))

	// nsDecryptWithRawKey(noteKeyB64Url, noteID, cipherUint8Array, nonceB64) -> { ok, data: Uint8Array }
	g.Set("nsDecryptWithRawKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 4 {
			return jsErr("nsDecryptWithRawKey requires (noteKeyB64Url, noteID, cipherBytes, nonceB64)")
		}
		ct := bytesFromJS(args[2])
		plain, err := DecryptWithRawKey(args[0].String(), args[1].String(), ct, args[3].String())
		if err != nil {
			return jsErr(err.Error())
		}
		out := bytesToJS(plain)
		appcrypto.ZeroBytes(plain)
		return jsOK(out)
	}))

	// nsEncryptE2EE(recipientPubB64, messageID, plainUint8Array) -> { ok, data: JSON }
	g.Set("nsEncryptE2EE", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 3 {
			return jsErr("nsEncryptE2EE requires (recipientPubB64, messageID, plainBytes)")
		}
		plain := bytesFromJS(args[2])
		defer appcrypto.ZeroBytes(plain)

		res, err := EncryptE2EE(args[0].String(), args[1].String(), plain)
		if err != nil {
			return jsErr(err.Error())
		}
		return jsJSONResult(res)
	}))

	// nsDecryptE2EE(masterKeyB64, username, sealedPrivB64, messageID, ephPubB64, encNoteKeyB64, keyNonceB64, cipherUint8Array, nonceB64)
	g.Set("nsDecryptE2EE", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 9 {
			return jsErr("nsDecryptE2EE requires 9 arguments")
		}
		ct := bytesFromJS(args[7])
		plain, err := DecryptE2EE(
			args[0].String(),
			args[1].String(),
			args[2].String(),
			args[3].String(),
			args[4].String(),
			args[5].String(),
			args[6].String(),
			ct,
			args[8].String(),
		)
		if err != nil {
			return jsErr(err.Error())
		}
		out := bytesToJS(plain)
		appcrypto.ZeroBytes(plain)
		return jsOK(out)
	}))

	// nsVerifyOwnPublicKey(masterKeyB64, username, sealedPrivB64, serverPubB64) -> { ok, data: JSON }
	g.Set("nsVerifyOwnPublicKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 4 {
			return jsErr("nsVerifyOwnPublicKey requires (masterKeyB64, username, sealedPrivB64, serverPubB64)")
		}
		res, err := VerifyOwnPublicKey(args[0].String(), args[1].String(), args[2].String(), args[3].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsJSONResult(res)
	}))

	// nsKeyFingerprint(pubB64) -> { ok, data: "XXXX-XXXX-..." }
	g.Set("nsKeyFingerprint", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return jsErr("nsKeyFingerprint requires (pubB64)")
		}
		fp, err := KeyFingerprintB64(args[0].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsOK(fp)
	}))

	// nsSafetyNumber(pubAB64, pubBB64) -> { ok, data: "XXXX-XXXX-..." }
	g.Set("nsSafetyNumber", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return jsErr("nsSafetyNumber requires (pubAB64, pubBB64)")
		}
		sn, err := SafetyNumberB64(args[0].String(), args[1].String())
		if err != nil {
			return jsErr(err.Error())
		}
		return jsOK(sn)
	}))

	g.Set("__nsWasmReady", true)
	select {}
}
