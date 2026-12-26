/* Dedicated Web Worker running Go WebAssembly (noteshare_crypto.wasm) so Argon2id (64 MiB)
 * and AES-256-GCM / X25519 operations never block the browser UI thread.
 */
"use strict";

let initPromise = null;

async function ensureWasmReady() {
  if (self.__nsWasmReady) {
    return;
  }
  if (!initPromise) {
    initPromise = (async () => {
      const assetVer = new URL(self.location.href).searchParams.get("v") || "20261226";
      const wasmExecUrl = new URL(`../wasm/wasm_exec.js?v=${encodeURIComponent(assetVer)}`, self.location.href).href;
      const wasmBinUrl = new URL(`../wasm/noteshare_crypto.wasm?v=${encodeURIComponent(assetVer)}`, self.location.href).href;

      importScripts(wasmExecUrl);
      if (typeof Go !== "function") {
        throw new Error("wasm_exec.js did not expose Go runtime");
      }

      const go = new Go();
      let result;
      const resp = await fetch(wasmBinUrl, { cache: "default" });
      if (!resp.ok) {
        throw new Error(`Failed to fetch WASM binary (${resp.status}). Build ./cmd/wasm (GOOS=js GOARCH=wasm) or run scripts/build.ps1.`);
      }

      if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          result = await WebAssembly.instantiateStreaming(resp.clone(), go.importObject);
        } catch (_) {
          const buf = await resp.arrayBuffer();
          result = await WebAssembly.instantiate(buf, go.importObject);
        }
      } else {
        const buf = await resp.arrayBuffer();
        result = await WebAssembly.instantiate(buf, go.importObject);
      }

      // Start Go WASM runtime (stays alive via select{}).
      go.run(result.instance);

      for (let i = 0; i < 200 && !self.__nsWasmReady; i++) {
        await new Promise((r) => setTimeout(r, 10));
      }
      if (!self.__nsWasmReady) {
        throw new Error("Go WASM runtime did not become ready in time");
      }
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}

function unwrapResult(res, parseJSON) {
  if (!res || !res.ok) {
    throw new Error((res && res.error) || "WASM cryptographic operation failed");
  }
  return parseJSON ? JSON.parse(res.data) : res.data;
}

function zeroUint8(u8) {
  if (u8 && typeof u8.fill === "function") {
    u8.fill(0);
  }
}

self.onmessage = async (event) => {
  const { id, op, payload } = event.data || {};
  try {
    await ensureWasmReady();

    let data;
    const transfer = [];

    switch (op) {
      case "ping": {
        data = { ready: true };
        break;
      }
      case "deriveMasterKey": {
        data = unwrapResult(self.nsDeriveMasterKey(payload.password, payload.kdfSalt), false);
        break;
      }
      case "deriveAuthKey": {
        data = unwrapResult(self.nsDeriveAuthKey(payload.masterKey), false);
        break;
      }
      case "generateRegistrationMaterial": {
        data = unwrapResult(
          self.nsGenerateRegistrationMaterial(payload.username, payload.password),
          true
        );
        break;
      }
      case "encryptNote": {
        const plain = new Uint8Array(payload.plainBuffer);
        try {
          data = unwrapResult(self.nsEncryptNote(payload.masterKey, payload.noteID || "", plain), true);
        } finally {
          zeroUint8(plain);
        }
        break;
      }
      case "decryptNote": {
        const ct = new Uint8Array(payload.cipherBuffer);
        const plain = unwrapResult(
          self.nsDecryptNote(
            payload.masterKey,
            payload.noteID,
            ct,
            payload.nonce,
            payload.wrappedKey,
            payload.wrappedKeyNonce
          ),
          false
        );
        data = plain.buffer;
        transfer.push(plain.buffer);
        break;
      }
      case "unwrapNoteKey": {
        data = unwrapResult(
          self.nsUnwrapNoteKey(
            payload.masterKey,
            payload.noteID,
            payload.wrappedKey,
            payload.wrappedKeyNonce
          ),
          false
        );
        break;
      }
      case "decryptWithRawKey": {
        const ct = new Uint8Array(payload.cipherBuffer);
        const plain = unwrapResult(
          self.nsDecryptWithRawKey(payload.noteKey, payload.noteID, ct, payload.nonce),
          false
        );
        data = plain.buffer;
        transfer.push(plain.buffer);
        break;
      }
      case "encryptE2EE": {
        const plain = new Uint8Array(payload.plainBuffer);
        try {
          data = unwrapResult(
            self.nsEncryptE2EE(payload.recipientPublicKey, payload.messageID || "", plain),
            true
          );
        } finally {
          zeroUint8(plain);
        }
        break;
      }
      case "decryptE2EE": {
        const ct = new Uint8Array(payload.cipherBuffer);
        const plain = unwrapResult(
          self.nsDecryptE2EE(
            payload.masterKey,
            payload.username,
            payload.encryptedPrivateKey,
            payload.messageID,
            payload.ephemeralPublicKey,
            payload.encryptedNoteKey || "",
            payload.keyNonce || "",
            ct,
            payload.nonce
          ),
          false
        );
        data = plain.buffer;
        transfer.push(plain.buffer);
        break;
      }
      case "verifyOwnPublicKey": {
        data = unwrapResult(
          self.nsVerifyOwnPublicKey(
            payload.masterKey,
            payload.username,
            payload.encryptedPrivateKey,
            payload.serverPublicKey || ""
          ),
          true
        );
        break;
      }
      case "keyFingerprint": {
        data = unwrapResult(self.nsKeyFingerprint(payload.publicKey), false);
        break;
      }
      case "safetyNumber": {
        data = unwrapResult(self.nsSafetyNumber(payload.publicKeyA, payload.publicKeyB), false);
        break;
      }
      default:
        throw new Error(`Unknown crypto worker operation: ${op}`);
    }

    self.postMessage({ id, ok: true, data }, transfer);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
};
