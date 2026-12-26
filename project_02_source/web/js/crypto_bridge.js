/* Main-thread Promise facade over crypto_worker.js (Go WebAssembly).
 * Exposes window.NoteShareCrypto for app.js (Minh) and share_ui.js (Manh).
 */
(function (global) {
  "use strict";

  let worker = null;
  let nextReqId = 1;
  const pending = new Map();

  function getWorker() {
    if (!worker) {
      const workerUrl = new URL("./js/crypto_worker.js?v=20261226", document.baseURI).href;
      worker = new Worker(workerUrl);
      worker.onmessage = (event) => {
        const { id, ok, data, error } = event.data || {};
        const entry = pending.get(id);
        if (!entry) return;
        pending.delete(id);
        if (ok) {
          entry.resolve(data);
        } else {
          entry.reject(new Error(error || "Crypto operation failed"));
        }
      };
      worker.onerror = (event) => {
        const err = new Error(event.message || "Crypto worker crashed");
        for (const [, entry] of pending) {
          entry.reject(err);
        }
        pending.clear();
        worker = null;
      };
    }
    return worker;
  }

  function callWorker(op, payload, transfer) {
    return new Promise((resolve, reject) => {
      const id = nextReqId++;
      pending.set(id, { resolve, reject });
      getWorker().postMessage({ id, op, payload }, transfer || []);
    });
  }

  function zeroBytes(u8) {
    if (u8 && typeof u8.fill === "function") {
      u8.fill(0);
    }
  }

  function base64ToBytes(b64) {
    let norm = String(b64 || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    while (norm.length % 4 !== 0) {
      norm += "=";
    }
    const bin = atob(norm);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function toOwnedBuffer(bytes) {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return copy.buffer;
  }

  const NoteShareCrypto = {
    zeroBytes,
    base64ToBytes,

    async init() {
      return callWorker("ping", {});
    },

    async deriveMasterKey(password, kdfSalt) {
      return callWorker("deriveMasterKey", { password, kdfSalt });
    },

    async deriveAuthKey(masterKey) {
      return callWorker("deriveAuthKey", { masterKey });
    },

    async generateRegistrationMaterial(username, password) {
      return callWorker("generateRegistrationMaterial", { username, password });
    },

    async encryptNote(masterKey, noteID, plainUint8) {
      const plainBuffer = toOwnedBuffer(plainUint8);
      return callWorker(
        "encryptNote",
        { masterKey, noteID: noteID || "", plainBuffer },
        [plainBuffer]
      );
    },

    async decryptNote(masterKey, noteID, cipherB64, nonce, wrappedKey, wrappedKeyNonce) {
      const ct = base64ToBytes(cipherB64);
      const cipherBuffer = ct.buffer;
      const plainBuf = await callWorker(
        "decryptNote",
        { masterKey, noteID, cipherBuffer, nonce, wrappedKey, wrappedKeyNonce },
        [cipherBuffer]
      );
      return new Uint8Array(plainBuf);
    },

    async unwrapNoteKey(masterKey, noteID, wrappedKey, wrappedKeyNonce) {
      return callWorker("unwrapNoteKey", {
        masterKey,
        noteID,
        wrappedKey,
        wrappedKeyNonce,
      });
    },

    async decryptWithRawKey(noteKeyB64Url, noteID, cipherB64, nonce) {
      const ct = base64ToBytes(cipherB64);
      const cipherBuffer = ct.buffer;
      const plainBuf = await callWorker(
        "decryptWithRawKey",
        { noteKey: noteKeyB64Url, noteID, cipherBuffer, nonce },
        [cipherBuffer]
      );
      return new Uint8Array(plainBuf);
    },

    async encryptE2EE(recipientPublicKey, messageID, plainUint8) {
      const plainBuffer = toOwnedBuffer(plainUint8);
      return callWorker(
        "encryptE2EE",
        { recipientPublicKey, messageID: messageID || "", plainBuffer },
        [plainBuffer]
      );
    },

    async decryptE2EE(masterKey, username, encryptedPrivateKey, expectedMessageID, envelope) {
      // A swapped but valid message would decrypt under its own ID, so check the requested one.
      if (!expectedMessageID || envelope.message_id !== expectedMessageID) {
        throw new Error("Máy chủ trả về gói tin khác với gói tin đã yêu cầu.");
      }
      const ct = base64ToBytes(envelope.ciphertext);
      const cipherBuffer = ct.buffer;
      const plainBuf = await callWorker(
        "decryptE2EE",
        {
          masterKey,
          username,
          encryptedPrivateKey,
          messageID: expectedMessageID,
          ephemeralPublicKey: envelope.ephemeral_public_key,
          encryptedNoteKey: envelope.encrypted_note_key || "",
          keyNonce: envelope.key_nonce || "",
          cipherBuffer,
          nonce: envelope.nonce,
        },
        [cipherBuffer]
      );
      return new Uint8Array(plainBuf);
    },

    async verifyOwnPublicKey(masterKey, username, encryptedPrivateKey, serverPublicKey) {
      return callWorker("verifyOwnPublicKey", {
        masterKey,
        username,
        encryptedPrivateKey,
        serverPublicKey: serverPublicKey || "",
      });
    },

    async keyFingerprint(publicKey) {
      return callWorker("keyFingerprint", { publicKey });
    },

    async safetyNumber(publicKeyA, publicKeyB) {
      return callWorker("safetyNumber", { publicKeyA, publicKeyB });
    },
  };

  global.NoteShareCrypto = NoteShareCrypto;
})(window);
