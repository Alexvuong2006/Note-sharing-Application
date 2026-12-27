/* HTTP REST client & non-secret session manager for NoteShare Web SPA.
 * Never persists plaintext passwords or master_key to localStorage/sessionStorage.
 */
(function (global) {
  "use strict";

  const STORAGE_KEY_SERVER = "noteshare_server_url";
  const STORAGE_KEY_SESSION = "noteshare_session";

  function normalizeBaseURL(raw) {
    return String(raw || "").trim().replace(/\/+$/, "");
  }

  function defaultServerURL() {
    const saved = normalizeBaseURL(localStorage.getItem(STORAGE_KEY_SERVER));
    if (saved) return saved;
    const proto = window.location.protocol;
    const host = window.location.hostname;
    if ((proto === "http:" || proto === "https:") && !host.endsWith("github.io")) {
      return normalizeBaseURL(window.location.origin);
    }
    return "http://127.0.0.1:8080";
  }

  function isMixedContentRisk(serverURL) {
    if (window.location.protocol !== "https:") return false;
    try {
      const u = new URL(serverURL);
      if (u.protocol !== "http:") return false;
      return u.hostname !== "localhost" && u.hostname !== "127.0.0.1";
    } catch (_) {
      return false;
    }
  }

  function loadSession() {
    try {
      const raw = sessionStorage.getItem(STORAGE_KEY_SESSION);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.token) return null;
      return parsed;
    } catch (_) {
      return null;
    }
  }

  function saveSession(sess) {
    if (!sess) {
      sessionStorage.removeItem(STORAGE_KEY_SESSION);
      return;
    }
    // Only store JWT and public/encrypted metadata — never password or master_key.
    const safe = {
      server_url: sess.server_url || getServerURL(),
      token: sess.token,
      expires_at: sess.expires_at || "",
      user_id: sess.user_id || "",
      username: sess.username || "",
      kdf_salt: sess.kdf_salt || "",
      public_key: sess.public_key || "",
      verified_fingerprint: sess.verified_fingerprint || "",
      encrypted_private_key: sess.encrypted_private_key || "",
    };
    sessionStorage.setItem(STORAGE_KEY_SESSION, JSON.stringify(safe));
  }

  function clearSession() {
    sessionStorage.removeItem(STORAGE_KEY_SESSION);
  }

  let currentServerURL = defaultServerURL();

  function getServerURL() {
    return currentServerURL;
  }

  function setServerURL(raw) {
    const norm = normalizeBaseURL(raw);
    if (!norm) {
      throw new Error("Địa chỉ Server URL không được để trống");
    }
    const parsed = new URL(norm);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Server URL phải dùng giao thức http:// hoặc https://");
    }
    currentServerURL = norm;
    localStorage.setItem(STORAGE_KEY_SERVER, norm);
    return currentServerURL;
  }

  function isSameOrigin(targetURL, referenceURL) {
    try {
      return new URL(targetURL).origin === new URL(referenceURL).origin;
    } catch (_) {
      return false;
    }
  }

  async function requestJSON(method, path, body, options) {
    const opts = options || {};
    const base = normalizeBaseURL(opts.baseURL || currentServerURL);
    const url = path.startsWith("http://") || path.startsWith("https://") ? path : base + path;

    const headers = {
      Accept: "application/json",
    };
    if (body !== undefined && body !== null) {
      headers["Content-Type"] = "application/json";
    }

    const sess = loadSession();
    if (opts.auth !== false && sess && sess.token) {
      // Guard against leaking Bearer JWT to a different origin.
      if (isSameOrigin(url, sess.server_url || currentServerURL)) {
        headers["Authorization"] = "Bearer " + sess.token;
      }
    }

    const resp = await fetch(url, {
      method,
      headers,
      body: body !== undefined && body !== null ? JSON.stringify(body) : undefined,
      cache: "no-store",
    });

    const text = await resp.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch (_) {
        parsed = null;
      }
    }

    if (!resp.ok) {
      const errObj = new Error(
        (parsed && parsed.error && parsed.error.message) ||
          `HTTP ${resp.status} ${resp.statusText}`
      );
      errObj.status = resp.status;
      errObj.code = (parsed && parsed.error && parsed.error.code) || "";
      const retryAfter = resp.headers.get("Retry-After");
      if (retryAfter) {
        const secs = parseInt(retryAfter, 10);
        if (!Number.isNaN(secs)) {
          errObj.retryAfter = secs;
        }
      }
      throw errObj;
    }

    return parsed;
  }

  const NoteShareAPI = {
    getServerURL,
    setServerURL,
    isMixedContentRisk,
    isSameOrigin,
    loadSession,
    saveSession,
    clearSession,
    requestJSON,

    health() {
      return requestJSON("GET", "/api/health", null, { auth: false });
    },

    register(payload) {
      return requestJSON("POST", "/api/register", payload, { auth: false });
    },

    // Returns the salt needed to derive auth_key; the password itself is never sent.
    prelogin(username) {
      return requestJSON("POST", "/api/prelogin", { username }, { auth: false });
    },

    login(username, authKey) {
      return requestJSON("POST", "/api/login", { username, auth_key: authKey }, { auth: false });
    },

    logout() {
      return requestJSON("POST", "/api/logout", null);
    },

    me() {
      return requestJSON("GET", "/api/me", null);
    },

    listNotes() {
      return requestJSON("GET", "/api/notes", null);
    },

    createNote(payload) {
      return requestJSON("POST", "/api/notes", payload);
    },

    getNote(noteID) {
      return requestJSON("GET", "/api/notes/" + encodeURIComponent(noteID), null);
    },

    deleteNote(noteID) {
      return requestJSON("DELETE", "/api/notes/" + encodeURIComponent(noteID), null);
    },

    getUserPubKey(username) {
      return requestJSON("GET", "/api/users/" + encodeURIComponent(username) + "/pubkey", null);
    },

    sendInbox(payload) {
      return requestJSON("POST", "/api/inbox", payload);
    },

    listInbox() {
      return requestJSON("GET", "/api/inbox", null);
    },

    getInboxItem(messageID) {
      return requestJSON("GET", "/api/inbox/" + encodeURIComponent(messageID), null);
    },

    deleteInboxItem(messageID) {
      return requestJSON("DELETE", "/api/inbox/" + encodeURIComponent(messageID), null);
    },

    // Share endpoints exposed for Manh's share_ui.js (W-H1/W-H2)
    createShare(noteID, payload) {
      return requestJSON("POST", "/api/notes/" + encodeURIComponent(noteID) + "/share", payload);
    },

    listNoteShares(noteID) {
      return requestJSON("GET", "/api/notes/" + encodeURIComponent(noteID) + "/shares", null);
    },

    revokeShare(shareID) {
      return requestJSON("DELETE", "/api/shares/" + encodeURIComponent(shareID), null);
    },

    accessShare(shareID, targetBaseURL) {
      return requestJSON(
        "GET",
        "/s/" + encodeURIComponent(shareID) + "?format=json",
        null,
        { baseURL: targetBaseURL || currentServerURL }
      );
    },
  };

  global.NoteShareAPI = NoteShareAPI;
})(window);
