/* NoteShare Web SPA controller: Auth, Server URL, Password Modal, Notes, and E2EE.
 * All server/user strings are rendered exclusively via textContent / DOM APIs (no raw innerHTML).
 */
(function (global) {
  "use strict";

  const API = global.NoteShareAPI;
  const Crypto = global.NoteShareCrypto;

  const MAX_FILE_BYTES = 14 * 1024 * 1024; // ~14 MiB raw fits safely inside 20 MiB base64 JSON limit
  const THEME_KEY = "noteshare_theme";
  const PEER_PINS_KEY = "noteshare_peer_pins";

  // Hook registry for Manh's share_ui.js (W-H1..W-H3)
  const Hooks = (global.NoteShareHooks = global.NoteShareHooks || {
    onShareNote: null,
    onOpenShareView: null,
  });

  const state = {
    activeTab: "notes",
    notes: [],
    inbox: [],
    selectedUploadFile: null,
    e2eeSource: "file",
    wasmReady: false,
    ownFingerprint: "",
  };

  function $(id) {
    return document.getElementById(id);
  }

  // Same rules as sanitizeOutputFilename in the CLI (internal/client/output.go).
  function sanitizeFilename(name, fallback) {
    const parts = String(name || "").trim().replace(/\\/g, "/").split("/");
    const base = parts[parts.length - 1]
      .replace(/[\p{Cc}\p{Cf}\uFFFD]/gu, "")
      .replace(/[<>:"|?*]/g, "_")
      .replace(/[.\s]+$/, "")
      .trim();
    if (!base.replace(/_/g, "")) {
      return fallback || "note.bin";
    }
    if (base.startsWith(".")) {
      return "_" + base;
    }
    if (/^(con|prn|aux|nul|conin\$|conout\$|com[1-9]|lpt[1-9])\s*(\.|$)/i.test(base)) {
      return "_" + base;
    }
    return base;
  }

  // --- Pinned peer keys (trust on first use) ---
  // Public keys only, kept in localStorage so a key change is still noticed after a reload.
  // Entries are separated by server and by local account.
  function peerPinKey(peer) {
    const sess = API.loadSession();
    return [
      pinOrigin(API.getServerURL()),
      (sess && sess.username ? sess.username : "").toLowerCase(),
      peer.toLowerCase(),
    ].join("|");
  }

  // Loopback names are merged, as in the CLI, so that switching between 127.0.0.1 and localhost
  // does not lose the pins.
  function pinOrigin(serverURL) {
    const u = new URL(serverURL);
    if (/^127(\.\d+){3}$/.test(u.hostname) || u.hostname === "[::1]") {
      u.hostname = "localhost";
    }
    return u.origin;
  }

  // Entries saved before loopback names were merged still use the address as typed.
  function normalizePins(stored) {
    const pins = {};
    for (const [key, entry] of Object.entries(stored)) {
      const [server, ...rest] = key.split("|");
      let newKey = key;
      try {
        newKey = [pinOrigin(server), ...rest].join("|");
      } catch (_) {
        // Not a server address: keep the entry as it is.
      }
      const prev = Object.prototype.hasOwnProperty.call(pins, newKey) ? pins[newKey] : null;
      // Two different keys for one peer: match neither until the user re-verifies.
      pins[newKey] =
        prev && prev.public_key !== entry.public_key
          ? { public_key: "", fingerprint: "conflicting pins" }
          : entry;
    }
    return pins;
  }

  function loadPeerPins() {
    const raw = localStorage.getItem(PEER_PINS_KEY);
    if (raw === null) return {};
    let pins = null;
    try {
      pins = JSON.parse(raw);
    } catch (_) {
      pins = null;
    }
    if (!pins || typeof pins !== "object" || Array.isArray(pins)) {
      // Treating this as "no pins" would silently switch off key-change detection.
      throw new Error(
        `Danh sách khóa đã ghim (${PEER_PINS_KEY}) trong trình duyệt bị hỏng. Hãy xóa mục này rồi đối chiếu lại Safety Number.`
      );
    }
    return normalizePins(pins);
  }

  function getPeerPin(peer) {
    const pins = loadPeerPins();
    const key = peerPinKey(peer);
    return Object.prototype.hasOwnProperty.call(pins, key) ? pins[key] : null;
  }

  function savePeerPin(peer, publicKey, fingerprint) {
    const pins = loadPeerPins();
    pins[peerPinKey(peer)] = { public_key: publicKey, fingerprint };
    localStorage.setItem(PEER_PINS_KEY, JSON.stringify(pins));
  }

  function formatBytes(n) {
    const num = Number(n) || 0;
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KiB`;
    return `${(num / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString("vi-VN", {
        hour12: false,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_) {
      return String(iso);
    }
  }

  function setBusy(active, text) {
    const el = $("busy-overlay");
    if (!el) return;
    if (active) {
      $("busy-text").textContent = text || "Đang xử lý mật mã...";
      el.classList.remove("hidden");
    } else {
      el.classList.add("hidden");
    }
  }

  // action is optional: { label, onClick } adds a button next to the message.
  function showBanner(message, kind, action) {
    const container = $("banner-container");
    if (!container) return;
    const div = document.createElement("div");
    div.className = `banner banner-${kind || "ok"}`;

    const span = document.createElement("span");
    span.textContent = message;
    div.appendChild(span);

    if (action) {
      const actionBtn = document.createElement("button");
      actionBtn.type = "button";
      actionBtn.className = "btn btn-xs btn-primary";
      actionBtn.textContent = action.label;
      actionBtn.addEventListener("click", () => {
        div.remove();
        action.onClick();
      });
      div.appendChild(actionBtn);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-xs btn-ghost";
    closeBtn.textContent = "Đóng";
    closeBtn.addEventListener("click", () => div.remove());
    div.appendChild(closeBtn);

    container.replaceChildren(div);
  }

  function clearBanner() {
    const container = $("banner-container");
    if (container) container.replaceChildren();
  }

  function triggerDownload(uint8Bytes, filename, mimeType) {
    const blob = new Blob([uint8Bytes], { type: mimeType || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = sanitizeFilename(filename, "download.bin");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // On-demand password modal (master_key is derived in RAM and never stored).
  let pwModalResolver = null;

  function requestPassword(description) {
    if (pwModalResolver) {
      const prev = pwModalResolver;
      pwModalResolver = null;
      prev(null);
    }
    return new Promise((resolve) => {
      pwModalResolver = resolve;
      $("pw-modal-desc").textContent =
        description ||
        "Nhập mật khẩu tài khoản để dẫn xuất master_key trong RAM (bị xóa ngay sau khi hoàn tất).";
      $("pw-modal-input").value = "";
      $("pw-modal-error").classList.add("hidden");
      $("password-modal").classList.remove("hidden");
      $("pw-modal-input").focus();
    });
  }

  function closePasswordModal(value) {
    $("password-modal").classList.add("hidden");
    $("pw-modal-input").value = "";
    const fn = pwModalResolver;
    pwModalResolver = null;
    if (fn) fn(value);
  }

  function initPasswordModal() {
    $("form-password-modal").addEventListener("submit", (e) => {
      e.preventDefault();
      const val = $("pw-modal-input").value;
      if (!val) {
        const err = $("pw-modal-error");
        err.textContent = "Vui lòng nhập mật khẩu.";
        err.classList.remove("hidden");
        return;
      }
      closePasswordModal(val);
    });
    $("btn-pw-cancel").addEventListener("click", () => closePasswordModal(null));
    $("btn-pw-cancel-x").addEventListener("click", () => closePasswordModal(null));
    $("password-modal").addEventListener("click", (e) => {
      if (e.target === $("password-modal")) closePasswordModal(null);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("password-modal").classList.contains("hidden")) {
        closePasswordModal(null);
      }
    });
  }

  // Theme management
  function applyTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    $("btn-theme-toggle").textContent = isDark ? "Sáng" : "Tối";
    localStorage.setItem(THEME_KEY, isDark ? "dark" : "light");
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY) || "light";
    applyTheme(saved);
    $("btn-theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    });
  }

  // Server URL & health check
  async function checkServerHealth() {
    const dot = $("server-status-dot");
    dot.className = "status-dot dot-idle";
    const url = API.getServerURL();

    if (API.isMixedContentRisk(url)) {
      showBanner(
        "Cảnh báo Mixed Content: Trang đang mở qua HTTPS nhưng Server URL là HTTP LAN. Hãy bật TLS (HTTPS) trên Go Server hoặc mở trực tiếp Web UI tại http://<IP_LAN>:8080/.",
        "warn"
      );
    }

    try {
      await API.health();
      dot.className = "status-dot dot-ok";
      return true;
    } catch (_) {
      dot.className = "status-dot dot-err";
      return false;
    }
  }

  function initServerControls() {
    const input = $("server-url-input");
    input.value = API.getServerURL();

    const applyURL = async () => {
      try {
        const nextURL = API.setServerURL(input.value);
        const sess = API.loadSession();
        if (sess && sess.server_url) {
          let sameOrigin = false;
          try {
            sameOrigin = new URL(nextURL).origin === new URL(sess.server_url).origin;
          } catch (_) {
            sameOrigin = false;
          }
          if (!sameOrigin) {
            API.clearSession();
            syncAuthUI();
          }
        }
        clearBanner();
        const ok = await checkServerHealth();
        if (ok) {
          showBanner(`Đã kết nối tới máy chủ ${API.getServerURL()}`, "ok");
        } else {
          showBanner(`Không thể kết nối tới ${API.getServerURL()} (kiểm tra Server hoặc CORS).`, "err");
        }
      } catch (err) {
        showBanner(err.message, "err");
      }
    };

    $("btn-server-apply").addEventListener("click", applyURL);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        applyURL();
      }
    });
  }

  // WASM initialization
  async function initWasm() {
    const pill = $("wasm-status-pill");
    try {
      await Crypto.init();
      state.wasmReady = true;
      pill.textContent = "WASM: sẵn sàng";
      pill.classList.add("is-ready");
      if (typeof refreshOwnFingerprint === "function") {
        refreshOwnFingerprint();
      }
    } catch (err) {
      state.wasmReady = false;
      pill.textContent = "WASM: chưa sẵn sàng";
      pill.classList.add("is-error");
      showBanner(`Không nạp được mô-đun mật mã WASM: ${err.message}`, "warn");
    }
  }

  // View & Navigation switching
  function isPublicSharePath() {
    return /^\/s\/[^/]+/.test(window.location.pathname);
  }

  function setActiveTab(tab) {
    state.activeTab = tab;
    const sess = API.loadSession();

    for (const btn of document.querySelectorAll(".nav-tab")) {
      btn.classList.toggle("is-active", btn.dataset.tab === tab);
    }

    const showShareOpen = tab === "share-open";
    $("view-share-open").classList.toggle("hidden", !showShareOpen);

    if (!sess) {
      $("view-auth").classList.toggle("hidden", showShareOpen);
      $("view-notes").classList.add("hidden");
      $("view-e2ee").classList.add("hidden");
      if (showShareOpen && typeof Hooks.onOpenShareView === "function") {
        Hooks.onOpenShareView(window.location.pathname, window.location.hash);
      }
      return;
    }

    $("view-auth").classList.add("hidden");
    $("view-notes").classList.toggle("hidden", tab !== "notes");
    $("view-e2ee").classList.toggle("hidden", tab !== "e2ee");

    if (tab === "notes" && typeof refreshNotes === "function") {
      refreshNotes();
    } else if (tab === "e2ee" && typeof refreshInbox === "function") {
      refreshInbox();
      if (typeof refreshOwnFingerprint === "function") {
        refreshOwnFingerprint();
      }
    } else if (showShareOpen && typeof Hooks.onOpenShareView === "function") {
      Hooks.onOpenShareView(window.location.pathname, window.location.hash);
    }
  }

  function syncAuthUI() {
    const sess = API.loadSession();
    const badge = $("user-badge");
    if (sess && sess.username) {
      $("user-badge-name").textContent = sess.username;
      badge.classList.remove("hidden");
    } else {
      $("user-badge-name").textContent = "";
      badge.classList.add("hidden");
      state.notes = [];
      state.inbox = [];
      state.ownFingerprint = "";
      $("inbox-count-badge").classList.add("hidden");
      const ownFpEl = $("own-key-fingerprint");
      if (ownFpEl) ownFpEl.textContent = "—";
      const peerBox = $("e2ee-peer-fp-box");
      if (peerBox) peerBox.classList.add("hidden");
    }

    if (isPublicSharePath()) {
      setActiveTab("share-open");
    } else if (sess) {
      setActiveTab(state.activeTab === "share-open" ? "notes" : state.activeTab);
    } else {
      setActiveTab("notes");
    }
  }

  // Auth Forms (W-M3)
  function initAuthForms() {
    const setAuthMode = (mode) => {
      const isLogin = mode === "login";
      $("auth-tab-login").classList.toggle("is-active", isLogin);
      $("auth-tab-login").setAttribute("aria-selected", String(isLogin));
      $("auth-tab-register").classList.toggle("is-active", !isLogin);
      $("auth-tab-register").setAttribute("aria-selected", String(!isLogin));
      $("form-login").classList.toggle("hidden", !isLogin);
      $("form-register").classList.toggle("hidden", isLogin);
      $("login-error").classList.add("hidden");
      $("reg-error").classList.add("hidden");
    };

    $("auth-tab-login").addEventListener("click", () => setAuthMode("login"));
    $("auth-tab-register").addEventListener("click", () => setAuthMode("register"));

    $("form-login").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("login-error");
      errEl.classList.add("hidden");

      const username = $("login-username").value.trim();
      const password = $("login-password").value;
      if (!username || !password) {
        errEl.textContent = "Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.";
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-login-submit");
      btn.disabled = true;
      setBusy(true, "Đang dẫn xuất khóa Argon2id & xác thực đăng nhập...");
      try {
        const pre = await API.prelogin(username);
        const masterKey = await Crypto.deriveMasterKey(password, pre.kdf_salt);
        const authKey = await Crypto.deriveAuthKey(masterKey);
        const res = await API.login(username, authKey);
        if (res.user.kdf_salt !== pre.kdf_salt) {
          throw new Error("Máy chủ trả về kdf_salt khác nhau trước và sau khi đăng nhập.");
        }
        let verifiedPubKey = "";
        let verifiedFP = "";
        if (res.user.encrypted_private_key) {
          setBusy(true, "Đang mở khóa riêng X25519 & xác minh khóa công khai...");
          const verified = await Crypto.verifyOwnPublicKey(
            masterKey,
            res.user.username,
            res.user.encrypted_private_key,
            res.user.public_key || ""
          );
          verifiedPubKey = verified.public_key;
          verifiedFP = verified.fingerprint;
        } else if (res.user.public_key) {
          throw new Error("Cảnh báo MITM: máy chủ trả về public_key nhưng thiếu khóa riêng đã mã hóa để kiểm chứng.");
        }
        API.saveSession({
          server_url: API.getServerURL(),
          token: res.token,
          expires_at: res.expires_at,
          user_id: res.user.user_id,
          username: res.user.username,
          kdf_salt: res.user.kdf_salt,
          public_key: verifiedPubKey,
          verified_fingerprint: verifiedFP,
          encrypted_private_key: res.user.encrypted_private_key || "",
        });
        state.ownFingerprint = verifiedFP;
        $("login-password").value = "";
        clearBanner();
        syncAuthUI();
      } catch (err) {
        if (err.status === 429 && err.retryAfter) {
          errEl.textContent = `Quá nhiều lần thử đăng nhập. Vui lòng thử lại sau ${err.retryAfter} giây.`;
        } else {
          errEl.textContent = err.message || "Đăng nhập thất bại.";
        }
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        setBusy(false);
      }
    });

    $("form-register").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("reg-error");
      errEl.classList.add("hidden");

      const username = $("reg-username").value.trim();
      const password = $("reg-password").value;
      const confirm = $("reg-password-confirm").value;

      if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
        errEl.textContent = "Tên đăng nhập phải dài 3–32 ký tự và chỉ gồm chữ cái, số, '.', '_', '-'.";
        errEl.classList.remove("hidden");
        return;
      }
      if (password.length < 8 || password.length > 128) {
        errEl.textContent = "Mật khẩu phải dài từ 8 đến 128 ký tự.";
        errEl.classList.remove("hidden");
        return;
      }
      if (password !== confirm) {
        errEl.textContent = "Mật khẩu xác nhận không khớp.";
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-reg-submit");
      btn.disabled = true;
      setBusy(true, "Đang dẫn xuất Argon2id & sinh cặp khóa X25519...");
      try {
        const material = await Crypto.generateRegistrationMaterial(username, password);
        const regRes = await API.register({
          username,
          auth_key: material.auth_key,
          kdf_salt: material.kdf_salt,
          public_key: material.public_key,
          encrypted_private_key: material.encrypted_private_key,
        });
        if (regRes && regRes.public_key && regRes.public_key !== material.public_key) {
          throw new Error("Cảnh báo MITM: máy chủ trả về public_key khác với khóa vừa sinh trên trình duyệt.");
        }
        $("reg-password").value = "";
        $("reg-password-confirm").value = "";
        setAuthMode("login");
        $("login-username").value = username;
        showBanner(`Đăng ký tài khoản "${username}" thành công! Hãy đăng nhập để bắt đầu.`, "ok");
      } catch (err) {
        errEl.textContent = err.message || "Đăng ký tài khoản thất bại.";
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        setBusy(false);
      }
    });

    $("btn-logout").addEventListener("click", async () => {
      let revokeError = null;
      try {
        await API.logout();
      } catch (err) {
        if (err.status !== 401) revokeError = err;
      }
      API.clearSession();
      clearBanner();
      syncAuthUI();
      if (revokeError) {
        showBanner(
          `Đã đăng xuất trên trình duyệt nhưng máy chủ chưa thu hồi được token: ${revokeError.message}`,
          "warn"
        );
      }
    });
  }

  // --- My Notes (W-M4) ---
  function syncE2EENoteSelect() {
    const sel = $("e2ee-note-select");
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren();

    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = state.notes.length ? "-- Chọn ghi chú --" : "-- Chưa có ghi chú nào --";
    sel.appendChild(placeholder);

    for (const n of state.notes) {
      const opt = document.createElement("option");
      opt.value = n.note_id;
      opt.textContent = `${n.filename} (${formatBytes(n.size_bytes)})`;
      sel.appendChild(opt);
    }
    if (prev && state.notes.some((n) => n.note_id === prev)) {
      sel.value = prev;
    }
  }

  function renderNotesTable() {
    const tbody = $("notes-tbody");
    tbody.replaceChildren();

    if (!state.notes.length) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = "Chưa có ghi chú nào. Hãy chọn một tệp ở trên để mã hóa và tải lên.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      syncE2EENoteSelect();
      return;
    }

    for (const note of state.notes) {
      const tr = document.createElement("tr");

      // File name + note_id
      const tdName = document.createElement("td");
      const nameSpan = document.createElement("span");
      nameSpan.className = "cell-primary";
      nameSpan.textContent = note.filename;
      const idSpan = document.createElement("span");
      idSpan.className = "cell-sub mono";
      idSpan.textContent = note.note_id;
      tdName.appendChild(nameSpan);
      tdName.appendChild(idSpan);
      tr.appendChild(tdName);

      // Size
      const tdSize = document.createElement("td");
      tdSize.className = "col-num mono";
      tdSize.textContent = formatBytes(note.size_bytes);
      tr.appendChild(tdSize);

      // Active shares
      const tdShares = document.createElement("td");
      tdShares.className = "col-num mono";
      tdShares.textContent = String(note.active_shares || 0);
      tr.appendChild(tdShares);

      // Created time
      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.textContent = formatTime(note.created_at);
      tr.appendChild(tdTime);

      // Actions
      const tdAct = document.createElement("td");
      tdAct.className = "col-actions";
      const grp = document.createElement("div");
      grp.className = "action-group";

      const btnDownload = document.createElement("button");
      btnDownload.type = "button";
      btnDownload.className = "btn btn-xs btn-secondary";
      btnDownload.textContent = "Tải về";
      btnDownload.addEventListener("click", () => handleDownloadNote(note));

      const btnShare = document.createElement("button");
      btnShare.type = "button";
      btnShare.className = "btn btn-xs btn-secondary";
      btnShare.textContent = "Chia sẻ URL";
      btnShare.addEventListener("click", () => {
        if (typeof Hooks.onShareNote === "function") {
          Hooks.onShareNote(note);
        } else {
          showBanner("Tính năng tạo/quản lý Share URL sẽ được gắn bởi js/share_ui.js (W-H1).", "warn");
        }
      });

      const btnDelete = document.createElement("button");
      btnDelete.type = "button";
      btnDelete.className = "btn btn-xs btn-danger";
      btnDelete.textContent = "Xóa";
      btnDelete.addEventListener("click", () => handleDeleteNote(note));

      grp.appendChild(btnDownload);
      grp.appendChild(btnShare);
      grp.appendChild(btnDelete);
      tdAct.appendChild(grp);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }

    syncE2EENoteSelect();
  }

  let refreshNotes = async function () {
    const sess = API.loadSession();
    if (!sess) return;
    try {
      const res = await API.listNotes();
      state.notes = Array.isArray(res && res.notes) ? res.notes : [];
      renderNotesTable();
    } catch (err) {
      if (err.status === 401) {
        API.clearSession();
        syncAuthUI();
        showBanner("Phiên JWT đã hết hạn. Vui lòng đăng nhập lại.", "warn");
        return;
      }
      showBanner(`Không tải được danh sách ghi chú: ${err.message}`, "err");
    }
  };

  async function handleDownloadNote(note) {
    const sess = API.loadSession();
    if (!sess) return;
    const password = await requestPassword(
      `Nhập mật khẩu tài khoản "${sess.username}" để giải mã tệp "${note.filename}".`
    );
    if (!password) return;

    setBusy(true, "Đang tải bản mã & giải mã AES-256-GCM...");
    try {
      const [full, masterKey] = await Promise.all([
        API.getNote(note.note_id),
        Crypto.deriveMasterKey(password, sess.kdf_salt),
      ]);
      const plain = await Crypto.decryptNote(
        masterKey,
        note.note_id,
        full.ciphertext,
        full.nonce,
        full.wrapped_key,
        full.wrapped_key_nonce
      );
      try {
        triggerDownload(plain, full.filename, full.mime_type);
      } finally {
        Crypto.zeroBytes(plain);
      }
    } catch (err) {
      showBanner(`Giải mã ghi chú thất bại (sai mật khẩu hoặc bản mã bị sửa): ${err.message}`, "err");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteNote(note) {
    if (!window.confirm(`Xóa ghi chú "${note.filename}" và toàn bộ liên kết chia sẻ đi kèm?`)) {
      return;
    }
    setBusy(true, "Đang xóa ghi chú...");
    try {
      await API.deleteNote(note.note_id);
      await refreshNotes();
    } catch (err) {
      showBanner(`Xóa ghi chú thất bại: ${err.message}`, "err");
    } finally {
      setBusy(false);
    }
  }

  function setSelectedUploadFile(file) {
    state.selectedUploadFile = file || null;
    const btn = $("btn-upload-submit");
    const label = $("dropzone-label");
    const meta = $("dropzone-meta");
    if (!file) {
      label.textContent = "Kéo thả tệp vào đây hoặc nhấn để chọn tệp (≤ 14 MiB)";
      meta.textContent = "";
      btn.disabled = true;
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      state.selectedUploadFile = null;
      label.textContent = "Kéo thả tệp vào đây hoặc nhấn để chọn tệp (≤ 14 MiB)";
      meta.textContent = "";
      btn.disabled = true;
      showBanner(`Tệp "${file.name}" vượt quá giới hạn kích thước an toàn cho JSON Base64 (14 MiB).`, "err");
      return;
    }
    label.textContent = `Đã chọn: ${file.name}`;
    meta.textContent = formatBytes(file.size);
    btn.disabled = false;
  }

  function initNotesUI() {
    const dropzone = $("dropzone");
    const fileInput = $("upload-file-input");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", () => {
      setSelectedUploadFile(fileInput.files && fileInput.files[0]);
    });

    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) setSelectedUploadFile(file);
    });

    $("btn-refresh-notes").addEventListener("click", () => refreshNotes());

    $("form-upload-note").addEventListener("submit", async (e) => {
      e.preventDefault();
      const file = state.selectedUploadFile;
      const sess = API.loadSession();
      if (!file || !sess) return;

      const password = await requestPassword(
        `Nhập mật khẩu tài khoản "${sess.username}" để mã hóa và bọc khóa cho tệp "${file.name}".`
      );
      if (!password) return;

      const btn = $("btn-upload-submit");
      btn.disabled = true;
      setBusy(true, "Đang dẫn xuất khóa & mã hóa AES-256-GCM...");
      try {
        const plainBytes = new Uint8Array(await file.arrayBuffer());
        let enc;
        try {
          const masterKey = await Crypto.deriveMasterKey(password, sess.kdf_salt);
          enc = await Crypto.encryptNote(masterKey, "", plainBytes);
        } finally {
          Crypto.zeroBytes(plainBytes);
        }

        setBusy(true, "Đang tải bản mã lên máy chủ...");
        await API.createNote({
          note_id: enc.note_id,
          filename: file.name,
          mime_type: file.type || "application/octet-stream",
          ciphertext: enc.ciphertext,
          nonce: enc.nonce,
          wrapped_key: enc.wrapped_key,
          wrapped_key_nonce: enc.wrapped_key_nonce,
        });

        fileInput.value = "";
        setSelectedUploadFile(null);
        await refreshNotes();
        showBanner(`Đã mã hóa và tải lên "${file.name}" (note_id: ${enc.note_id}).`, "ok");
      } catch (err) {
        showBanner(`Tải lên ghi chú thất bại: ${err.message}`, "err");
        btn.disabled = !state.selectedUploadFile;
      } finally {
        setBusy(false);
      }
    });
  }

  // --- E2EE Send & Inbox (W-M5) ---
  function computeExpiresAtRFC3339(durationStr) {
    if (!durationStr) return "";
    const match = /^(\d+)([mhd])$/.exec(durationStr);
    if (!match) return "";
    const amount = parseInt(match[1], 10);
    const unitMs = match[2] === "m" ? 60 * 1000 : match[2] === "h" ? 3600 * 1000 : 86400 * 1000;
    return new Date(Date.now() + amount * unitMs).toISOString();
  }

  function renderInboxTable() {
    const tbody = $("inbox-tbody");
    tbody.replaceChildren();

    const badge = $("inbox-count-badge");
    if (state.inbox.length > 0) {
      badge.textContent = String(state.inbox.length);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    if (!state.inbox.length) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "Hộp thư đến đang trống.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const item of state.inbox) {
      const tr = document.createElement("tr");

      const tdInfo = document.createElement("td");
      const nameSpan = document.createElement("span");
      nameSpan.className = "cell-primary";
      nameSpan.textContent = item.filename;
      const fromSpan = document.createElement("span");
      fromSpan.className = "cell-sub mono";
      fromSpan.textContent = `Từ: ${item.sender_username}`;
      tdInfo.appendChild(nameSpan);
      tdInfo.appendChild(fromSpan);
      tr.appendChild(tdInfo);

      const tdSize = document.createElement("td");
      tdSize.className = "col-num mono";
      tdSize.textContent = formatBytes(item.size_bytes);
      tr.appendChild(tdSize);

      const tdExp = document.createElement("td");
      tdExp.className = "mono";
      tdExp.textContent = item.expires_at ? formatTime(item.expires_at) : "Không giới hạn";
      tr.appendChild(tdExp);

      const tdAct = document.createElement("td");
      tdAct.className = "col-actions";
      const grp = document.createElement("div");
      grp.className = "action-group";

      const btnRecv = document.createElement("button");
      btnRecv.type = "button";
      btnRecv.className = "btn btn-xs btn-primary";
      btnRecv.textContent = "Giải mã";
      btnRecv.addEventListener("click", () => handleReceiveInbox(item));

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-xs btn-danger";
      btnDel.textContent = "Xóa";
      btnDel.addEventListener("click", () => handleDeleteInbox(item));

      grp.appendChild(btnRecv);
      grp.appendChild(btnDel);
      tdAct.appendChild(grp);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
  }

  let refreshInbox = async function () {
    const sess = API.loadSession();
    if (!sess) return;
    try {
      const res = await API.listInbox();
      state.inbox = Array.isArray(res && res.items) ? res.items : [];
      renderInboxTable();
    } catch (err) {
      if (err.status === 401) {
        API.clearSession();
        syncAuthUI();
        showBanner("Phiên JWT đã hết hạn. Vui lòng đăng nhập lại.", "warn");
        return;
      }
      showBanner(`Không tải được hộp thư E2EE: ${err.message}`, "err");
    }
  };

  async function handleReceiveInbox(item) {
    const sess = API.loadSession();
    if (!sess) return;

    const password = await requestPassword(
      `Nhập mật khẩu tài khoản "${sess.username}" để mở khóa riêng X25519 và giải mã "${item.filename}".`
    );
    if (!password) return;

    const keepOnServer = Boolean($("e2ee-keep-checkbox").checked);
    setBusy(true, "Đang mở khóa X25519 & giải mã gói tin E2EE...");
    try {
      let encPriv = sess.encrypted_private_key;
      if (!encPriv) {
        const me = await API.me();
        encPriv = me && me.encrypted_private_key;
        if (encPriv) {
          sess.encrypted_private_key = encPriv;
          API.saveSession(sess);
        }
      }
      if (!encPriv) {
        throw new Error("Tài khoản chưa có encrypted_private_key X25519 trên máy chủ.");
      }

      const [fullMsg, masterKey] = await Promise.all([
        API.getInboxItem(item.message_id),
        Crypto.deriveMasterKey(password, sess.kdf_salt),
      ]);

      const plain = await Crypto.decryptE2EE(
        masterKey,
        sess.username,
        encPriv,
        item.message_id,
        fullMsg
      );
      try {
        triggerDownload(plain, fullMsg.filename, fullMsg.mime_type);
      } finally {
        Crypto.zeroBytes(plain);
      }

      if (keepOnServer) {
        showBanner(`Đã giải mã tệp "${fullMsg.filename}" (vẫn giữ bản mã trên máy chủ).`, "ok");
      } else {
        // A page cannot tell whether the browser really saved the file (the user may cancel the
        // dialog or the disk may be full), so the only copy is deleted after the user confirms.
        showBanner(
          `Đã giải mã "${fullMsg.filename}". Hãy kiểm tra tệp đã được lưu rồi mới xóa bản mã trên máy chủ.`,
          "ok",
          { label: "Đã lưu, xóa trên máy chủ", onClick: () => deleteInboxItem(item) }
        );
      }
    } catch (err) {
      showBanner(`Giải mã E2EE thất bại: ${err.message}`, "err");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteInbox(item) {
    if (!window.confirm(`Xóa gói tin E2EE "${item.filename}" từ "${item.sender_username}"?`)) {
      return;
    }
    await deleteInboxItem(item);
  }

  async function deleteInboxItem(item) {
    setBusy(true, "Đang xóa gói tin E2EE...");
    try {
      try {
        await API.deleteInboxItem(item.message_id);
      } catch (err) {
        // 404 means the message is already gone, for example after a second click.
        if (err.status !== 404) throw err;
      }
      await refreshInbox();
    } catch (err) {
      showBanner(`Xóa gói tin thất bại: ${err.message}`, "err");
    } finally {
      setBusy(false);
    }
  }

  let refreshOwnFingerprint = async function () {
    const el = $("own-key-fingerprint");
    if (!el) return;
    const sess = API.loadSession();
    if (!sess) {
      state.ownFingerprint = "";
      el.textContent = "—";
      return;
    }
    // Only display fingerprint cryptographically derived from the user's decrypted private key at login.
    if (sess.verified_fingerprint) {
      state.ownFingerprint = sess.verified_fingerprint;
      el.textContent = sess.verified_fingerprint;
      return;
    }
    state.ownFingerprint = "";
    el.textContent = "Chưa xác minh từ khóa riêng (vui lòng đăng nhập lại)";
  };

  function initE2EEUI() {
    const setSource = (src) => {
      state.e2eeSource = src;
      const isFile = src === "file";
      $("e2ee-src-file").classList.toggle("is-active", isFile);
      $("e2ee-src-note").classList.toggle("is-active", !isFile);
      $("e2ee-source-file-wrap").classList.toggle("hidden", !isFile);
      $("e2ee-source-note-wrap").classList.toggle("hidden", isFile);
      if (!isFile && !state.notes.length) {
        refreshNotes();
      }
    };

    $("e2ee-src-file").addEventListener("click", () => setSource("file"));
    $("e2ee-src-note").addEventListener("click", () => setSource("note"));
    $("btn-refresh-inbox").addEventListener("click", () => refreshInbox());

    const btnCopyFP = $("btn-copy-own-fp");
    if (btnCopyFP) {
      btnCopyFP.addEventListener("click", async () => {
        const val = state.ownFingerprint;
        if (!val) return;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(val);
            btnCopyFP.textContent = "Đã chép!";
            setTimeout(() => {
              btnCopyFP.textContent = "Sao chép";
            }, 1500);
          }
        } catch (_) {
          showBanner("Hãy chọn thủ công chuỗi Key Fingerprint để sao chép.", "warn");
        }
      });
    }

    const recipientInput = $("e2ee-recipient");
    if (recipientInput) {
      recipientInput.addEventListener("input", () => {
        const box = $("e2ee-peer-fp-box");
        if (box) box.classList.add("hidden");
      });
    }

    const btnVerifyPeer = $("btn-e2ee-verify-key");
    if (btnVerifyPeer) {
      btnVerifyPeer.addEventListener("click", async () => {
        const errEl = $("e2ee-send-error");
        errEl.classList.add("hidden");
        const box = $("e2ee-peer-fp-box");
        if (box) box.classList.add("hidden");

        const sess = API.loadSession();
        if (!sess) return;
        const recipient = $("e2ee-recipient").value.trim();
        if (!recipient) {
          errEl.textContent = "Vui lòng nhập tên đăng nhập người nhận trước khi kiểm tra khóa.";
          errEl.classList.remove("hidden");
          return;
        }
        btnVerifyPeer.disabled = true;
        try {
          const pubRes = await API.getUserPubKey(recipient);
          const peerFP = await Crypto.keyFingerprint(pubRes.public_key);
          const safetyNum =
            sess.verified_fingerprint && sess.public_key
              ? await Crypto.safetyNumber(sess.public_key, pubRes.public_key)
              : "Chưa xác minh khóa cá nhân (đăng nhập lại)";
          const existingPin = getPeerPin(recipient);
          if (existingPin && existingPin.public_key !== pubRes.public_key) {
            const warnMsg =
              `CẢNH BÁO KEY CHANGED cho "${pubRes.username || recipient}"!\n` +
              `Khóa đã ghim trước đó: ${existingPin.fingerprint}\n` +
              `Khóa mới từ máy chủ:   ${peerFP}\n\n` +
              `Chỉ chấp nhận ghi đè nếu bạn đã đối chiếu ngoài kênh rằng người nhận thực sự đổi khóa. Chấp nhận khóa mới?`;
            if (!window.confirm(warnMsg)) {
              errEl.textContent = `CẢNH BÁO MITM (KEY CHANGED): Giữ nguyên khóa đã ghim (${existingPin.fingerprint}) và từ chối khóa mới (${peerFP}).`;
              errEl.classList.remove("hidden");
              return;
            }
          }
          savePeerPin(recipient, pubRes.public_key, peerFP);
          $("e2ee-peer-fp-user").textContent = pubRes.username || recipient;
          $("e2ee-peer-fp-val").textContent = peerFP;
          $("e2ee-safety-num-val").textContent = safetyNum;
          if (box) box.classList.remove("hidden");
        } catch (err) {
          errEl.textContent = `Không tra cứu được khóa công khai của "${recipient}": ${err.message}`;
          errEl.classList.remove("hidden");
        } finally {
          btnVerifyPeer.disabled = false;
        }
      });
    }

    $("form-e2ee-send").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("e2ee-send-error");
      errEl.classList.add("hidden");

      const sess = API.loadSession();
      if (!sess) return;

      const recipient = $("e2ee-recipient").value.trim();
      if (!recipient) {
        errEl.textContent = "Vui lòng nhập tên đăng nhập người nhận.";
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-e2ee-send");
      btn.disabled = true;
      try {
        let filename = "";
        let mimeType = "application/octet-stream";
        let sourceNoteID = "";
        let plainBytes = null;

        if (state.e2eeSource === "file") {
          const fileInput = $("e2ee-file-input");
          const file = fileInput.files && fileInput.files[0];
          if (!file) {
            throw new Error("Vui lòng chọn tệp cần gửi.");
          }
          if (file.size > MAX_FILE_BYTES) {
            throw new Error("Tệp vượt quá giới hạn kích thước 14 MiB.");
          }
          filename = file.name;
          mimeType = file.type || "application/octet-stream";
          plainBytes = new Uint8Array(await file.arrayBuffer());
        } else {
          const noteID = $("e2ee-note-select").value;
          if (!noteID) {
            throw new Error("Vui lòng chọn một ghi chú từ kho cá nhân.");
          }
          const password = await requestPassword(
            `Nhập mật khẩu tài khoản "${sess.username}" để giải mã ghi chú trước khi mã hóa E2EE cho "${recipient}".`
          );
          if (!password) {
            return;
          }
          setBusy(true, "Đang mở khóa ghi chú gốc trong RAM...");
          const [full, masterKey] = await Promise.all([
            API.getNote(noteID),
            Crypto.deriveMasterKey(password, sess.kdf_salt),
          ]);
          plainBytes = await Crypto.decryptNote(
            masterKey,
            noteID,
            full.ciphertext,
            full.nonce,
            full.wrapped_key,
            full.wrapped_key_nonce
          );
          filename = full.filename;
          mimeType = full.mime_type || "application/octet-stream";
          sourceNoteID = noteID;
        }

        let env;
        let newPeerFP = "";
        try {
          setBusy(true, `Đang tra cứu khóa X25519 của "${recipient}" & mã hóa E2EE...`);
          const pubRes = await API.getUserPubKey(recipient);
          const pinned = getPeerPin(recipient);
          if (pinned && pubRes.public_key !== pinned.public_key) {
            throw new Error(
              `CẢNH BÁO MITM: Khóa công khai của "${recipient}" từ máy chủ đã thay đổi so với khóa đã kiểm tra (${pinned.fingerprint}). Đã hủy gửi để bảo vệ dữ liệu!`
            );
          }
          if (!pinned) {
            newPeerFP = await Crypto.keyFingerprint(pubRes.public_key);
            savePeerPin(recipient, pubRes.public_key, newPeerFP);
          }
          env = await Crypto.encryptE2EE(pubRes.public_key, "", plainBytes);
        } finally {
          Crypto.zeroBytes(plainBytes);
        }

        const payload = {
          message_id: env.message_id,
          recipient_username: recipient,
          filename,
          mime_type: mimeType,
          ephemeral_public_key: env.ephemeral_public_key,
          encrypted_note_key: env.encrypted_note_key,
          key_nonce: env.key_nonce,
          ciphertext: env.ciphertext,
          nonce: env.nonce,
        };
        if (sourceNoteID) payload.note_id = sourceNoteID;
        const expiresAt = computeExpiresAtRFC3339($("e2ee-expire").value);
        if (expiresAt) payload.expires_at = expiresAt;

        setBusy(true, "Đang gửi gói tin E2EE tới hộp thư người nhận...");
        const sent = await API.sendInbox(payload);
        $("e2ee-file-input").value = "";
        showBanner(
          `Đã gửi E2EE "${filename}" tới "${sent.recipient_username}" (message_id: ${sent.message_id}).` +
            (newPeerFP
              ? ` Đây là lần đầu gửi cho người này: khóa ${newPeerFP} đã được ghim nhưng chưa đối chiếu. Hãy so Safety Number qua kênh khác.`
              : ""),
          newPeerFP ? "warn" : "ok"
        );
      } catch (err) {
        errEl.textContent = err.message || "Gửi E2EE thất bại.";
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        setBusy(false);
      }
    });
  }

  function initNavigation() {
    for (const btn of document.querySelectorAll(".nav-tab")) {
      btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
    }
  }

  // Public helpers for Manh's share_ui.js (W-H1..W-H3)
  global.NoteShareApp = {
    requestPassword,
    showBanner,
    clearBanner,
    setBusy,
    triggerDownload,
    sanitizeFilename,
    formatBytes,
    formatTime,
    setActiveTab,
    getNotes: () => state.notes.slice(),
    refreshNotes: () => refreshNotes(),
  };

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initServerControls();
    initPasswordModal();
    initNavigation();
    initAuthForms();
    initNotesUI();
    initE2EEUI();
    syncAuthUI();
    checkServerHealth();
    initWasm();
  });
})(window);
