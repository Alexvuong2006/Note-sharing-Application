/* NoteShare Web SPA controller: Auth, Server URL, Password Modal, Notes, and E2EE.
 * All server/user strings are rendered exclusively via textContent / DOM APIs (no raw innerHTML).
 */
(function (global) {
  "use strict";

  const API = global.NoteShareAPI;
  const Crypto = global.NoteShareCrypto;

  const MAX_FILE_BYTES = 14 * 1024 * 1024; // ~14 MiB raw fits safely inside 20 MiB base64 JSON limit
  const THEME_KEY = "noteshare_theme";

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
  };

  function $(id) {
    return document.getElementById(id);
  }

  function sanitizeFilename(name, fallback) {
    const normalized = String(name || "").trim().replace(/\\/g, "/");
    const parts = normalized.split("/");
    const base = (parts[parts.length - 1] || "").trim();
    if (!base || base === "." || base === "..") {
      return fallback || "note.bin";
    }
    return base;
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

  function showBanner(message, kind) {
    const container = $("banner-container");
    if (!container) return;
    const div = document.createElement("div");
    div.className = `banner banner-${kind || "ok"}`;

    const span = document.createElement("span");
    span.textContent = message;
    div.appendChild(span);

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
        API.setServerURL(input.value);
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
      return;
    }

    $("view-auth").classList.add("hidden");
    $("view-notes").classList.toggle("hidden", tab !== "notes");
    $("view-e2ee").classList.toggle("hidden", tab !== "e2ee");

    if (tab === "notes" && typeof refreshNotes === "function") {
      refreshNotes();
    } else if (tab === "e2ee" && typeof refreshInbox === "function") {
      refreshInbox();
    } else if (tab === "share-open" && typeof Hooks.onOpenShareView === "function") {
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
      $("inbox-count-badge").classList.add("hidden");
    }

    if (isPublicSharePath()) {
      setActiveTab("share-open");
      if (typeof Hooks.onOpenShareView === "function") {
        Hooks.onOpenShareView(window.location.pathname, window.location.hash);
      }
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
      setBusy(true, "Đang xác thực đăng nhập...");
      try {
        const res = await API.login(username, password);
        API.saveSession({
          server_url: API.getServerURL(),
          token: res.token,
          expires_at: res.expires_at,
          user_id: res.user.user_id,
          username: res.user.username,
          kdf_salt: res.user.kdf_salt,
          public_key: res.user.public_key || "",
          encrypted_private_key: res.user.encrypted_private_key || "",
        });
        $("login-password").value = "";
        clearBanner();
        syncAuthUI();
      } catch (err) {
        if (err.status === 429 && err.retryAfter) {
          errEl.textContent = `Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau ${err.retryAfter} giây.`;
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
        await API.register({
          username,
          password,
          kdf_salt: material.kdf_salt,
          public_key: material.public_key,
          encrypted_private_key: material.encrypted_private_key,
        });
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

    $("btn-logout").addEventListener("click", () => {
      API.clearSession();
      clearBanner();
      syncAuthUI();
    });
  }

  // Placeholders populated in subsequent commits (W-M4, W-M5)
  let refreshNotes = async function () {};
  let refreshInbox = async function () {};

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
    syncAuthUI();
    checkServerHealth();
    initWasm();
  });
})(window);
