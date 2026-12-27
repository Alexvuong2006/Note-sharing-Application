/* Share URL UI (W-H1, W-H2, W-H3) for NoteShare Web SPA.
 * - Create & manage temporary share links (#k=...) from My Notes.
 * - Open & decrypt /s/{share_id}#k=... links locally via WebCrypto AES-256-GCM (zero-knowledge).
 * - Strict XSS safety (DOM APIs + textContent only), cross-origin JWT guard, and key buffer wiping.
 */
(function (global) {
  "use strict";

  const API = global.NoteShareAPI;
  const Crypto = global.NoteShareCrypto;
  const App = global.NoteShareApp;
  const Hooks = (global.NoteShareHooks = global.NoteShareHooks || {});

  const MAX_TEXT_PREVIEW_BYTES = 256 * 1024;
  const MAX_IMAGE_PREVIEW_BYTES = 5 * 1024 * 1024;
  const ALLOWED_IMAGE_MIME = new Set([
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
  ]);

  let activeShareNote = null;
  let activePreviewObjectURL = null;
  let activePlainCopy = null;
  let shareViewController = null;
  let lastAutoOpenedURL = "";
  let pendingAuthShareURL = "";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function decodeBase64UrlToBytes(b64url) {
    let norm = String(b64url || "").trim().replace(/-/g, "+").replace(/_/g, "/");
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

  function zeroUint8(u8) {
    if (Crypto && typeof Crypto.zeroBytes === "function") {
      Crypto.zeroBytes(u8);
    } else if (u8 && typeof u8.fill === "function") {
      u8.fill(0);
    }
  }

  // Parse a share URL (or current window location) into { baseURL, shareID, noteKeyB64Url }.
  function parseShareURLInput(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) {
      throw new Error("Vui lòng nhập liên kết chia sẻ (/s/{share_id}#k=...).");
    }

    let u;
    if (trimmed.startsWith("/s/")) {
      u = new URL(trimmed, API.getServerURL());
    } else {
      u = new URL(trimmed);
    }

    if (u.protocol !== "http:" && u.protocol !== "https:") {
      throw new Error("URL chia sẻ chỉ hỗ trợ giao thức http:// hoặc https://.");
    }
    if (!u.pathname.startsWith("/s/")) {
      throw new Error("Đường dẫn URL chia sẻ phải có dạng /s/{share_id}#k=...");
    }

    const shareID = decodeURIComponent(u.pathname.slice(3)).replace(/\/+$/, "");
    if (!shareID || shareID.includes("/")) {
      throw new Error("Mã share_id trong URL không hợp lệ.");
    }

    const hash = (u.hash || "").replace(/^#/, "");
    let noteKeyB64Url = "";
    for (const part of hash.split("&")) {
      if (part.startsWith("k=")) {
        noteKeyB64Url = part.slice(2).trim();
        break;
      }
    }
    if (!noteKeyB64Url) {
      throw new Error("Thiếu khóa giải mã trong fragment #k=... của URL.");
    }

    let keyBytes = null;
    try {
      keyBytes = decodeBase64UrlToBytes(noteKeyB64Url);
      if (keyBytes.length !== 32) {
        throw new Error("Khóa #k= phải có đúng 256-bit (32 byte).");
      }
    } catch (err) {
      throw new Error("Khóa #k= trong URL không đúng định dạng base64url: " + err.message);
    } finally {
      if (keyBytes) zeroUint8(keyBytes);
    }

    return {
      baseURL: u.protocol + "//" + u.host,
      shareID,
      noteKeyB64Url,
    };
  }

  // Build full zero-knowledge share URL with #k= fragment.
  // When running on GitHub Pages (different origin from API ServerURL), keep the Go Server origin
  // if the user is hosted on Go Server, or use current page URL?
  // Note: Go Server serves /s/{share_id} HTML directly; GitHub Pages cannot rewrite /s/{id} SPA routes,
  // so API.getServerURL() + sharePath + #k=... works everywhere (both Go Server & CLI open)!
  function buildShareURL(sharePath, noteKeyB64Url) {
    const base = API.getServerURL().replace(/\/+$/, "");
    return `${base}${sharePath}#k=${noteKeyB64Url}`;
  }

  // Decrypt shared note AES-256-GCM directly via WebCrypto (with WASM fallback) and wipe key bytes.
  async function decryptSharedPayload(noteKeyB64Url, noteID, ciphertextB64, nonceB64) {
    let keyBytes = null;
    let cipherBytes = null;
    let nonceBytes = null;
    try {
      keyBytes = decodeBase64UrlToBytes(noteKeyB64Url);
      cipherBytes = Crypto.base64ToBytes(ciphertextB64);
      nonceBytes = Crypto.base64ToBytes(nonceB64);
      const aadBytes = new TextEncoder().encode("noteshare:note:v1:" + noteID);

      if (global.crypto && global.crypto.subtle) {
        const cryptoKey = await global.crypto.subtle.importKey(
          "raw",
          keyBytes,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
        const plainBuf = await global.crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: nonceBytes,
            additionalData: aadBytes,
            tagLength: 128,
          },
          cryptoKey,
          cipherBytes
        );
        return new Uint8Array(plainBuf);
      }

      // Fallback to Go WASM worker when crypto.subtle is unavailable (e.g. non-secure HTTP LAN origin).
      return await Crypto.decryptWithRawKey(noteKeyB64Url, noteID, ciphertextB64, nonceB64);
    } finally {
      if (keyBytes) zeroUint8(keyBytes);
      if (cipherBytes) zeroUint8(cipherBytes);
      if (nonceBytes) zeroUint8(nonceBytes);
    }
  }

  // ---------------- W-H1: Share Creation & Management Modal ----------------

  function closeShareModal() {
    const root = document.getElementById("share-modal-root");
    if (root) root.replaceChildren();
    activeShareNote = null;
  }

  function formatViewsLabel(sh) {
    if (!sh.max_views || sh.max_views <= 0) {
      return `${sh.view_count || 0}/unlimited`;
    }
    return `${sh.view_count || 0}/${sh.max_views}`;
  }

  function getShareStatus(sh) {
    if (sh.revoked) return { label: "revoked", cls: "badge-danger" };
    if (!sh.active) return { label: "expired", cls: "badge-warn" };
    return { label: "active", cls: "badge-ok" };
  }

  async function refreshShareModalList(noteID, listBody, statusEl) {
    listBody.replaceChildren();
    const loadingRow = el("tr", "empty-row");
    const tdLoad = el("td", null, "Đang tải danh sách liên kết...");
    tdLoad.colSpan = 5;
    loadingRow.appendChild(tdLoad);
    listBody.appendChild(loadingRow);

    try {
      const res = await API.listNoteShares(noteID);
      const shares = Array.isArray(res && res.shares) ? res.shares : [];
      listBody.replaceChildren();

      if (!shares.length) {
        const tr = el("tr", "empty-row");
        const td = el("td", null, "Chưa có liên kết chia sẻ nào cho ghi chú này.");
        td.colSpan = 5;
        tr.appendChild(td);
        listBody.appendChild(tr);
        return;
      }

      for (const sh of shares) {
        const tr = document.createElement("tr");

        const tdID = document.createElement("td");
        tdID.appendChild(el("span", "mono share-id-short", sh.share_id));
        if (sh.require_auth) {
          tdID.appendChild(el("span", "cell-sub", "Yêu cầu JWT"));
        }
        tr.appendChild(tdID);

        const st = getShareStatus(sh);
        const tdStatus = document.createElement("td");
        tdStatus.appendChild(el("span", `status-badge ${st.cls}`, st.label));
        tr.appendChild(tdStatus);

        const tdViews = el("td", "col-num mono", formatViewsLabel(sh));
        tr.appendChild(tdViews);

        const tdExp = el("td", "mono", App.formatTime(sh.expires_at));
        tr.appendChild(tdExp);

        const tdAct = el("td", "col-actions");
        if (sh.active && !sh.revoked) {
          const btnRevoke = el("button", "btn btn-xs btn-danger", "Revoke");
          btnRevoke.type = "button";
          btnRevoke.addEventListener("click", async () => {
            btnRevoke.disabled = true;
            try {
              await API.revokeShare(sh.share_id);
              statusEl.textContent = `Đã thu hồi liên kết ${sh.share_id.slice(0, 12)}...`;
              statusEl.className = "share-feedback ok";
              await refreshShareModalList(noteID, listBody, statusEl);
              if (typeof App.refreshNotes === "function") {
                App.refreshNotes();
              }
            } catch (err) {
              statusEl.textContent = "Thu hồi thất bại: " + err.message;
              statusEl.className = "share-feedback err";
              btnRevoke.disabled = false;
            }
          });
          tdAct.appendChild(btnRevoke);
        } else {
          tdAct.appendChild(el("span", "muted", "—"));
        }
        tr.appendChild(tdAct);

        listBody.appendChild(tr);
      }
    } catch (err) {
      listBody.replaceChildren();
      const tr = el("tr", "empty-row");
      const td = el("td", null, "Không tải được danh sách liên kết: " + err.message);
      td.colSpan = 5;
      tr.appendChild(td);
      listBody.appendChild(tr);
    }
  }

  function openShareModal(note) {
    const root = document.getElementById("share-modal-root");
    if (!root) return;
    closeShareModal();
    activeShareNote = note;

    const backdrop = el("div", "modal-backdrop");
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-labelledby", "share-modal-title");

    const card = el("div", "modal-card modal-card-wide stack");

    // Header
    const header = el("div", "modal-header");
    const titleWrap = el("div");
    const title = el("h3", null, "Chia sẻ URL tạm thời");
    title.id = "share-modal-title";
    const sub = el("p", "cell-sub mono", `${note.filename} (${note.note_id})`);
    titleWrap.appendChild(title);
    titleWrap.appendChild(sub);

    const btnCloseX = el("button", "btn btn-xs btn-ghost", "Đóng");
    btnCloseX.type = "button";
    btnCloseX.addEventListener("click", closeShareModal);
    header.appendChild(titleWrap);
    header.appendChild(btnCloseX);
    card.appendChild(header);

    // Create Share Form
    const form = el("form", "stack share-create-form");
    form.noValidate = true;

    const row = el("div", "share-form-grid");

    // Expire preset + custom
    const fExpire = el("div", "field");
    const lblExp = el("label", null, "Thời hạn hết hạn");
    lblExp.setAttribute("for", "share-expire-select");
    const selExp = document.createElement("select");
    selExp.id = "share-expire-select";
    for (const opt of [
      ["10m", "10 phút"],
      ["1h", "1 giờ"],
      ["24h", "24 giờ"],
      ["168h", "7 ngày"],
      ["custom", "Tùy chỉnh (vd: 30m, 2h)"],
    ]) {
      const o = document.createElement("option");
      o.value = opt[0];
      o.textContent = opt[1];
      if (opt[0] === "1h") o.selected = true;
      selExp.appendChild(o);
    }
    const customExpInput = document.createElement("input");
    customExpInput.type = "text";
    customExpInput.id = "share-expire-custom";
    customExpInput.placeholder = "Ví dụ: 30m, 2h, 48h";
    customExpInput.className = "hidden";
    selExp.addEventListener("change", () => {
      customExpInput.classList.toggle("hidden", selExp.value !== "custom");
    });
    fExpire.appendChild(lblExp);
    fExpire.appendChild(selExp);
    fExpire.appendChild(customExpInput);
    row.appendChild(fExpire);

    // Max views
    const fViews = el("div", "field");
    const lblViews = el("label", null, "Giới hạn lượt xem (0 = không giới hạn)");
    lblViews.setAttribute("for", "share-max-views");
    const inputViews = document.createElement("input");
    inputViews.type = "number";
    inputViews.id = "share-max-views";
    inputViews.min = "0";
    inputViews.step = "1";
    inputViews.value = "0";
    fViews.appendChild(lblViews);
    fViews.appendChild(inputViews);
    row.appendChild(fViews);

    form.appendChild(row);

    // Require auth checkbox
    const chkRow = el("label", "checkbox-row");
    const chkAuth = document.createElement("input");
    chkAuth.type = "checkbox";
    chkAuth.id = "share-require-auth";
    chkRow.appendChild(chkAuth);
    chkRow.appendChild(el("span", null, "Yêu cầu người mở phải đăng nhập (JWT)"));
    form.appendChild(chkRow);

    const feedbackEl = el("p", "share-feedback hidden");
    feedbackEl.setAttribute("role", "status");
    form.appendChild(feedbackEl);

    // Generated URL box
    const urlBox = el("div", "share-url-box hidden");
    const urlLabel = el("span", "cell-sub", "Liên kết Zero-Knowledge (khóa nằm trong #k=, server không biết):");
    const urlRow = el("div", "share-url-row");
    const urlInput = document.createElement("input");
    urlInput.type = "text";
    urlInput.readOnly = true;
    urlInput.className = "mono share-url-input";
    urlInput.id = "share-generated-url";

    const btnCopy = el("button", "btn btn-sm btn-secondary", "Copy Link");
    btnCopy.type = "button";
    btnCopy.addEventListener("click", async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(urlInput.value);
        } else {
          urlInput.select();
          document.execCommand("copy");
        }
        btnCopy.textContent = "Đã chép!";
        setTimeout(() => {
          btnCopy.textContent = "Copy Link";
        }, 1500);
      } catch (_) {
        urlInput.select();
        feedbackEl.textContent = "Hãy nhấn Ctrl+C để sao chép liên kết.";
        feedbackEl.className = "share-feedback ok";
      }
    });
    urlRow.appendChild(urlInput);
    urlRow.appendChild(btnCopy);
    urlBox.appendChild(urlLabel);
    urlBox.appendChild(urlRow);
    form.appendChild(urlBox);

    const submitRow = el("div", "modal-footer");
    const btnCancel = el("button", "btn btn-secondary", "Đóng");
    btnCancel.type = "button";
    btnCancel.addEventListener("click", closeShareModal);
    const btnCreate = el("button", "btn btn-primary", "Tạo liên kết chia sẻ");
    btnCreate.type = "submit";
    submitRow.appendChild(btnCancel);
    submitRow.appendChild(btnCreate);
    form.appendChild(submitRow);

    card.appendChild(form);

    // Existing shares list
    const listWrap = el("div", "stack share-list-wrap");
    listWrap.appendChild(el("h4", null, "Các liên kết chia sẻ đã tạo"));
    const scroll = el("div", "table-scroll");
    const tbl = el("table", "data-table");
    const thead = document.createElement("thead");
    const headTr = document.createElement("tr");
    for (const [label, cls] of [
      ["Share ID", ""],
      ["Trạng thái", ""],
      ["Lượt xem", "col-num"],
      ["Hết hạn", ""],
      ["Thao tác", "col-actions"],
    ]) {
      const th = el("th", cls, label);
      headTr.appendChild(th);
    }
    thead.appendChild(headTr);
    const listBody = document.createElement("tbody");
    tbl.appendChild(thead);
    tbl.appendChild(listBody);
    scroll.appendChild(tbl);
    listWrap.appendChild(scroll);
    card.appendChild(listWrap);

    backdrop.appendChild(card);
    root.appendChild(backdrop);

    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeShareModal();
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      feedbackEl.classList.add("hidden");

      const sess = API.loadSession();
      if (!sess) {
        feedbackEl.textContent = "Phiên đăng nhập đã hết hạn.";
        feedbackEl.className = "share-feedback err";
        return;
      }

      const expireVal = selExp.value === "custom" ? customExpInput.value.trim() : selExp.value;
      if (!/^[1-9]\d*(s|m|h)$/.test(expireVal)) {
        feedbackEl.textContent = "Thời hạn không hợp lệ (số dương kèm đơn vị s, m, h; ví dụ: 10m, 24h).";
        feedbackEl.className = "share-feedback err";
        return;
      }
      const maxViewsVal = parseInt(inputViews.value, 10);
      if (Number.isNaN(maxViewsVal) || maxViewsVal < 0) {
        feedbackEl.textContent = "Giới hạn lượt xem phải là số nguyên >= 0.";
        feedbackEl.className = "share-feedback err";
        return;
      }

      const password = await App.requestPassword(
        `Nhập mật khẩu tài khoản "${sess.username}" để mở khóa note_key của "${note.filename}" trong RAM.`
      );
      if (!password) return;

      btnCreate.disabled = true;
      App.setBusy(true, "Đang mở khóa note_key & tạo URL chia sẻ...");
      try {
        const [fullNote, masterKey] = await Promise.all([
          API.getNote(note.note_id),
          Crypto.deriveMasterKey(password, sess.kdf_salt),
        ]);
        const noteKeyB64Url = await Crypto.unwrapNoteKey(
          masterKey,
          note.note_id,
          fullNote.wrapped_key,
          fullNote.wrapped_key_nonce
        );

        const created = await API.createShare(note.note_id, {
          expires_in: expireVal,
          max_views: maxViewsVal,
          require_auth: Boolean(chkAuth.checked),
        });

        const fullURL = buildShareURL(created.share_path, noteKeyB64Url);
        urlInput.value = fullURL;
        urlBox.classList.remove("hidden");
        feedbackEl.textContent = "Đã tạo liên kết chia sẻ thành công!";
        feedbackEl.className = "share-feedback ok";

        await refreshShareModalList(note.note_id, listBody, feedbackEl);
        if (typeof App.refreshNotes === "function") {
          App.refreshNotes();
        }
      } catch (err) {
        feedbackEl.textContent = "Tạo liên kết thất bại: " + err.message;
        feedbackEl.className = "share-feedback err";
      } finally {
        btnCreate.disabled = false;
        App.setBusy(false);
      }
    });

    refreshShareModalList(note.note_id, listBody, feedbackEl);
  }

  // ---------------- W-H2: Public /s/{share_id}#k=... Opener ----------------

  function clearSharePreview() {
    if (activePreviewObjectURL) {
      URL.revokeObjectURL(activePreviewObjectURL);
      activePreviewObjectURL = null;
    }
    if (activePlainCopy) {
      zeroUint8(activePlainCopy);
      activePlainCopy = null;
    }
  }

  function ensureShareOpenView(mount) {
    if (shareViewController && shareViewController.mount === mount && mount.childElementCount > 0) {
      return shareViewController;
    }

    clearSharePreview();
    mount.replaceChildren();

    const header = el("div", "stack");
    header.appendChild(el("h2", null, "Mở & Giải mã Liên kết Chia sẻ (#k=...)"));
    header.appendChild(
      el(
        "p",
        "muted",
        "Khóa giải mã được trích xuất từ phần fragment #k=... ngay trên trình duyệt và không bao giờ được gửi lên máy chủ."
      )
    );
    mount.appendChild(header);

    const form = el("form", "share-open-form");
    form.noValidate = true;

    const inputRow = el("div", "share-url-row");
    const urlInput = document.createElement("input");
    urlInput.type = "url";
    urlInput.id = "share-open-url-input";
    urlInput.className = "mono share-url-input";
    urlInput.placeholder = "http://127.0.0.1:8080/s/<share_id>#k=<base64url_key>";
    urlInput.autocomplete = "off";
    urlInput.spellcheck = false;

    const btnOpen = el("button", "btn btn-primary", "Tải & Giải mã");
    btnOpen.type = "submit";
    btnOpen.id = "btn-share-open-submit";
    inputRow.appendChild(urlInput);
    inputRow.appendChild(btnOpen);
    form.appendChild(inputRow);
    mount.appendChild(form);

    const statusBox = el("div", "share-open-status hidden");
    statusBox.id = "share-open-status";
    statusBox.setAttribute("role", "alert");
    mount.appendChild(statusBox);

    const resultBox = el("div", "share-open-result hidden");
    resultBox.id = "share-open-result";
    mount.appendChild(resultBox);

    async function executeOpen(rawTarget) {
      clearSharePreview();
      statusBox.className = "share-open-status hidden";
      statusBox.replaceChildren();
      resultBox.className = "share-open-result hidden";
      resultBox.replaceChildren();

      let parsed;
      try {
        parsed = parseShareURLInput(rawTarget);
      } catch (err) {
        statusBox.className = "banner banner-err";
        statusBox.appendChild(el("span", null, err.message));
        return;
      }

      btnOpen.disabled = true;
      App.setBusy(true, "Đang tải bản mã & giải mã AES-256-GCM trên trình duyệt...");
      let plainBytes = null;
      try {
        const res = await API.accessShare(parsed.shareID, parsed.baseURL);
        plainBytes = await decryptSharedPayload(
          parsed.noteKeyB64Url,
          res.note_id,
          res.ciphertext,
          res.nonce
        );

        const safeName = App.sanitizeFilename(res.filename, res.note_id);
        const mimeType = res.mime_type || "application/octet-stream";

        // Copy bytes into tracked buffer so clearSharePreview() wipes it when switching or leaving.
        activePlainCopy = new Uint8Array(plainBytes.length);
        activePlainCopy.set(plainBytes);
        const currentCopy = activePlainCopy;

        const metaCard = el("div", "share-result-card stack");
        const metaTop = el("div", "share-result-header");
        const infoDiv = el("div");
        infoDiv.appendChild(el("h3", "cell-primary", safeName));
        const viewsDesc =
          res.max_views && res.max_views > 0
            ? `${res.view_count}/${res.max_views}`
            : `${res.view_count}/unlimited`;
        infoDiv.appendChild(
          el(
            "p",
            "cell-sub mono",
            `${App.formatBytes(currentCopy.byteLength)} · ${mimeType} · Lượt xem: ${viewsDesc} · Hết hạn: ${App.formatTime(res.expires_at)}`
          )
        );

        const btnDownload = el("button", "btn btn-primary", "Tải tệp gốc về máy");
        btnDownload.type = "button";
        btnDownload.addEventListener("click", () => {
          if (activePlainCopy === currentCopy) {
            App.triggerDownload(currentCopy, safeName, mimeType);
          }
        });

        metaTop.appendChild(infoDiv);
        metaTop.appendChild(btnDownload);
        metaCard.appendChild(metaTop);

        // Safe preview (no innerHTML): text via <pre> textContent, raster image via Blob URL.
        if (
          (mimeType.startsWith("text/") ||
            mimeType === "application/json" ||
            safeName.toLowerCase().endsWith(".txt") ||
            safeName.toLowerCase().endsWith(".md")) &&
          currentCopy.byteLength <= MAX_TEXT_PREVIEW_BYTES
        ) {
          const previewWrap = el("div", "share-preview-wrap");
          previewWrap.appendChild(el("span", "cell-sub", "Xem trước nội dung văn bản:"));
          const pre = el("pre", "share-preview-text mono");
          pre.textContent = new TextDecoder("utf-8", { fatal: false }).decode(currentCopy);
          previewWrap.appendChild(pre);
          metaCard.appendChild(previewWrap);
        } else if (ALLOWED_IMAGE_MIME.has(mimeType) && currentCopy.byteLength <= MAX_IMAGE_PREVIEW_BYTES) {
          const previewWrap = el("div", "share-preview-wrap");
          previewWrap.appendChild(el("span", "cell-sub", "Xem trước hình ảnh:"));
          activePreviewObjectURL = URL.createObjectURL(new Blob([currentCopy], { type: mimeType }));
          const img = document.createElement("img");
          img.src = activePreviewObjectURL;
          img.alt = safeName;
          img.className = "share-preview-img";
          previewWrap.appendChild(img);
          metaCard.appendChild(previewWrap);
        }

        resultBox.appendChild(metaCard);
        resultBox.classList.remove("hidden");
      } catch (err) {
        let msg = err.message || "Không thể mở liên kết chia sẻ.";
        let bannerKind = "banner-err";

        if (err.status === 401) {
          lastAutoOpenedURL = "";
          bannerKind = "banner-warn";
          msg =
            "Liên kết này yêu cầu đăng nhập (require_auth). Vui lòng đăng nhập bên dưới để tiếp tục mở mà vẫn giữ nguyên khóa #k=.";
          statusBox.className = `banner ${bannerKind}`;
          statusBox.appendChild(el("span", null, msg));

          const btnLoginHere = el("button", "btn btn-xs btn-primary", "Đăng nhập ngay");
          btnLoginHere.type = "button";
          btnLoginHere.addEventListener("click", () => {
            pendingAuthShareURL = rawTarget;
            // Preserve current /s/{id}#k=... in browser URL; switch to Auth view.
            const authView = document.getElementById("view-auth");
            const shareView = document.getElementById("view-share-open");
            if (authView && shareView) {
              shareView.classList.add("hidden");
              authView.classList.remove("hidden");
            }
          });
          statusBox.appendChild(btnLoginHere);
          return;
        }

        if (err.status === 403) {
          msg = "Liên kết không hợp lệ hoặc token đã bị sửa đổi (403 Forbidden).";
        } else if (err.status === 404) {
          msg = "Liên kết chia sẻ không tồn tại hoặc đã bị dọn dẹp khỏi máy chủ (404 Not Found).";
        } else if (err.status === 410) {
          if (err.code === "SHARE_REVOKED") {
            msg = "Liên kết chia sẻ đã bị chủ sở hữu thu hồi (410 Gone).";
          } else if (err.code === "SHARE_VIEW_LIMIT_REACHED") {
            msg = "Liên kết chia sẻ đã đạt giới hạn số lượt xem cho phép (410 Gone).";
          } else if (err.code === "SHARE_GONE") {
            msg = "Liên kết chia sẻ đã hết hạn, bị thu hồi hoặc đã bị xóa (410 Gone).";
          } else {
            msg = "Liên kết chia sẻ đã hết hạn hiệu lực (410 Gone).";
          }
        } else if (!err.status && (err.name === "OperationError" || /decrypt/i.test(err.message || ""))) {
          msg = "Giải mã thất bại: khóa #k= không đúng hoặc bản mã đã bị thay đổi.";
        }

        statusBox.className = `banner ${bannerKind}`;
        statusBox.appendChild(el("span", null, msg));
      } finally {
        if (plainBytes) zeroUint8(plainBytes);
        btnOpen.disabled = false;
        App.setBusy(false);
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      pendingAuthShareURL = "";
      executeOpen(urlInput.value);
    });

    shareViewController = { mount, urlInput, executeOpen };
    return shareViewController;
  }

  // Register hooks into App (W-H1 & W-H2).
  Hooks.onShareNote = function (note) {
    openShareModal(note);
  };

  Hooks.onOpenShareView = function (pathname, hash) {
    const mount = document.getElementById("share-open-mount");
    if (!mount) return;
    const ctrl = ensureShareOpenView(mount);

    // One-shot retry after user logs in from a 401 require_auth prompt.
    if (pendingAuthShareURL && API.loadSession()) {
      const retryURL = pendingAuthShareURL;
      pendingAuthShareURL = "";
      ctrl.urlInput.value = retryURL;
      if (/^\/s\/[^/]+/.test(pathname || "")) {
        lastAutoOpenedURL = retryURL;
      }
      ctrl.executeOpen(retryURL);
      return;
    }

    // Auto-open direct /s/{share_id}#k=... route once; switching tabs later preserves DOM without re-fetching.
    if (/^\/s\/[^/]+/.test(pathname || "") && hash && hash.includes("k=")) {
      const directURL = window.location.origin + pathname + hash;
      if (directURL !== lastAutoOpenedURL) {
        lastAutoOpenedURL = directURL;
        ctrl.urlInput.value = directURL;
        ctrl.executeOpen(directURL);
      } else if (!ctrl.urlInput.value) {
        ctrl.urlInput.value = directURL;
      }
    }
  };

  window.addEventListener("pagehide", clearSharePreview);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && activeShareNote) {
      closeShareModal();
    }
  });

  // Expose helper for programmatic checks/tests if needed.
  global.NoteShareShareUI = {
    parseShareURLInput,
    buildShareURL,
    closeShareModal,
  };
})(window);
