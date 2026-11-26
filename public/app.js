import {
  createVault, unlockWithPassword, changePassword, recoverWithCode, getAuthToken,
  encryptBytes, decryptBytes, encryptJson, decryptJson, randomId,
} from "/crypto.js";

const CATEGORIES = ["Identity", "Finance", "Medical", "Education", "Property", "Vehicle", "Insurance", "Work", "Other"];
const MAX_FILE_BYTES = 24 * 1024 * 1024;
const MIN_PASSWORD = 12;
const AUTO_LOCK_MS = 10 * 60 * 1000;
const EXPIRY_WARN_DAYS = 60;

const $ = (id) => document.getElementById(id);

let vaultRecord = null; // wrapped keys from the server (safe to hold)
let vaultKey = null;    // CryptoKey while unlocked, null when locked
let authToken = null;   // server access token while unlocked
let files = [];         // [{ id, size, created_at, file_iv, meta }]
let storageLimit = 9 * 1024 ** 3;
let selectedFiles = [];
let editingId = null;
let previewState = null;
let lastActivity = Date.now();

// ================================================================ API

async function api(path, options = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      ...options,
      credentials: "same-origin",
      headers: { "X-Vault-Client": "1", ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}), ...(options.headers || {}) },
    });
  } catch {
    throw new Error("Network error. Your login may have expired — reload the page.");
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try { message = (await res.json()).error || message; } catch {}
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }
  return res;
}

const jsonBody = (data) => ({ headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });

function uploadWithProgress(id, body, headers, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", `/api/files/${id}`);
    xhr.setRequestHeader("X-Vault-Client", "1");
    if (authToken) xhr.setRequestHeader("Authorization", `Bearer ${authToken}`);
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) return resolve(JSON.parse(xhr.responseText));
      let message = `Upload failed (${xhr.status})`;
      try { message = JSON.parse(xhr.responseText).error || message; } catch {}
      reject(new Error(message));
    };
    xhr.onerror = () => reject(new Error("Network error during upload. Your login may have expired — reload the page."));
    xhr.send(new Blob([body]));
  });
}

// ================================================================ Screens

function show(screenId) {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== screenId;
  $("topbar-actions").hidden = screenId !== "screen-main";
  const first = $(screenId).querySelector("input:not([type=hidden]):not(.visually-hidden)");
  if (first && screenId !== "screen-main") first.focus();
}

function setBusy(button, busy, label) {
  if (busy) {
    button.dataset.label = button.textContent;
    button.textContent = label;
    button.disabled = true;
  } else {
    button.textContent = button.dataset.label || button.textContent;
    button.disabled = false;
  }
}

function passwordProblem(pw, pw2) {
  if (pw.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (pw !== pw2) return "The passwords don't match.";
  return "";
}

// ================================================================ Init

async function init() {
  for (const select of [$("up-category"), $("edit-category"), $("filter-category")]) {
    for (const c of CATEGORIES) select.append(new Option(c, c));
  }
  $("up-category").value = "Identity";
  wireEvents();

  try {
    const res = await api("/vault");
    vaultRecord = await res.json();
    show("screen-unlock");
  } catch (err) {
    if (err.status === 404) show("screen-setup");
    else $("loading-text").textContent = `Could not load your vault: ${err.message}`;
  }
}

// ================================================================ Setup / unlock / recover

async function onSetup(e) {
  e.preventDefault();
  const pw = $("setup-pw").value, pw2 = $("setup-pw2").value;
  const problem = passwordProblem(pw, pw2);
  $("setup-error").textContent = problem;
  if (problem) return;

  setBusy($("btn-setup"), true, "Creating…");
  try {
    const created = await createVault(pw);
    const { record, recoveryCode, key } = created;
    await api("/vault", { method: "POST", ...jsonBody(record) });
    vaultRecord = record;
    vaultKey = key;
    authToken = created.authToken;
    $("form-setup").reset();
    $("recovery-code").textContent = recoveryCode;
    $("chk-saved").checked = false;
    $("btn-recovery-continue").disabled = true;
    show("screen-recovery-code");
  } catch (err) {
    $("setup-error").textContent = err.message;
  } finally {
    setBusy($("btn-setup"), false);
  }
}

function onRecoveryContinue() {
  $("recovery-code").textContent = "";
  enterVault();
}

async function onUnlock(e) {
  e.preventDefault();
  const pw = $("unlock-pw").value;
  $("unlock-error").textContent = "";
  if (!pw) return;
  setBusy($("btn-unlock"), true, "Unlocking…");
  try {
    const key = await unlockWithPassword(vaultRecord, pw);
    authToken = await getAuthToken(key, vaultRecord);
    vaultKey = key;
    $("form-unlock").reset();
    enterVault();
  } catch {
    $("unlock-error").textContent = "Wrong password.";
    $("unlock-pw").select();
  } finally {
    setBusy($("btn-unlock"), false);
  }
}

async function onRecover(e) {
  e.preventDefault();
  const code = $("recover-code").value, pw = $("recover-pw").value, pw2 = $("recover-pw2").value;
  const problem = !code.trim() ? "Enter your recovery code." : passwordProblem(pw, pw2);
  $("recover-error").textContent = problem;
  if (problem) return;

  setBusy($("btn-recover"), true, "Checking…");
  let result;
  try {
    result = await recoverWithCode(vaultRecord, code, pw);
  } catch {
    $("recover-error").textContent = "That recovery code is not correct.";
    setBusy($("btn-recover"), false);
    return;
  }
  try {
    authToken = await getAuthToken(result.key, vaultRecord);
    await api("/vault", { method: "PUT", ...jsonBody(result.update) });
    Object.assign(vaultRecord, result.update);
    vaultKey = result.key;
    $("form-recover").reset();
    enterVault();
  } catch (err) {
    authToken = null;
    $("recover-error").textContent = err.message;
  } finally {
    setBusy($("btn-recover"), false);
  }
}

function enterVault() {
  lastActivity = Date.now();
  show("screen-main");
  loadFiles();
}

function lock() {
  vaultKey = null;
  authToken = null;
  files = [];
  selectedFiles = [];
  closePreview();
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  $("file-list").replaceChildren();
  $("alerts").replaceChildren();
  $("selected-files").replaceChildren();
  $("form-upload").reset();
  $("btn-upload").disabled = true;
  $("up-status").textContent = $("up-error").textContent = "";
  show("screen-unlock");
}

// ================================================================ Files

async function loadFiles() {
  $("list-empty").hidden = false;
  $("list-empty").textContent = "Loading…";
  try {
    const data = await (await api("/files")).json();
    storageLimit = data.storage_limit || storageLimit;
    const key = vaultKey;
    const out = [];
    for (const row of data.files) {
      let meta;
      try {
        meta = await decryptJson(key, row.meta_iv, row.meta_ct, `meta:${row.id}`);
      } catch {
        meta = { title: "(could not decrypt)", filename: "unknown", category: "Other", broken: true };
      }
      out.push({ ...row, meta });
    }
    if (key !== vaultKey) return; // locked while loading
    files = out;
    render();
  } catch (err) {
    $("list-empty").textContent = `Could not load documents: ${err.message}`;
  }
}

function render() {
  const q = $("search").value.trim().toLowerCase();
  const cat = $("filter-category").value;
  const visible = files.filter((f) => {
    if (cat && f.meta.category !== cat) return false;
    if (!q) return true;
    return [f.meta.title, f.meta.filename, f.meta.notes, f.meta.category].some((v) => v && v.toLowerCase().includes(q));
  });

  const list = $("file-list");
  list.replaceChildren(...visible.map(fileItem));
  $("list-empty").hidden = visible.length > 0;
  $("list-empty").textContent = files.length ? "No documents match your search." : "No documents yet. Upload your first one above.";

  const used = files.reduce((sum, f) => sum + f.size, 0);
  $("usage").textContent = `${formatBytes(used)} of ${formatBytes(storageLimit)} used`;
  renderAlerts();
}

function fileItem(f) {
  const m = f.meta;
  const li = el("li", { class: "file" + (m.broken ? " broken" : "") });
  li.append(el("div", { class: "file-icon" }, fileBadge(m)));

  const main = el("div", { class: "file-main" });
  main.append(el("div", { class: "file-title" }, m.title || m.filename));
  const sub = [m.category, m.filename, m.size != null ? formatBytes(m.size) : null, `added ${formatDate(f.created_at)}`].filter(Boolean);
  main.append(el("div", { class: "file-sub" }, sub.join(" · ")));
  if (m.notes) main.append(el("div", { class: "file-notes" }, m.notes));
  if (m.expiry) {
    const days = daysUntil(m.expiry);
    const cls = days < 0 ? "badge danger" : days <= EXPIRY_WARN_DAYS ? "badge warn" : "badge";
    const text = days < 0 ? `Expired ${formatIsoDate(m.expiry)}` : days === 0 ? "Expires today" : `Expires ${formatIsoDate(m.expiry)} (${days} day${days === 1 ? "" : "s"})`;
    main.append(el("span", { class: cls }, text));
  }
  li.append(main);

  const actions = el("div", { class: "file-actions" });
  if (!m.broken) {
    actions.append(
      button("View", () => openPreview(f)),
      button("Download", () => downloadFile(f)),
      button("Edit", () => openEdit(f)),
    );
  }
  actions.append(button("Delete", () => deleteFile(f), "danger"));
  li.append(actions);
  return li;
}

function renderAlerts() {
  const expired = [], soon = [];
  for (const f of files) {
    if (!f.meta.expiry) continue;
    const d = daysUntil(f.meta.expiry);
    if (d < 0) expired.push(f);
    else if (d <= EXPIRY_WARN_DAYS) soon.push(f);
  }
  const box = $("alerts");
  box.replaceChildren();
  if (expired.length) box.append(alert("danger", "Expired", expired));
  if (soon.length) box.append(alert("warn", `Expiring within ${EXPIRY_WARN_DAYS} days`, soon));
}

function alert(kind, label, items) {
  const div = el("div", { class: `alert ${kind}`, role: "status" });
  div.append(el("strong", {}, `${label}: `));
  div.append(document.createTextNode(items.map((f) => `${f.meta.title} (${formatIsoDate(f.meta.expiry)})`).join(", ")));
  return div;
}

// ---------------------------------------------------------------- upload

function setSelectedFiles(list) {
  selectedFiles = Array.from(list);
  $("up-error").textContent = "";
  const ul = $("selected-files");
  ul.replaceChildren(...selectedFiles.map((f) => {
    const tooBig = f.size > MAX_FILE_BYTES;
    return el("li", { class: tooBig ? "too-big" : "" }, `${f.name} — ${formatBytes(f.size)}${tooBig ? " (too large, max 24 MB)" : ""}`);
  }));
  $("up-title").disabled = selectedFiles.length > 1;
  $("up-title").placeholder = selectedFiles.length > 1 ? "Each file uses its own name" : "Uses the file name if empty";
  $("btn-upload").disabled = selectedFiles.length === 0;
}

async function onUpload(e) {
  e.preventDefault();
  if (!selectedFiles.length || !vaultKey) return;
  const toUpload = selectedFiles.filter((f) => f.size <= MAX_FILE_BYTES);
  const skipped = selectedFiles.length - toUpload.length;
  const category = $("up-category").value;
  const expiry = $("up-expiry").value || null;
  const notes = $("up-notes").value.trim() || null;
  const titleInput = $("up-title").value.trim();

  $("up-error").textContent = "";
  $("btn-upload").disabled = true;
  const progress = $("up-progress");
  progress.hidden = false;
  const errors = [];
  let done = 0;

  for (const [i, file] of toUpload.entries()) {
    const label = `(${i + 1}/${toUpload.length}) ${file.name}`;
    try {
      $("up-status").textContent = `Encrypting ${label}…`;
      progress.value = 0;
      const key = vaultKey;
      const id = randomId();
      const data = await file.arrayBuffer();
      const { iv: fileIv, ct } = await encryptBytes(key, data, `file:${id}`);
      const meta = {
        title: (toUpload.length === 1 && titleInput) || stripExtension(file.name),
        filename: file.name,
        mime: file.type || "",
        size: file.size,
        category, expiry, notes,
      };
      const m = await encryptJson(key, meta, `meta:${id}`);
      $("up-status").textContent = `Uploading ${label}…`;
      const saved = await uploadWithProgress(id, ct, { "X-Meta-Iv": m.iv, "X-Meta-Ct": m.ct, "X-File-Iv": fileIv }, (p) => {
        progress.value = Math.round(p * 100);
        lastActivity = Date.now();
      });
      if (key === vaultKey) files.unshift({ id, meta, file_iv: fileIv, size: saved.size, created_at: saved.created_at, updated_at: saved.updated_at });
      done++;
    } catch (err) {
      errors.push(`${file.name}: ${err.message}`);
    }
  }

  progress.hidden = true;
  $("up-status").textContent = done ? `Uploaded ${done} file${done === 1 ? "" : "s"}.` : "";
  const problems = [...errors];
  if (skipped) problems.push(`${skipped} file${skipped === 1 ? " was" : "s were"} skipped for being over 24 MB.`);
  $("up-error").textContent = problems.join(" ");
  $("form-upload").reset();
  $("up-category").value = category;
  setSelectedFiles([]);
  if (vaultKey) render();
}

// ---------------------------------------------------------------- view / download

async function fetchDecrypted(f) {
  const res = await api(`/files/${f.id}/content`);
  const ct = await res.arrayBuffer();
  return decryptBytes(vaultKey, f.file_iv, ct, `file:${f.id}`);
}

const IMAGE_TYPES = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp" };
const TEXT_EXT = ["txt", "csv", "md", "json", "log"];

function previewKind(meta) {
  const ext = (meta.filename.split(".").pop() || "").toLowerCase();
  if (meta.mime === "application/pdf" || ext === "pdf") return { kind: "pdf", type: "application/pdf" };
  // SVG is deliberately excluded: it can contain scripts.
  const img = Object.values(IMAGE_TYPES).includes(meta.mime) ? meta.mime : IMAGE_TYPES[ext];
  if (img) return { kind: "image", type: img };
  if (meta.mime === "text/plain" || meta.mime === "text/csv" || TEXT_EXT.includes(ext)) return { kind: "text", type: "text/plain" };
  return null;
}

async function openPreview(f) {
  closePreview();
  const body = $("preview-body");
  $("preview-title").textContent = f.meta.title;
  body.replaceChildren(el("p", { class: "status" }, "Decrypting…"));
  previewState = { file: f, url: null, data: null };
  $("dlg-preview").showModal();

  try {
    const data = await fetchDecrypted(f);
    if (!previewState || previewState.file !== f) return;
    previewState.data = data;
    const pk = previewKind(f.meta);
    if (!pk) {
      body.replaceChildren(el("p", {}, "No preview for this file type. Use Download to open it."));
    } else if (pk.kind === "text") {
      const text = new TextDecoder().decode(data.byteLength > 2_000_000 ? data.slice(0, 2_000_000) : data);
      body.replaceChildren(el("pre", { class: "preview-text" }, text));
    } else {
      previewState.url = URL.createObjectURL(new Blob([data], { type: pk.type }));
      if (pk.kind === "pdf") {
        const frame = el("iframe", { class: "preview-frame", title: f.meta.title });
        frame.src = previewState.url;
        const open = el("a", { href: previewState.url, target: "_blank", rel: "noopener", class: "link-label" }, "Open PDF in a new tab");
        body.replaceChildren(frame, el("p", { class: "hint" }, open));
      } else {
        const img = el("img", { class: "preview-img", alt: f.meta.title });
        img.src = previewState.url;
        body.replaceChildren(img);
      }
    }
  } catch (err) {
    if (previewState && previewState.file === f) body.replaceChildren(el("p", { class: "error" }, `Could not open file: ${err.message || "decryption failed"}`));
  }
}

function closePreview() {
  if (previewState?.url) URL.revokeObjectURL(previewState.url);
  previewState = null;
  $("preview-body").replaceChildren();
  if ($("dlg-preview").open) $("dlg-preview").close();
}

async function downloadFile(f, data) {
  try {
    const bytes = data || (await fetchDecrypted(f));
    const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
    const a = el("a", { href: url, download: f.meta.filename || "document" });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  } catch (err) {
    window.alert(`Download failed: ${err.message || "decryption failed"}`);
  }
}

// ---------------------------------------------------------------- edit / delete

function openEdit(f) {
  editingId = f.id;
  $("edit-title").value = f.meta.title || "";
  $("edit-category").value = CATEGORIES.includes(f.meta.category) ? f.meta.category : "Other";
  $("edit-expiry").value = f.meta.expiry || "";
  $("edit-notes").value = f.meta.notes || "";
  $("edit-error").textContent = "";
  $("dlg-edit").showModal();
  $("edit-title").focus();
}

async function onEditSave(e) {
  e.preventDefault();
  const f = files.find((x) => x.id === editingId);
  if (!f) return $("dlg-edit").close();
  const title = $("edit-title").value.trim();
  if (!title) return ($("edit-error").textContent = "Title can't be empty.");
  const meta = {
    ...f.meta,
    title,
    category: $("edit-category").value,
    expiry: $("edit-expiry").value || null,
    notes: $("edit-notes").value.trim() || null,
  };
  setBusy($("btn-edit-save"), true, "Saving…");
  try {
    const m = await encryptJson(vaultKey, meta, `meta:${f.id}`);
    await api(`/files/${f.id}`, { method: "PATCH", ...jsonBody({ meta_iv: m.iv, meta_ct: m.ct }) });
    f.meta = meta;
    $("dlg-edit").close();
    render();
  } catch (err) {
    $("edit-error").textContent = err.message;
  } finally {
    setBusy($("btn-edit-save"), false);
  }
}

async function deleteFile(f) {
  if (!window.confirm(`Delete "${f.meta.title}" permanently? This cannot be undone.`)) return;
  try {
    await api(`/files/${f.id}`, { method: "DELETE" });
    files = files.filter((x) => x.id !== f.id);
    render();
  } catch (err) {
    window.alert(`Delete failed: ${err.message}`);
  }
}

// ---------------------------------------------------------------- change password

async function onChangePassword(e) {
  e.preventDefault();
  const cur = $("pw-current").value, pw = $("pw-new").value, pw2 = $("pw-new2").value;
  const problem = passwordProblem(pw, pw2);
  $("pw-error").textContent = problem;
  if (problem) return;
  setBusy($("btn-pw-save"), true, "Changing…");
  try {
    let update;
    try {
      update = await changePassword(vaultRecord, cur, pw);
    } catch {
      $("pw-error").textContent = "Current password is wrong.";
      return;
    }
    await api("/vault", { method: "PUT", ...jsonBody(update) });
    Object.assign(vaultRecord, update);
    $("form-password").reset();
    $("dlg-password").close();
    window.alert("Master password changed.");
  } catch (err) {
    $("pw-error").textContent = err.message;
  } finally {
    setBusy($("btn-pw-save"), false);
  }
}

// ================================================================ Events

function wireEvents() {
  $("form-setup").addEventListener("submit", onSetup);
  $("form-unlock").addEventListener("submit", onUnlock);
  $("form-recover").addEventListener("submit", onRecover);
  $("form-upload").addEventListener("submit", onUpload);
  $("form-edit").addEventListener("submit", onEditSave);
  $("form-password").addEventListener("submit", onChangePassword);

  $("btn-forgot").addEventListener("click", () => show("screen-recover"));
  $("btn-back-unlock").addEventListener("click", () => show("screen-unlock"));
  $("chk-saved").addEventListener("change", (e) => ($("btn-recovery-continue").disabled = !e.target.checked));
  $("btn-recovery-continue").addEventListener("click", onRecoveryContinue);
  $("btn-copy-code").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("recovery-code").textContent);
      $("btn-copy-code").textContent = "Copied ✓";
    } catch {
      $("btn-copy-code").textContent = "Copy failed — select it manually";
    }
  });
  $("btn-download-code").addEventListener("click", () => {
    const text = `Doc Vault recovery code\nSite: ${location.origin}\nCreated: ${new Date().toLocaleString()}\n\n${$("recovery-code").textContent}\n\nKeep this offline and private. Anyone with this code AND your Cloudflare login can open your vault.\n`;
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = el("a", { href: url, download: "doc-vault-recovery-code.txt" });
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("btn-lock").addEventListener("click", lock);
  $("btn-change-pw").addEventListener("click", () => {
    $("form-password").reset();
    $("pw-error").textContent = "";
    $("dlg-password").showModal();
  });
  $("btn-pw-cancel").addEventListener("click", () => $("dlg-password").close());
  $("btn-edit-cancel").addEventListener("click", () => $("dlg-edit").close());
  $("btn-preview-close").addEventListener("click", closePreview);
  $("dlg-preview").addEventListener("close", closePreview);
  $("btn-preview-download").addEventListener("click", () => previewState && downloadFile(previewState.file, previewState.data));

  $("search").addEventListener("input", render);
  $("filter-category").addEventListener("change", render);

  const input = $("file-input");
  input.addEventListener("change", () => setSelectedFiles(input.files));
  const camera = $("camera-input");
  camera.addEventListener("change", () => {
    const shot = camera.files[0];
    if (!shot) return;
    const stamp = new Date().toISOString().slice(0, 19).replace(/[T:]/g, "-");
    const ext = (shot.type.split("/")[1] || "jpg").replace("jpeg", "jpg");
    setSelectedFiles([new File([shot], `scan-${stamp}.${ext}`, { type: shot.type })]);
  });
  const dz = $("dropzone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("over"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("over");
    if (e.dataTransfer?.files?.length) setSelectedFiles(e.dataTransfer.files);
  });

  // Auto-lock after inactivity.
  for (const ev of ["pointerdown", "keydown", "scroll", "touchstart"]) {
    window.addEventListener(ev, () => (lastActivity = Date.now()), { passive: true });
  }
  setInterval(() => {
    if (vaultKey && Date.now() - lastActivity > AUTO_LOCK_MS) lock();
  }, 15_000);
}

// ================================================================ Utils

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== "" && v != null) node.setAttribute(k, v);
  for (const c of children) node.append(c);
  return node;
}

function button(label, onClick, cls = "") {
  const b = el("button", { type: "button", class: cls }, label);
  b.addEventListener("click", onClick);
  return b;
}

function fileBadge(meta) {
  const ext = (meta.filename || "").split(".").pop();
  return ext && ext !== meta.filename ? ext.slice(0, 4).toUpperCase() : "FILE";
}

function stripExtension(name) {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(0, i) : name;
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

function parseIsoDate(s) {
  const [y, m, d] = s.split("-").map(Number);
  return new Date(y, m - 1, d);
}

function daysUntil(iso) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return Math.round((parseIsoDate(iso) - today) / 86_400_000);
}

function formatIsoDate(iso) {
  return parseIsoDate(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function formatDate(ms) {
  return new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

init();

// Lets Android install Doc Vault as an app (Chrome menu → "Install app").
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
