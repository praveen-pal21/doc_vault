import {
  createVault, deriveLogin, unwrapVaultKey, newPasswordFields, toSessionKey,
  legacyUnlock, upgradeFields,
  newVaultKey, wrapWithEncKey, newRecoveryFields, sealOldKey, openOldKey,
  encryptBytes, decryptBytes, encryptJson, decryptJson, randomId,
} from "/crypto.js";

const CATEGORIES = ["Identity", "Finance", "Medical", "Education", "Property", "Vehicle", "Insurance", "Work", "Other"];
const MAX_FILE_BYTES = 24 * 1024 * 1024;
const MIN_PASSWORD = 12;
const MIN_SCORE = 3; // zxcvbn score 0–4; 3 = "safely unguessable" for offline-slow hashing
const AUTO_LOCK_MS = 10 * 60 * 1000;
const EXPIRY_WARN_DAYS = 60;

const $ = (id) => document.getElementById(id);

let vaultParams = null; // public { version, kdf_iterations, pw_salt, rc_salt } (+ old fields for version 1)
let vaultKey = null;    // key for NEW data while unlocked (null when locked)
let keyRing = {};       // every vault key this session can read, by epoch
let epoch = 1;          // current key epoch
let pendingEpoch = null; // set while a key rotation is unfinished
let sessionGen = 0;     // bumps on lock, so late async results are ignored
let authToken = null;   // session token while unlocked
let setupCodeRequired = false;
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
    throw new Error("Network error. Check your internet connection.");
  }
  if (!res.ok) {
    let body = {};
    try { body = await res.json(); } catch {}
    if (res.status === 401 && body.error === "session_expired" && vaultKey) {
      lock("Your session ended. Please unlock again.");
    }
    const err = new Error(body.message || body.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return res;
}

const keyFor = (e) => keyRing[e || epoch];
const writeEpoch = () => pendingEpoch || epoch;

function setKeys(ring, current, pending = null) {
  keyRing = ring;
  epoch = current;
  pendingEpoch = pending;
  vaultKey = keyRing[writeEpoch()];
}

// Unlocks the keys in a /api/login (or similar) response.
async function applyLogin(res, encKey) {
  const main = await unwrapVaultKey(encKey, res.iv, res.wrapped);
  if (res.old) {
    // Recovery with the NEW code during an unfinished rotation.
    const old = await openOldKey(main, res.old.iv, res.old.ct);
    setKeys({ [res.old.epoch]: old, [res.epoch]: main }, res.old.epoch, res.epoch);
  } else if (res.pending) {
    const next = await unwrapVaultKey(encKey, res.pending.iv, res.pending.wrapped);
    setKeys({ [res.epoch]: main, [res.pending.epoch]: next }, res.epoch, res.pending.epoch);
  } else {
    setKeys({ [res.epoch]: main }, res.epoch);
  }
  authToken = res.token;
}

const jsonBody = (data, headers = {}) => ({ headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(data) });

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
      if (xhr.status === 401) {
        lock("Your session ended. Please unlock again.");
        message = "Your session ended. Please unlock again.";
      }
      reject(new Error(message));
    };
    xhr.onerror = () => reject(new Error("Network error during upload. Check your internet connection."));
    xhr.send(new Blob([body]));
  });
}

// ================================================================ Screens

function show(screenId) {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== screenId;
  $("topbar-actions").hidden = screenId !== "screen-main";
  const first = $(screenId).querySelector("input:not([type=hidden]):not(.visually-hidden):not([type=checkbox])");
  if (first && screenId !== "screen-main") first.focus();
  if (["screen-setup", "screen-recover"].includes(screenId)) loadZxcvbn().catch(() => {});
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

// ================================================================ Password strength (zxcvbn, bundled)

let zxcvbnPromise = null;
function loadZxcvbn() {
  if (!zxcvbnPromise) {
    zxcvbnPromise = new Promise((resolve, reject) => {
      if (window.zxcvbn) return resolve(window.zxcvbn);
      const s = document.createElement("script");
      s.src = "/vendor/zxcvbn.js";
      s.onload = () => resolve(window.zxcvbn);
      s.onerror = () => {
        zxcvbnPromise = null;
        reject(new Error("Couldn't load the password checker. Check your connection and try again."));
      };
      document.head.append(s);
    });
  }
  return zxcvbnPromise;
}

// Words a guesser would try first for this vault.
const OWNER_WORDS = ["praveen", "pal", "praveenpal", "doc", "vault", "docvault", "password", "master"];
const STRENGTH_LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];

async function checkStrength(pw) {
  const zxcvbn = await loadZxcvbn();
  return zxcvbn(pw.slice(0, 100), OWNER_WORDS);
}

function strengthAdvice(result) {
  const parts = [];
  if (result.feedback.warning) parts.push(result.feedback.warning.replace(/\.?$/, "."));
  parts.push(...result.feedback.suggestions);
  if (!parts.length) parts.push("Add more words, or use a longer phrase.");
  return parts.join(" ");
}

function attachMeter(inputId, meterId) {
  const input = $(inputId), meter = $(meterId);
  const update = async () => {
    const pw = input.value;
    if (!pw) {
      meter.dataset.score = "";
      meter.querySelector(".meter-text").textContent = "";
      return;
    }
    try {
      const r = await checkStrength(pw);
      if (input.value !== pw) return; // typed more meanwhile
      const score = pw.length < MIN_PASSWORD ? Math.min(r.score, 1) : r.score;
      meter.dataset.score = String(score);
      const label = STRENGTH_LABELS[score];
      meter.querySelector(".meter-text").textContent =
        score >= MIN_SCORE ? `${label}.` : `${label}: ${pw.length < MIN_PASSWORD ? `use at least ${MIN_PASSWORD} characters. ` : ""}${strengthAdvice(r)}`;
    } catch (err) {
      meter.querySelector(".meter-text").textContent = err.message;
    }
  };
  input.addEventListener("input", update);
}

function resetMeter(meterId) {
  $(meterId).dataset.score = "";
  $(meterId).querySelector(".meter-text").textContent = "";
}

/** Returns "" if the new password is acceptable, otherwise the reason. */
async function passwordProblem(pw, pw2) {
  if (pw.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (pw !== pw2) return "The passwords don't match.";
  let r;
  try {
    r = await checkStrength(pw);
  } catch (err) {
    return err.message;
  }
  if (r.score < MIN_SCORE) return `This password is too easy to guess. ${strengthAdvice(r)}`;
  return "";
}

// Shown after unlocking with a password that would not be accepted today.
async function warnIfWeak(pw) {
  try {
    const r = pw.length < MIN_PASSWORD ? { score: 0 } : await checkStrength(pw);
    $("security-alert").hidden = r.score >= MIN_SCORE;
  } catch {}
}

// ================================================================ Init

async function init() {
  for (const select of [$("up-category"), $("edit-category"), $("filter-category")]) {
    for (const c of CATEGORIES) select.append(new Option(c, c));
  }
  $("up-category").value = "Identity";
  attachMeter("setup-pw", "meter-setup");
  attachMeter("recover-pw", "meter-recover");
  attachMeter("pw-new", "meter-change");
  wireEvents();

  try {
    vaultParams = await (await api("/vault")).json();
    show("screen-unlock");
  } catch (err) {
    if (err.status === 404) {
      setupCodeRequired = Boolean(err.body && err.body.setup_code_required);
      $("setup-code-row").hidden = !setupCodeRequired;
      show("screen-setup");
    } else {
      $("loading-text").textContent = `Could not load your vault: ${err.message}`;
    }
  }
}

// ================================================================ Setup / unlock / recover

async function onSetup(e) {
  e.preventDefault();
  const pw = $("setup-pw").value, pw2 = $("setup-pw2").value;
  const code = $("setup-code").value.trim();
  $("setup-error").textContent = "";
  if (setupCodeRequired && !code) return ($("setup-error").textContent = "Enter the setup code.");

  setBusy($("btn-setup"), true, "Checking…");
  try {
    const problem = await passwordProblem(pw, pw2);
    if (problem) {
      $("setup-error").textContent = problem;
      return;
    }
    $("btn-setup").textContent = "Creating…";
    const { record, recoveryCode, key } = await createVault(pw);
    const session = await (await api("/vault", { method: "POST", ...jsonBody({ ...record, ...(setupCodeRequired ? { setup_code: code } : {}) }) })).json();
    authToken = session.token;
    setKeys({ [session.epoch || 1]: key }, session.epoch || 1);
    vaultParams = { version: 2, kdf_iterations: record.kdf_iterations, pw_salt: record.pw_salt, rc_salt: record.rc_salt };
    $("form-setup").reset();
    resetMeter("meter-setup");
    showRecoveryCode(recoveryCode, "setup");
  } catch (err) {
    $("setup-error").textContent = err.message;
  } finally {
    setBusy($("btn-setup"), false);
  }
}

function showRecoveryCode(code, reason) {
  const upgrade = reason === "upgrade";
  $("recovery-title").textContent = upgrade ? "Security upgrade: your NEW recovery code" : "Save your recovery code";
  $("recovery-intro").textContent = upgrade
    ? "Your vault now uses a safer login. Your old recovery code no longer works. This new code is the only way back in if you forget your master password. Write it on paper. It won't be shown again."
    : "If you forget your master password, this code is the only way back in. Write it on paper or store it offline. It won't be shown again.";
  $("recovery-code").textContent = code;
  $("chk-saved").checked = false;
  $("btn-recovery-continue").disabled = true;
  $("btn-copy-code").textContent = "Copy";
  show("screen-recovery-code");
}

function onRecoveryContinue() {
  $("recovery-code").textContent = "";
  enterVault();
}

// Converts an old (version 1) vault after its password or recovery code was entered.
async function upgradeLegacy(method, secret, newPassword) {
  const { vaultKey: oldKey, token } = await legacyUnlock(vaultParams, method, secret); // throws if wrong
  const { fields, recoveryCode } = await upgradeFields(oldKey, newPassword);
  const session = await (await api("/vault/upgrade", { method: "POST", ...jsonBody(fields, { Authorization: `Bearer ${token}` }) })).json();
  authToken = session.token;
  setKeys({ [session.epoch || 1]: await toSessionKey(oldKey) }, session.epoch || 1);
  vaultParams = { version: 2, kdf_iterations: fields.kdf_iterations, pw_salt: fields.pw_salt, rc_salt: fields.rc_salt };
  showRecoveryCode(recoveryCode, "upgrade");
}

// Always use the current salts: the password may have been changed on another device.
async function refreshParams() {
  vaultParams = await (await api("/vault")).json();
}

async function onUnlock(e) {
  e.preventDefault();
  const pw = $("unlock-pw").value;
  $("unlock-error").textContent = "";
  if (!pw) return;
  setBusy($("btn-unlock"), true, "Unlocking…");
  try {
    await refreshParams();
    if (vaultParams.version === 1) {
      try {
        await upgradeLegacy("password", pw, pw);
      } catch (err) {
        $("unlock-error").textContent = err.status ? err.message : "Wrong password.";
        $("unlock-pw").select();
        return;
      }
      $("form-unlock").reset();
      warnIfWeak(pw);
      return;
    }
    const { encKey, auth } = await deriveLogin(vaultParams, "password", pw);
    let res;
    try {
      res = await (await api("/login", { method: "POST", ...jsonBody({ method: "password", auth }) })).json();
    } catch (err) {
      $("unlock-error").textContent = err.message;
      $("unlock-pw").select();
      return;
    }
    await applyLogin(res, encKey);
    $("form-unlock").reset();
    warnIfWeak(pw);
    enterVault();
  } catch (err) {
    $("unlock-error").textContent = err.message || "Something went wrong.";
  } finally {
    setBusy($("btn-unlock"), false);
  }
}

async function onRecover(e) {
  e.preventDefault();
  const code = $("recover-code").value, pw = $("recover-pw").value, pw2 = $("recover-pw2").value;
  $("recover-error").textContent = "";
  if (!code.trim()) return ($("recover-error").textContent = "Enter your recovery code.");

  setBusy($("btn-recover"), true, "Checking…");
  try {
    const problem = await passwordProblem(pw, pw2);
    if (problem) {
      $("recover-error").textContent = problem;
      return;
    }
    await refreshParams();
    if (vaultParams.version === 1) {
      try {
        await upgradeLegacy("recovery", code, pw);
      } catch (err) {
        $("recover-error").textContent = err.status ? err.message : "That recovery code is not correct.";
        return;
      }
      $("form-recover").reset();
      resetMeter("meter-recover");
      return;
    }

    const { encKey, auth } = await deriveLogin(vaultParams, "recovery", code);
    const res = await (await api("/login", { method: "POST", ...jsonBody({ method: "recovery", auth }) })).json();
    try {
      await applyLogin(res, encKey);
      if (pendingEpoch) {
        // An unfinished key rotation must be completed before the password can change.
        $("btn-recover").textContent = "Finishing key rotation…";
        await runRotation((t) => ($("btn-recover").textContent = t));
      }
      const fullKey = await unwrapVaultKey(encKey, res.iv, res.wrapped, true);
      const fields = await newPasswordFields(fullKey, pw);
      await api("/vault/password", { method: "PUT", ...jsonBody({ ...fields, proof: { method: "recovery", auth } }) });
      vaultParams.pw_salt = fields.pw_salt;
      vaultParams.kdf_iterations = fields.kdf_iterations;
    } catch (err) {
      authToken = null;
      setKeys({}, 1);
      vaultKey = null;
      throw err;
    }
    $("form-recover").reset();
    resetMeter("meter-recover");
    enterVault();
    $("main-status").textContent = "Your master password was reset. Any other devices were logged out.";
  } catch (err) {
    $("recover-error").textContent = err.message;
  } finally {
    setBusy($("btn-recover"), false);
  }
}

function enterVault() {
  lastActivity = Date.now();
  show("screen-main");
  selectTab("docs");
  $("main-status").textContent = "";
  $("rotation-alert").hidden = !pendingEpoch;
  loadFiles();
  loadPasswords();
}

function lock(message = "") {
  if (authToken) {
    // End the session on the server too (best effort).
    fetch("/api/logout", { method: "POST", keepalive: true, headers: { "X-Vault-Client": "1", Authorization: `Bearer ${authToken}` } }).catch(() => {});
  }
  vaultKey = null;
  keyRing = {};
  pendingEpoch = null;
  sessionGen++;
  authToken = null;
  files = [];
  passwords = [];
  clearTimeout(revealTimer);
  revealedId = null;
  $("pw-list").replaceChildren();
  $("pw-status").textContent = "";
  $("form-pass").reset();
  selectedFiles = [];
  closePreview();
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  $("file-list").replaceChildren();
  $("alerts").replaceChildren();
  $("security-alert").hidden = true;
  $("rotation-alert").hidden = true;
  $("main-status").textContent = "";
  $("selected-files").replaceChildren();
  $("form-upload").reset();
  $("btn-upload").disabled = true;
  $("up-status").textContent = $("up-error").textContent = "";
  show("screen-unlock");
  $("unlock-error").textContent = message;
}

// ================================================================ Files

async function loadFiles() {
  $("list-empty").hidden = false;
  $("list-empty").textContent = "Loading…";
  try {
    const data = await (await api("/files")).json();
    storageLimit = data.storage_limit || storageLimit;
    const gen = sessionGen;
    const out = [];
    for (const row of data.files) {
      let meta;
      try {
        meta = await decryptJson(keyFor(row.key_epoch), row.meta_iv, row.meta_ct, `meta:${row.id}`);
      } catch {
        meta = { title: "(could not decrypt)", filename: "unknown", category: "Other", broken: true };
      }
      out.push({ ...row, meta });
    }
    if (gen !== sessionGen) return; // locked while loading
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
      const keyEpoch = writeEpoch();
      const gen = sessionGen;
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
      const saved = await uploadWithProgress(id, ct, { "X-Meta-Iv": m.iv, "X-Meta-Ct": m.ct, "X-File-Iv": fileIv, "X-Key-Epoch": String(keyEpoch) }, (p) => {
        progress.value = Math.round(p * 100);
        lastActivity = Date.now();
      });
      if (gen === sessionGen) files.unshift({ id, meta, file_iv: fileIv, key_epoch: saved.key_epoch, size: saved.size, created_at: saved.created_at, updated_at: saved.updated_at });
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
  return decryptBytes(keyFor(f.key_epoch), f.file_iv, ct, `file:${f.id}`);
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
    const m = await encryptJson(keyFor(f.key_epoch), meta, `meta:${f.id}`); // same key as the file itself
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

// Proves the current password to the server (fresh login), re-locks the same
// vault key with the new password, and ends every other session.
async function onChangePassword(e) {
  e.preventDefault();
  const cur = $("pw-current").value, pw = $("pw-new").value, pw2 = $("pw-new2").value;
  $("pw-error").textContent = "";
  if (!cur) return ($("pw-error").textContent = "Enter your current password.");
  if (pw === cur) return ($("pw-error").textContent = "The new password must be different.");
  setBusy($("btn-pw-save"), true, "Checking…");
  try {
    const problem = await passwordProblem(pw, pw2);
    if (problem) {
      $("pw-error").textContent = problem;
      return;
    }
    $("btn-pw-save").textContent = "Changing…";
    await refreshParams();
    const { encKey, auth } = await deriveLogin(vaultParams, "password", cur);
    let res;
    try {
      res = await (await api("/login", { method: "POST", ...jsonBody({ method: "password", auth }) })).json();
    } catch (err) {
      $("pw-error").textContent = err.status === 401 ? "Current password is wrong." : err.message;
      return;
    }
    const fullKey = await unwrapVaultKey(encKey, res.iv, res.wrapped, true);
    const fields = await newPasswordFields(fullKey, pw);
    await api("/vault/password", { method: "PUT", ...jsonBody({ ...fields, proof: { method: "password", auth } }) });
    vaultParams.pw_salt = fields.pw_salt;
    vaultParams.kdf_iterations = fields.kdf_iterations;
    $("form-password").reset();
    resetMeter("meter-change");
    $("dlg-password").close();
    $("security-alert").hidden = true;
    $("main-status").textContent = "Master password changed. Any other devices were logged out.";
  } catch (err) {
    $("pw-error").textContent = err.message;
  } finally {
    setBusy($("btn-pw-save"), false);
  }
}

// ================================================================ Passwords

let passwords = [];     // [{ id, created_at, updated_at, entry: { name, username, password, url, notes } }]
let editingPassId = null;
let revealedId = null;
let revealTimer = null;

function selectTab(which) {
  const docs = which === "docs";
  $("tab-docs").setAttribute("aria-selected", String(docs));
  $("tab-pass").setAttribute("aria-selected", String(!docs));
  $("panel-docs").hidden = !docs;
  $("panel-pass").hidden = docs;
}

async function loadPasswords() {
  $("pw-empty").hidden = false;
  $("pw-empty").textContent = "Loading…";
  try {
    const data = await (await api("/passwords")).json();
    const gen = sessionGen;
    const out = [];
    for (const row of data.passwords) {
      let entry;
      try {
        entry = await decryptJson(keyFor(row.key_epoch), row.iv, row.ct, `pw:${row.id}`);
      } catch {
        entry = { name: "(could not decrypt)", broken: true };
      }
      out.push({ id: row.id, key_epoch: row.key_epoch, created_at: row.created_at, updated_at: row.updated_at, entry });
    }
    if (gen !== sessionGen) return;
    passwords = out;
    renderPasswords();
  } catch (err) {
    $("pw-empty").textContent = err.message;
  }
}

function renderPasswords() {
  const q = $("pw-search").value.trim().toLowerCase();
  const visible = passwords
    .filter((p) => !q || [p.entry.name, p.entry.username, p.entry.url, p.entry.notes].some((v) => v && v.toLowerCase().includes(q)))
    .sort((a, b) => (a.entry.name || "").localeCompare(b.entry.name || "", undefined, { sensitivity: "base" }));
  $("pw-list").replaceChildren(...visible.map(passwordItem));
  $("pw-empty").hidden = visible.length > 0;
  $("pw-empty").textContent = passwords.length ? "No passwords match your search." : "No passwords saved yet. Click “+ Add password”.";
}

function passwordItem(p) {
  const e = p.entry;
  const li = el("li", { class: "file" + (e.broken ? " broken" : "") });
  li.append(el("div", { class: "file-icon pw-icon" }, (e.name || "?").trim().charAt(0).toUpperCase() || "?"));

  const main = el("div", { class: "file-main" });
  main.append(el("div", { class: "file-title" }, e.name || "(no name)"));
  const sub = [e.username, e.url ? shortUrl(e.url) : null].filter(Boolean);
  if (sub.length) main.append(el("div", { class: "file-sub" }, sub.join(" · ")));
  if (e.password) {
    const shown = revealedId === p.id;
    main.append(el("div", { class: "pw-secret" + (shown ? " shown" : "") }, shown ? e.password : "••••••••••"));
  }
  if (e.notes) main.append(el("div", { class: "file-notes" }, e.notes));
  li.append(main);

  const actions = el("div", { class: "file-actions" });
  if (!e.broken) {
    if (e.username) actions.append(button("Copy user", () => copyText(e.username, "Username copied.")));
    if (e.password) {
      actions.append(button("Copy password", () => copyText(e.password, "Password copied. Your clipboard will be cleared in 30 seconds.", true)));
      actions.append(button(revealedId === p.id ? "Hide" : "Show", () => toggleReveal(p.id)));
    }
    const href = safeUrl(e.url);
    if (href) {
      const a = el("a", { href, target: "_blank", rel: "noopener noreferrer", class: "btn-link" }, "Open site");
      actions.append(a);
    }
    actions.append(button("Edit", () => openPassDialog(p)));
  }
  actions.append(button("Delete", () => deletePassword(p), "danger"));
  li.append(actions);
  return li;
}

function toggleReveal(id) {
  clearTimeout(revealTimer);
  revealedId = revealedId === id ? null : id;
  if (revealedId) {
    revealTimer = setTimeout(() => { revealedId = null; renderPasswords(); }, 20_000);
  }
  renderPasswords();
}

let clipboardTimer = null;
async function copyText(text, message, sensitive = false) {
  try {
    await navigator.clipboard.writeText(text);
    $("pw-status").textContent = message;
    if (sensitive) {
      clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(() => {
        navigator.clipboard.writeText("").catch(() => {});
        if ($("pw-status").textContent === message) $("pw-status").textContent = "";
      }, 30_000);
    }
  } catch {
    $("pw-status").textContent = "Couldn't copy. Use Show and copy it by hand.";
  }
}

function openPassDialog(p) {
  editingPassId = p ? p.id : null;
  const e = p ? p.entry : {};
  $("pass-dlg-title").textContent = p ? "Edit password" : "Add password";
  $("pass-name").value = e.name || "";
  $("pass-user").value = e.username || "";
  $("pass-secret").value = e.password || "";
  $("pass-secret").type = "password";
  $("btn-pass-toggle").textContent = "Show";
  $("pass-url").value = e.url || "";
  $("pass-notes").value = e.notes || "";
  $("pass-error").textContent = "";
  $("dlg-pass").showModal();
  $("pass-name").focus();
}

async function onPassSave(e) {
  e.preventDefault();
  const entry = {
    name: $("pass-name").value.trim(),
    username: $("pass-user").value.trim() || null,
    password: $("pass-secret").value || null,
    url: $("pass-url").value.trim() || null,
    notes: $("pass-notes").value.trim() || null,
  };
  if (!entry.name) return ($("pass-error").textContent = "Give it a name, e.g. Gmail.");
  if (!entry.password && !entry.username && !entry.notes) return ($("pass-error").textContent = "Enter a password, username or note.");

  setBusy($("btn-pass-save"), true, "Saving…");
  try {
    const id = editingPassId || randomId();
    const keyEpoch = writeEpoch();
    const c = await encryptJson(vaultKey, entry, `pw:${id}`);
    const saved = await (await api(`/passwords/${id}`, { method: "PUT", ...jsonBody({ iv: c.iv, ct: c.ct, key_epoch: keyEpoch }) })).json();
    const existing = passwords.find((x) => x.id === id);
    if (existing) Object.assign(existing, { entry, key_epoch: saved.key_epoch, updated_at: saved.updated_at });
    else passwords.push({ id, entry, key_epoch: saved.key_epoch, created_at: saved.created_at, updated_at: saved.updated_at });
    $("form-pass").reset();
    $("dlg-pass").close();
    $("pw-status").textContent = existing ? "Password updated." : "Password saved.";
    renderPasswords();
  } catch (err) {
    $("pass-error").textContent = err.message;
  } finally {
    setBusy($("btn-pass-save"), false);
  }
}

async function deletePassword(p) {
  if (!window.confirm(`Delete the saved password for "${p.entry.name}"? This cannot be undone.`)) return;
  try {
    await api(`/passwords/${p.id}`, { method: "DELETE" });
    passwords = passwords.filter((x) => x.id !== p.id);
    renderPasswords();
  } catch (err) {
    window.alert(`Delete failed: ${err.message}`);
  }
}

// Strong random password: 20 characters with upper, lower, digits and symbols.
function generatePassword(length = 20) {
  const sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*-_=+?"];
  const all = sets.join("");
  const pick = (chars) => {
    const limit = 256 - (256 % chars.length); // avoid modulo bias
    for (;;) {
      const [b] = crypto.getRandomValues(new Uint8Array(1));
      if (b < limit) return chars[b % chars.length];
    }
  };
  const out = sets.map(pick);
  while (out.length < length) out.push(pick(all));
  for (let i = out.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join("");
}

function safeUrl(url) {
  if (!url) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(url) ? url : `https://${url}`);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

function shortUrl(url) {
  const href = safeUrl(url);
  return href ? new URL(href).hostname.replace(/^www\./, "") : url;
}

// ================================================================ Security: recovery code, key rotation, devices

const SEC_VIEWS = ["sec-menu", "sec-confirm", "sec-code", "sec-progress", "sec-done"];
let secAction = null;   // "recovery" | "rotate"
let secPending = null;  // prepared change, waiting for "I saved the code"

function secView(id) {
  for (const v of SEC_VIEWS) $(v).hidden = v !== id;
}

function openSecurity() {
  secAction = null;
  secPending = null;
  secView("sec-menu");
  $("dlg-security").showModal();
}

function busyRotation() {
  if (!pendingEpoch) return false;
  secView("sec-done");
  $("sec-done-text").textContent = "A key rotation is still unfinished. Finish it first with the “Finish now” button on the main screen.";
  $("sec-done-error").textContent = "";
  return true;
}

function askPassword(action) {
  if (busyRotation()) return;
  secAction = action;
  $("sec-confirm-text").textContent = action === "rotate"
    ? "Rotating keys creates a new vault key, re-encrypts every document and password with it, and gives you a new recovery code. Every other device is logged out and forgotten."
    : "A new recovery code replaces the old one. The old code stops working immediately, and other devices are logged out.";
  $("sec-go").textContent = action === "rotate" ? "Prepare rotation" : "Create new code";
  $("sec-pw").value = "";
  $("sec-error").textContent = "";
  secView("sec-confirm");
  $("sec-pw").focus();
}

// Proves the password with a fresh login; returns the keys needed to re-lock.
async function freshLogin(pw) {
  await refreshParams();
  const { encKey, auth } = await deriveLogin(vaultParams, "password", pw);
  let res;
  try {
    res = await (await api("/login", { method: "POST", ...jsonBody({ method: "password", auth }) })).json();
  } catch (err) {
    throw new Error(err.status === 401 ? "Current password is wrong." : err.message);
  }
  if (res.pending) throw new Error("A key rotation is still unfinished. Finish it first with the “Finish now” button.");
  return { encKey, auth, res };
}

async function onSecConfirm(e) {
  e.preventDefault();
  const pw = $("sec-pw").value;
  if (!pw) return ($("sec-error").textContent = "Enter your master password.");
  $("sec-error").textContent = "";
  setBusy($("sec-go"), true, "Checking…");
  try {
    const { encKey, auth, res } = await freshLogin(pw);
    const currentFull = await unwrapVaultKey(encKey, res.iv, res.wrapped, true);
    if (secAction === "recovery") {
      const { code, fields } = await newRecoveryFields(currentFull);
      secPending = { code, body: { ...fields, proof: { method: "password", auth } } };
    } else {
      const next = await newVaultKey();
      const pend = await wrapWithEncKey(encKey, next);
      const { code, fields } = await newRecoveryFields(next);
      const old = await sealOldKey(next, currentFull);
      secPending = {
        code,
        nextKey: await toSessionKey(next),
        body: {
          proof: { method: "password", auth },
          pending_pw_iv: pend.iv, pending_pw_wrapped: pend.wrapped,
          pending_rc_salt: fields.rc_salt, pending_rc_iv: fields.rc_iv, pending_rc_wrapped: fields.rc_wrapped,
          pending_rc_auth_hash: fields.rc_auth_hash,
          pending_old_iv: old.iv, pending_old_ct: old.ct,
        },
      };
    }
    $("sec-pw").value = "";
    $("sec-code-value").textContent = secPending.code;
    $("sec-code-saved").checked = false;
    $("sec-code-continue").disabled = true;
    $("sec-code-continue").textContent = secAction === "rotate" ? "Start rotation" : "Save new code";
    $("sec-code-copy").textContent = "Copy";
    $("sec-code-error").textContent = "";
    secView("sec-code");
  } catch (err) {
    $("sec-error").textContent = err.message;
  } finally {
    setBusy($("sec-go"), false);
  }
}

async function onSecCodeContinue() {
  if (!secPending) return;
  const p = secPending;
  setBusy($("sec-code-continue"), true, "Saving…");
  try {
    if (secAction === "recovery") {
      await api("/vault/recovery", { method: "PUT", ...jsonBody(p.body) });
      secPending = null;
      $("sec-code-value").textContent = "";
      showSecDone("New recovery code saved. The old code no longer works, and other devices were logged out.");
      return;
    }
    const started = await (await api("/vault/rotate/start", { method: "POST", ...jsonBody(p.body) })).json();
    secPending = null;
    $("sec-code-value").textContent = "";
    keyRing[started.pending_epoch] = p.nextKey;
    pendingEpoch = started.pending_epoch;
    vaultKey = p.nextKey;
    vaultParams.rc_salt = p.body.pending_rc_salt;
    await rotateWithProgress();
  } catch (err) {
    $("sec-code-error").textContent = err.message;
  } finally {
    setBusy($("sec-code-continue"), false);
    $("sec-code-continue").disabled = !$("sec-code-saved").checked;
  }
}

function showSecDone(text, error = "") {
  $("sec-done-text").textContent = text;
  $("sec-done-error").textContent = error;
  secView("sec-done");
}

async function rotateWithProgress() {
  if (!$("dlg-security").open) $("dlg-security").showModal();
  secView("sec-progress");
  $("sec-progress-bar").value = 0;
  try {
    await runRotation((text, fraction) => {
      $("sec-progress-text").textContent = text;
      if (fraction != null) $("sec-progress-bar").value = Math.round(fraction * 100);
    });
    showSecDone("All keys rotated. Everything is now encrypted with a new key, your new recovery code is active, and every other device was logged out and forgotten.");
  } catch (err) {
    showSecDone("The key rotation was interrupted. Your data is safe. Press “Finish now” on the main screen to continue.", err.message);
  }
  $("rotation-alert").hidden = !pendingEpoch;
}

// Re-encrypts every item still using an older key, then retires that key.
// Safe to run again after an interruption: finished items are skipped.
async function runRotation(report) {
  const target = pendingEpoch;
  const newKey = keyRing[target];
  if (!target || !newKey) throw new Error("No key rotation in progress.");
  report("Checking your items…", 0);
  await loadFiles();
  await loadPasswords();
  const todoFiles = files.filter((f) => f.key_epoch !== target);
  const todoPw = passwords.filter((p) => p.key_epoch !== target);
  const broken = todoFiles.filter((f) => f.meta.broken).length + todoPw.filter((p) => p.entry.broken).length;
  if (broken) throw new Error(`${broken} item(s) can't be decrypted. Delete them, then press “Finish now”.`);
  const total = todoFiles.length + todoPw.length;
  let done = 0;
  const tick = (label) => report(`Re-encrypting ${label} (${done + 1} of ${total})…`, total ? done / total : 1);

  for (const f of todoFiles) {
    tick(`“${f.meta.title}”`);
    lastActivity = Date.now();
    const data = await fetchDecrypted(f);
    const { iv, ct } = await encryptBytes(newKey, data, `file:${f.id}`);
    const m = await encryptJson(newKey, f.meta, `meta:${f.id}`);
    await api(`/files/${f.id}/rekey`, {
      method: "PUT",
      headers: { "X-Meta-Iv": m.iv, "X-Meta-Ct": m.ct, "X-File-Iv": iv, "X-Key-Epoch": String(target) },
      body: new Blob([ct]),
    });
    Object.assign(f, { key_epoch: target, file_iv: iv, meta_iv: m.iv, meta_ct: m.ct });
    done++;
  }
  for (const p of todoPw) {
    tick(`password “${p.entry.name}”`);
    lastActivity = Date.now();
    const c = await encryptJson(newKey, p.entry, `pw:${p.id}`);
    await api(`/passwords/${p.id}`, { method: "PUT", ...jsonBody({ iv: c.iv, ct: c.ct, key_epoch: target }) });
    p.key_epoch = target;
    done++;
  }
  report("Retiring the old key…", 1);
  await api("/vault/rotate/finish", { method: "POST" });
  setKeys({ [target]: newKey }, target);
  await refreshParams();
}

async function onForgetDevices() {
  setBusy($("sec-forget"), true, "Working…");
  try {
    await api("/devices/forget-others", { method: "POST" });
    showSecDone("Other devices were logged out and forgotten. They'll need your master password again.");
  } catch (err) {
    showSecDone("", err.message);
  } finally {
    setBusy($("sec-forget"), false);
  }
}

function recoveryCodeFile(code) {
  return `Doc Vault recovery code\nSite: ${location.origin}\nCreated: ${new Date().toLocaleString()}\n\n${code}\n\nThis code ALONE can unlock your vault and read everything in it.\nTreat it like the key to your house: keep it on paper or offline, never in email, chat, photos or cloud notes.\nIf someone may have seen it, open Security in Doc Vault and create a new recovery code (or rotate all keys if they may have got in).\n`;
}

function downloadText(text, filename) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = el("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function copyCode(code, buttonId) {
  try {
    await navigator.clipboard.writeText(code);
    $(buttonId).textContent = "Copied ✓";
  } catch {
    $(buttonId).textContent = "Copy failed — select it manually";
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
  $("btn-copy-code").addEventListener("click", () => copyCode($("recovery-code").textContent, "btn-copy-code"));
  $("btn-download-code").addEventListener("click", () => downloadText(recoveryCodeFile($("recovery-code").textContent), "doc-vault-recovery-code.txt"));

  $("btn-lock").addEventListener("click", () => lock());
  const openChangePassword = () => {
    $("form-password").reset();
    resetMeter("meter-change");
    $("pw-error").textContent = "";
    $("dlg-password").showModal();
    loadZxcvbn().catch(() => {});
  };
  $("btn-change-pw").addEventListener("click", openSecurity);
  $("btn-security-change").addEventListener("click", openChangePassword);

  // Security dialog
  $("btn-sec-close").addEventListener("click", () => $("dlg-security").close());
  $("dlg-security").addEventListener("close", () => {
    secPending = null;
    $("sec-code-value").textContent = "";
    $("sec-pw").value = "";
  });
  $("dlg-security").addEventListener("cancel", (e) => {
    if (!$("sec-progress").hidden) e.preventDefault(); // don't close mid-rotation
  });
  $("sec-change-pw").addEventListener("click", () => {
    if (busyRotation()) return;
    $("dlg-security").close();
    openChangePassword();
  });
  $("sec-new-rc").addEventListener("click", () => askPassword("recovery"));
  $("sec-rotate").addEventListener("click", () => askPassword("rotate"));
  $("sec-forget").addEventListener("click", onForgetDevices);
  $("sec-back").addEventListener("click", () => secView("sec-menu"));
  $("sec-confirm").addEventListener("submit", onSecConfirm);
  $("sec-code-saved").addEventListener("change", (e) => ($("sec-code-continue").disabled = !e.target.checked));
  $("sec-code-continue").addEventListener("click", onSecCodeContinue);
  $("sec-code-cancel").addEventListener("click", () => {
    secPending = null;
    $("sec-code-value").textContent = "";
    secView("sec-menu");
  });
  $("sec-code-copy").addEventListener("click", () => copyCode($("sec-code-value").textContent, "sec-code-copy"));
  $("sec-code-download").addEventListener("click", () => downloadText(recoveryCodeFile($("sec-code-value").textContent), "doc-vault-recovery-code.txt"));
  $("sec-done-ok").addEventListener("click", () => $("dlg-security").close());
  $("btn-rotation-resume").addEventListener("click", () => rotateWithProgress());
  $("btn-pw-cancel").addEventListener("click", () => $("dlg-password").close());
  $("btn-edit-cancel").addEventListener("click", () => $("dlg-edit").close());
  $("btn-preview-close").addEventListener("click", closePreview);
  $("dlg-preview").addEventListener("close", closePreview);
  $("btn-preview-download").addEventListener("click", () => previewState && downloadFile(previewState.file, previewState.data));

  $("tab-docs").addEventListener("click", () => selectTab("docs"));
  $("tab-pass").addEventListener("click", () => selectTab("pass"));
  $("btn-add-pass").addEventListener("click", () => openPassDialog(null));
  $("btn-pass-cancel").addEventListener("click", () => $("dlg-pass").close());
  $("form-pass").addEventListener("submit", onPassSave);
  $("pw-search").addEventListener("input", renderPasswords);
  $("btn-pass-toggle").addEventListener("click", () => {
    const input = $("pass-secret");
    input.type = input.type === "password" ? "text" : "password";
    $("btn-pass-toggle").textContent = input.type === "password" ? "Show" : "Hide";
  });
  $("btn-pass-generate").addEventListener("click", () => {
    const input = $("pass-secret");
    if (input.value && !window.confirm("Replace the current password with a new random one?")) return;
    input.value = generatePassword();
    input.type = "text";
    $("btn-pass-toggle").textContent = "Hide";
  });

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
    if (vaultKey && Date.now() - lastActivity > AUTO_LOCK_MS) lock("Locked after 10 minutes without activity.");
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
