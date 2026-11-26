// Doc Vault — Cloudflare Worker
//
// The Worker only ever handles ENCRYPTED data: files, passwords and their
// details are encrypted in the browser before upload.
//
// Login (vault version 2):
//   * In the browser, the master password (or recovery code) is stretched with
//     PBKDF2 and split with HKDF into an ENCRYPTION key and a LOGIN key.
//   * The server stores only a hash of the login key. Logging in returns a
//     random 12-hour session token plus the locked vault key.
//   * Changing the password ends every other session.
//
// Rate limiting (every attempt is counted in ONE SQL statement before the
// password is checked, so parallel requests can't slip through):
//   * Trusted devices (HttpOnly cookie, set after a successful login) have
//     their own counter, so strangers' guesses can never lock them out.
//   * Unknown devices: per-IP counter plus a global hourly cap.
//
// Key rotation: a new vault key ("epoch") is created, every item is
// re-encrypted, then the old key and old recovery code are retired.
//
// Optional secrets:
//   * SERVER_KEY: seals the password-locked vault key and the password login
//     hash at rest, so a copy of the database alone can't be used to guess
//     the password offline. (Recovery-code fields are left unsealed on
//     purpose: the code is 160 random bits, and it stays usable if
//     SERVER_KEY is ever lost or changed.)
//   * SETUP_CODE: required to create the vault the first time.
//   * TEAM_DOMAIN + POLICY_AUD: also require a Cloudflare Access login.

const MAX_UPLOAD_BYTES = 24 * 1024 * 1024 + 1024; // 24 MB file + encryption overhead (KV max value is 25 MiB)
const STORAGE_LIMIT_BYTES = 900 * 1024 ** 2; // stay under Workers KV's 1 GB free tier
const MAX_JSON_BYTES = 64 * 1024;
const ID_RE = /^[0-9a-f]{32}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const DEVICE_RE = /^[0-9a-f]{64}$/;
const SESSION_MS = 12 * 60 * 60 * 1000;
const DEVICE_MAX_AGE_S = 365 * 24 * 60 * 60;
const MAX_DEVICES = 50;

// Rate limiting
const FREE_ATTEMPTS = 5; // attempts before delays start (per device or per IP)
const MAX_LOCK_MS = 24 * 60 * 60 * 1000;
const IP_RESET_MS = 24 * 60 * 60 * 1000; // an IP's counter restarts after a quiet day
const GLOBAL_LIMIT = 50; // attempts from unknown devices per window...
const GLOBAL_WINDOW_MS = 60 * 60 * 1000;
const GLOBAL_LOCK_MS = 15 * 60 * 1000; // ...then unknown devices wait this long
// Delay after the Nth attempt (N >= FREE_ATTEMPTS): 1 min, 2, 4 ... max 24 h.
const DELAY_SQL = (count) => `MIN(60000 * (1 << MIN((${count}) - ${FREE_ATTEMPTS}, 20)), ${MAX_LOCK_MS})`;

// Which migration creates which table/column, for friendly error messages.
const MIGRATION_FOR = {
  passwords: "0002_passwords.sql",
  sessions: "0003_login.sql",
  login_failures: "0003_login.sql",
  pw_auth_hash: "0003_login.sql",
  rc_auth_hash: "0003_login.sql",
  devices: "0004_rotation_devices.sql",
  key_epoch: "0004_rotation_devices.sql",
  pending_epoch: "0004_rotation_devices.sql",
};

class ServerKeyError extends Error {}

export default {
  async fetch(request, env) {
    let res;
    try {
      const url = new URL(request.url);
      const auth = await authenticate(request, env, url);
      if (!auth.ok) {
        res = url.pathname.startsWith("/api/")
          ? json({ error: auth.error }, auth.status)
          : new Response(`Access denied: ${auth.error}`, {
              status: auth.status,
              headers: { "Content-Type": "text/plain; charset=utf-8" },
            });
      } else if (url.pathname.startsWith("/api/")) {
        res = await handleApi(request, env, url);
      } else {
        res = await env.ASSETS.fetch(request);
      }
    } catch (err) {
      res = errorResponse(err);
    }
    return withSecurityHeaders(res);
  },
};

function errorResponse(err) {
  if (err instanceof ServerKeyError) {
    return json({
      error: "server_key",
      message: "The server key (SERVER_KEY) is missing or was changed, so your password can't be checked. Use “Forgot your password?” with your recovery code to set a new password.",
    }, 503);
  }
  const message = String((err && err.message) || err);
  const missing = /no such (?:table|column): (\w+)/.exec(message);
  if (missing && MIGRATION_FOR[missing[1]]) {
    return json({ error: `The database needs a one-time update: run migrations/${MIGRATION_FOR[missing[1]]} in the D1 console.` }, 503);
  }
  console.error(err);
  return json({ error: "Internal error" }, 500);
}

// ---------------------------------------------------------------- API

async function handleApi(request, env, url) {
  // Custom header blocks cross-site requests (browsers would need a CORS
  // preflight, which this Worker never approves).
  if (request.headers.get("X-Vault-Client") !== "1") {
    return json({ error: "Bad request" }, 400);
  }

  const parts = url.pathname.split("/").filter(Boolean); // ["api", ...]
  const route = parts.slice(1).join("/");
  const method = request.method;
  const ctx = { request, env, url };

  // ---- Public endpoints
  if (route === "vault" && method === "GET") return getVault(env);
  if (route === "vault" && method === "POST") return createVault(ctx);
  if (route === "login" && method === "POST") return login(ctx);
  if (route === "vault/upgrade" && method === "POST") return upgradeVault(ctx);

  // ---- Everything below needs a valid session
  const session = await getSession(request, env);
  if (!session) return json({ error: "session_expired" }, 401);
  ctx.session = session;

  if (route === "logout" && method === "POST") return logout(ctx);
  if (route === "vault/password" && method === "PUT") return changePassword(ctx);
  if (route === "vault/recovery" && method === "PUT") return newRecoveryCode(ctx);
  if (route === "vault/rotate/start" && method === "POST") return rotateStart(ctx);
  if (route === "vault/rotate/finish" && method === "POST") return rotateFinish(ctx);
  if (route === "devices/forget-others" && method === "POST") return forgetOtherDevices(ctx);

  if (parts[1] === "passwords") {
    if (parts.length === 2) {
      if (method === "GET") return listPasswords(env);
      return methodNotAllowed();
    }
    if (parts.length === 3) {
      const id = parts[2];
      if (!ID_RE.test(id)) return json({ error: "Invalid id" }, 400);
      if (method === "PUT") return savePassword(request, env, id);
      if (method === "DELETE") return deletePassword(env, id);
      return methodNotAllowed();
    }
  }

  if (parts[1] === "files") {
    if (parts.length === 2) {
      if (method === "GET") return listFiles(env);
      return methodNotAllowed();
    }
    const id = parts[2];
    if (!ID_RE.test(id)) return json({ error: "Invalid id" }, 400);
    if (parts.length === 3) {
      if (method === "PUT") return uploadFile(request, env, id);
      if (method === "PATCH") return updateFileMeta(request, env, id);
      if (method === "DELETE") return deleteFile(env, id);
      return methodNotAllowed();
    }
    if (parts.length === 4 && parts[3] === "content") {
      if (method === "GET") return downloadFile(env, id);
      return methodNotAllowed();
    }
    if (parts.length === 4 && parts[3] === "rekey") {
      if (method === "PUT") return rekeyFile(request, env, id);
      return methodNotAllowed();
    }
  }

  return json({ error: "Not found" }, 404);
}

// ---------------------------------------------------------------- Vault & login

async function getVaultRow(env) {
  const row = await env.DB.prepare("SELECT * FROM vault WHERE id = 1").first();
  if (row && !("pw_auth_hash" in row)) throw new Error("no such column: pw_auth_hash");
  if (row && !("key_epoch" in row)) throw new Error("no such column: key_epoch");
  return row;
}

// Public: only what the browser needs to derive keys. No locked key, no hashes.
async function getVault(env) {
  const row = await getVaultRow(env);
  if (!row) return json({ error: "not_initialized", setup_code_required: Boolean(env.SETUP_CODE) }, 404);
  if (row.version === 1) {
    // Old format, waiting to be upgraded on the next unlock. These fields were
    // already public in version 1; they disappear once the vault is upgraded.
    return json({
      version: 1,
      kdf_iterations: row.kdf_iterations,
      pw_salt: row.pw_salt, pw_iv: row.pw_iv, pw_wrapped: row.pw_wrapped,
      rc_salt: row.rc_salt, rc_iv: row.rc_iv, rc_wrapped: row.rc_wrapped,
      auth_iv: row.auth_iv, auth_ct: row.auth_ct,
    });
  }
  return json({
    version: row.version,
    kdf_iterations: row.kdf_iterations,
    pw_salt: row.pw_salt,
    // During an unfinished key rotation the NEW recovery code has its own salt.
    rc_salt: row.pending_epoch ? row.pending_rc_salt : row.rc_salt,
    old_rc_salt: row.pending_epoch ? row.rc_salt : undefined,
  });
}

const isHash = (v) => typeof v === "string" && HASH_RE.test(v);
const isProof = (p) => p && ["password", "recovery"].includes(p.method) && isB64(p.auth, 64);

function validV2Fields(body, { withRecovery }) {
  const keys = ["pw_salt", "pw_iv", "pw_wrapped"].concat(withRecovery ? ["rc_salt", "rc_iv", "rc_wrapped"] : []);
  const hashes = ["pw_auth_hash"].concat(withRecovery ? ["rc_auth_hash"] : []);
  return validIterations(body.kdf_iterations) && keys.every((f) => isB64(body[f], 512)) && hashes.every((f) => isHash(body[f]));
}

async function createVault(ctx) {
  const { request, env } = ctx;
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON" }, 400);

  if (env.SETUP_CODE) {
    const attempt = await takeAttempt(ctx);
    if (!attempt.ok) return tooManyAttempts(attempt.waitMs);
    if (typeof body.setup_code !== "string" || !(await safeEqualStrings(body.setup_code.trim(), String(env.SETUP_CODE).trim()))) {
      return json({ error: "Wrong setup code." }, 403);
    }
    await attemptSucceeded(env, attempt);
  }

  if (body.version !== 2 || !validV2Fields(body, { withRecovery: true })) {
    return json({ error: "Invalid vault data" }, 400);
  }
  const now = Date.now();
  const result = await env.DB.prepare(
    `INSERT INTO vault (id, version, kdf_iterations, pw_salt, pw_iv, pw_wrapped, rc_salt, rc_iv, rc_wrapped,
                        auth_iv, auth_ct, auth_hash, pw_auth_hash, rc_auth_hash, created_at, updated_at)
     VALUES (1, 2, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`
  )
    .bind(
      body.kdf_iterations,
      body.pw_salt, body.pw_iv, await sealWrapped(env, body.pw_wrapped),
      body.rc_salt, body.rc_iv, body.rc_wrapped,
      await sealHash(env, body.pw_auth_hash), body.rc_auth_hash,
      now, now
    )
    .run();
  if (!result.meta.changes) return json({ error: "Vault already exists" }, 409);
  return loggedIn(ctx, { epoch: 1 }, 201);
}

// POST /api/login { method: "password" | "recovery", auth: base64 login key }
async function login(ctx) {
  const { request, env } = ctx;
  const body = await readJson(request);
  if (!isProof(body)) return json({ error: "Invalid request" }, 400);
  const row = await getVaultRow(env);
  if (!row) return json({ error: "not_initialized" }, 404);
  if (row.version !== 2) return json({ error: "upgrade_required" }, 409);

  const attempt = await takeAttempt(ctx);
  if (!attempt.ok) return tooManyAttempts(attempt.waitMs);

  if (body.method === "password") {
    const wrapped = await openWrapped(env, row.pw_wrapped); // throws ServerKeyError if sealed with another key
    if (!(await checkPwAuth(env, body.auth, row.pw_auth_hash))) {
      return json({ error: "Wrong password." }, 401);
    }
    await attemptSucceeded(env, attempt);
    await resealIfNeeded(env, row);
    const extra = { epoch: row.key_epoch, iv: row.pw_iv, wrapped, pending: null };
    if (row.pending_epoch) {
      extra.pending = { epoch: row.pending_epoch, iv: row.pending_pw_iv, wrapped: await openWrapped(env, row.pending_pw_wrapped) };
    }
    return loggedIn(ctx, extra);
  }

  // Recovery code
  if (row.pending_epoch) {
    if (await authMatches(body.auth, row.pending_rc_auth_hash)) {
      await attemptSucceeded(env, attempt);
      // NEW code during an unfinished rotation: new key, plus the old key
      // (encrypted with the new one) so the rotation can be completed.
      return loggedIn(ctx, {
        epoch: row.pending_epoch, iv: row.pending_rc_iv, wrapped: row.pending_rc_wrapped, pending: null,
        old: { epoch: row.key_epoch, iv: row.pending_old_iv, ct: row.pending_old_ct },
      });
    }
    if (await authMatches(body.auth, row.rc_auth_hash)) {
      await attemptSucceeded(env, attempt);
      return json({ error: "A key rotation is in progress, so this old recovery code no longer works. Use the NEW recovery code that was shown when the rotation started." }, 409);
    }
    return json({ error: "That recovery code is not correct." }, 401);
  }
  if (!(await authMatches(body.auth, row.rc_auth_hash))) {
    return json({ error: "That recovery code is not correct." }, 401);
  }
  await attemptSucceeded(env, attempt);
  return loggedIn(ctx, { epoch: row.key_epoch, iv: row.rc_iv, wrapped: row.rc_wrapped, pending: null });
}

async function logout({ env, session }) {
  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(session.tokenHash).run();
  return json({ ok: true });
}

// Verifies { proof: { method, auth } } for a sensitive change (rate-limited).
// Returns null if OK, otherwise the error response.
async function verifyProof(ctx, row, proof, { allowRecovery }) {
  if (!isProof(proof) || (!allowRecovery && proof.method !== "password")) return json({ error: "Invalid request" }, 400);
  const attempt = await takeAttempt(ctx);
  if (!attempt.ok) return tooManyAttempts(attempt.waitMs);
  const ok = proof.method === "password"
    ? (await openWrapped(ctx.env, row.pw_wrapped), await checkPwAuth(ctx.env, proof.auth, row.pw_auth_hash))
    : await authMatches(proof.auth, row.rc_auth_hash);
  if (!ok) return json({ error: proof.method === "password" ? "Current password is wrong." : "That recovery code is not correct." }, 401);
  await attemptSucceeded(ctx.env, attempt);
  return null;
}

const ROTATION_BUSY = () => json({ error: "rotation_in_progress", message: "Finish the key rotation first." }, 409);

// PUT /api/vault/password — fresh proof of the current password or recovery
// code. Same vault key, new password lock. Ends every other session.
async function changePassword(ctx) {
  const { request, env, session } = ctx;
  const body = await readJson(request);
  if (!body || !validV2Fields(body, { withRecovery: false })) return json({ error: "Invalid request" }, 400);
  const row = await getVaultRow(env);
  if (!row || row.version !== 2) return json({ error: "Invalid request" }, 400);
  if (row.pending_epoch) return ROTATION_BUSY();
  const denied = await verifyProof(ctx, row, body.proof, { allowRecovery: true });
  if (denied) return denied;

  await env.DB.batch([
    env.DB.prepare(
      "UPDATE vault SET kdf_iterations = ?, pw_salt = ?, pw_iv = ?, pw_wrapped = ?, pw_auth_hash = ?, updated_at = ? WHERE id = 1"
    ).bind(body.kdf_iterations, body.pw_salt, body.pw_iv, await sealWrapped(env, body.pw_wrapped), await sealHash(env, body.pw_auth_hash), Date.now()),
    env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.tokenHash),
  ]);
  return json({ ok: true });
}

// PUT /api/vault/recovery — replaces the recovery code (password proof only).
// The old code stops working immediately. Ends every other session.
async function newRecoveryCode(ctx) {
  const { request, env, session } = ctx;
  const body = await readJson(request);
  if (!body || !["rc_salt", "rc_iv", "rc_wrapped"].every((f) => isB64(body[f], 512)) || !isHash(body.rc_auth_hash)) {
    return json({ error: "Invalid request" }, 400);
  }
  const row = await getVaultRow(env);
  if (!row || row.version !== 2) return json({ error: "Invalid request" }, 400);
  if (row.pending_epoch) return ROTATION_BUSY();
  const denied = await verifyProof(ctx, row, body.proof, { allowRecovery: false });
  if (denied) return denied;

  await env.DB.batch([
    env.DB.prepare("UPDATE vault SET rc_salt = ?, rc_iv = ?, rc_wrapped = ?, rc_auth_hash = ?, updated_at = ? WHERE id = 1")
      .bind(body.rc_salt, body.rc_iv, body.rc_wrapped, body.rc_auth_hash, Date.now()),
    env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.tokenHash),
  ]);
  return json({ ok: true });
}

// POST /api/vault/rotate/start — stores the new vault key (locked with the
// password and with a NEW recovery code). Items are then re-encrypted with
// PUT .../rekey, and POST /api/vault/rotate/finish retires the old key.
async function rotateStart(ctx) {
  const { request, env, session } = ctx;
  const body = await readJson(request);
  const b64Fields = ["pending_pw_iv", "pending_pw_wrapped", "pending_rc_salt", "pending_rc_iv", "pending_rc_wrapped", "pending_old_iv", "pending_old_ct"];
  if (!body || !b64Fields.every((f) => isB64(body[f], 512)) || !isHash(body.pending_rc_auth_hash)) {
    return json({ error: "Invalid request" }, 400);
  }
  const row = await getVaultRow(env);
  if (!row || row.version !== 2) return json({ error: "Invalid request" }, 400);
  if (row.pending_epoch) return ROTATION_BUSY();
  const denied = await verifyProof(ctx, row, body.proof, { allowRecovery: false });
  if (denied) return denied;

  const pending = row.key_epoch + 1;
  const device = await currentDevice(request, env);
  const result = await env.DB.batch([
    env.DB.prepare(
      `UPDATE vault SET pending_epoch = ?, pending_pw_iv = ?, pending_pw_wrapped = ?,
         pending_rc_salt = ?, pending_rc_iv = ?, pending_rc_wrapped = ?, pending_rc_auth_hash = ?,
         pending_old_iv = ?, pending_old_ct = ?, updated_at = ?
       WHERE id = 1 AND pending_epoch IS NULL AND key_epoch = ?`
    ).bind(
      pending, body.pending_pw_iv, await sealWrapped(env, body.pending_pw_wrapped),
      body.pending_rc_salt, body.pending_rc_iv, body.pending_rc_wrapped, body.pending_rc_auth_hash,
      body.pending_old_iv, body.pending_old_ct, Date.now(), row.key_epoch
    ),
    // Assume the worst: end every other session and forget every other device now.
    env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.tokenHash),
    env.DB.prepare("DELETE FROM devices WHERE token_hash != ?").bind(device ? device.tokenHash : ""),
  ]);
  if (!result[0].meta.changes) return ROTATION_BUSY();
  return json({ ok: true, epoch: row.key_epoch, pending_epoch: pending });
}

async function rotateFinish({ env, request, session }) {
  const row = await getVaultRow(env);
  if (!row || !row.pending_epoch) return json({ error: "No key rotation in progress" }, 409);
  const p = row.pending_epoch;
  const left = await env.DB.prepare(
    "SELECT (SELECT COUNT(*) FROM files WHERE key_epoch != ?1) + (SELECT COUNT(*) FROM passwords WHERE key_epoch != ?1) AS n"
  ).bind(p).first();
  if (left.n > 0) return json({ error: `${left.n} item(s) still use the old key.`, remaining: left.n }, 409);

  const device = await currentDevice(request, env);
  const result = await env.DB.batch([
    env.DB.prepare(
      `UPDATE vault SET key_epoch = pending_epoch, pw_iv = pending_pw_iv, pw_wrapped = pending_pw_wrapped,
         rc_salt = pending_rc_salt, rc_iv = pending_rc_iv, rc_wrapped = pending_rc_wrapped, rc_auth_hash = pending_rc_auth_hash,
         pending_epoch = NULL, pending_pw_iv = NULL, pending_pw_wrapped = NULL,
         pending_rc_salt = NULL, pending_rc_iv = NULL, pending_rc_wrapped = NULL, pending_rc_auth_hash = NULL,
         pending_old_iv = NULL, pending_old_ct = NULL, updated_at = ?
       WHERE id = 1 AND pending_epoch = ?`
    ).bind(Date.now(), p),
    env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.tokenHash),
    env.DB.prepare("DELETE FROM devices WHERE token_hash != ?").bind(device ? device.tokenHash : ""),
  ]);
  if (!result[0].meta.changes) return json({ error: "No key rotation in progress" }, 409);
  return json({ ok: true, epoch: p });
}

async function forgetOtherDevices({ env, request, session }) {
  const device = await currentDevice(request, env);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM devices WHERE token_hash != ?").bind(device ? device.tokenHash : ""),
    env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.tokenHash),
  ]);
  return json({ ok: true });
}

// POST /api/vault/upgrade — converts a version-1 vault. Authorised by the old
// access token (which only the master password or recovery code can unlock).
// A NEW recovery code is part of the upgrade.
async function upgradeVault(ctx) {
  const { request, env } = ctx;
  const row = await getVaultRow(env);
  if (!row || row.version !== 1) return json({ error: "Nothing to upgrade" }, 409);

  const header = request.headers.get("Authorization") || "";
  const match = /^Bearer ([A-Za-z0-9+/]{43}=)$/.exec(header);
  if (!match || !row.auth_hash || !timingSafeEqual(await sha256Hex(match[1]), row.auth_hash)) {
    return json({ error: "Not authorized" }, 401);
  }
  const body = await readJson(request);
  if (!body || !validV2Fields(body, { withRecovery: true })) return json({ error: "Invalid vault data" }, 400);

  const result = await env.DB.prepare(
    `UPDATE vault SET version = 2, kdf_iterations = ?,
       pw_salt = ?, pw_iv = ?, pw_wrapped = ?, rc_salt = ?, rc_iv = ?, rc_wrapped = ?,
       pw_auth_hash = ?, rc_auth_hash = ?, auth_iv = '', auth_ct = '', auth_hash = '', updated_at = ?
     WHERE id = 1 AND version = 1`
  )
    .bind(
      body.kdf_iterations,
      body.pw_salt, body.pw_iv, await sealWrapped(env, body.pw_wrapped),
      body.rc_salt, body.rc_iv, body.rc_wrapped,
      await sealHash(env, body.pw_auth_hash), body.rc_auth_hash,
      Date.now()
    )
    .run();
  if (!result.meta.changes) return json({ error: "Nothing to upgrade" }, 409);
  return loggedIn(ctx, { epoch: row.key_epoch || 1 });
}

// ---------------------------------------------------------------- Sessions & devices

// Builds a "you are logged in" response: new session, and a trusted-device
// cookie if this device doesn't have one yet.
async function loggedIn({ request, env, url }, extra, status = 200) {
  const session = await newSession(env);
  const res = json({ ...session, ...extra }, status);
  const device = await currentDevice(request, env);
  if (!device) {
    const token = randomHex(32);
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO devices (token_hash, created_at, last_used_at, failures, locked_until) VALUES (?, ?, ?, 0, 0)").bind(await sha256Hex(token), now, now),
      env.DB.prepare(
        `DELETE FROM devices WHERE token_hash NOT IN (SELECT token_hash FROM devices ORDER BY last_used_at DESC LIMIT ${MAX_DEVICES})`
      ),
    ]);
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    res.headers.append(
      "Set-Cookie",
      `dv_device=${token}; Path=/api; Max-Age=${DEVICE_MAX_AGE_S}; HttpOnly; SameSite=Strict${local ? "" : "; Secure"}`
    );
  }
  return res;
}

async function newSession(env) {
  const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
    env.DB.prepare("INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)").bind(await sha256Hex(token), now, now + SESSION_MS),
  ]);
  return { token, expires_at: now + SESSION_MS };
}

async function getSession(request, env) {
  const header = request.headers.get("Authorization") || "";
  const match = /^Bearer ([A-Za-z0-9+/]{43}=)$/.exec(header);
  if (!match) return null;
  const tokenHash = await sha256Hex(match[1]);
  const row = await env.DB.prepare("SELECT expires_at FROM sessions WHERE token_hash = ?").bind(tokenHash).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { tokenHash };
}

async function currentDevice(request, env) {
  const token = getCookie(request, "dv_device");
  if (!token || !DEVICE_RE.test(token)) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare("SELECT 1 FROM devices WHERE token_hash = ?").bind(tokenHash).first();
  return row ? { tokenHash } : null;
}

async function authMatches(authB64, expectedHash) {
  if (!isHash(expectedHash)) return false;
  return timingSafeEqual(await sha256Hex(authB64), expectedHash);
}

// ---------------------------------------------------------------- Rate limiting

function clientIp(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

// Counts one attempt BEFORE the secret is checked, in a single statement that
// only succeeds while not locked, so parallel requests can't get extra tries.
// The Nth attempt (N >= FREE_ATTEMPTS) arms the next delay; a success clears it.
async function takeAttempt({ request, env }) {
  const now = Date.now();
  const device = await currentDevice(request, env);
  if (device) {
    const row = await env.DB.prepare(
      `UPDATE devices SET failures = failures + 1, last_used_at = ?1,
         locked_until = CASE WHEN failures + 1 >= ${FREE_ATTEMPTS} THEN ?1 + ${DELAY_SQL("failures + 1")} ELSE 0 END
       WHERE token_hash = ?2 AND locked_until <= ?1
       RETURNING failures`
    ).bind(now, device.tokenHash).first();
    if (row) return { ok: true, kind: "device", key: device.tokenHash };
    const lock = await env.DB.prepare("SELECT locked_until FROM devices WHERE token_hash = ?").bind(device.tokenHash).first();
    return { ok: false, waitMs: Math.max(1000, ((lock && lock.locked_until) || now) - now) };
  }

  // Unknown device: per IP...
  const ip = clientIp(request);
  const count = `CASE WHEN ?1 - updated_at > ${IP_RESET_MS} THEN 1 ELSE failures + 1 END`;
  const ipRow = await env.DB.prepare(
    `INSERT INTO login_failures (ip, failures, locked_until, updated_at) VALUES (?2, 1, 0, ?1)
     ON CONFLICT(ip) DO UPDATE SET
       failures = ${count},
       locked_until = CASE WHEN ${count} >= ${FREE_ATTEMPTS} THEN ?1 + ${DELAY_SQL(count)} ELSE 0 END,
       updated_at = ?1
     WHERE login_failures.locked_until <= ?1
     RETURNING failures`
  ).bind(now, ip).first();
  if (!ipRow) return { ok: false, waitMs: await lockedFor(env, ip, now) };

  // ...and a global cap for all unknown devices together.
  const gCount = `CASE WHEN ?1 - updated_at > ${GLOBAL_WINDOW_MS} THEN 1 ELSE failures + 1 END`;
  const gRow = await env.DB.prepare(
    `INSERT INTO login_failures (ip, failures, locked_until, updated_at) VALUES ('*', 1, 0, ?1)
     ON CONFLICT(ip) DO UPDATE SET
       failures = ${gCount},
       locked_until = CASE WHEN ${gCount} >= ${GLOBAL_LIMIT} THEN ?1 + ${GLOBAL_LOCK_MS} ELSE 0 END,
       updated_at = CASE WHEN ?1 - updated_at > ${GLOBAL_WINDOW_MS} THEN ?1 ELSE updated_at END
     WHERE login_failures.locked_until <= ?1
     RETURNING failures`
  ).bind(now).first();
  if (!gRow) return { ok: false, waitMs: await lockedFor(env, "*", now) };
  return { ok: true, kind: "ip", key: ip };
}

async function lockedFor(env, key, now) {
  const row = await env.DB.prepare("SELECT locked_until FROM login_failures WHERE ip = ?").bind(key).first();
  return Math.max(1000, ((row && row.locked_until) || now) - now);
}

async function attemptSucceeded(env, attempt) {
  if (attempt.kind === "device") {
    await env.DB.prepare("UPDATE devices SET failures = 0, locked_until = 0, last_used_at = ? WHERE token_hash = ?").bind(Date.now(), attempt.key).run();
  } else {
    await env.DB.prepare("DELETE FROM login_failures WHERE ip = ?").bind(attempt.key).run();
  }
}

function tooManyAttempts(ms) {
  const minutes = Math.ceil(ms / 60_000);
  return new Response(
    JSON.stringify({ error: `Too many attempts. Try again in ${minutes} minute${minutes === 1 ? "" : "s"}.` }),
    { status: 429, headers: { "Content-Type": "application/json; charset=utf-8", "Retry-After": String(Math.ceil(ms / 1000)) } }
  );
}

// ---------------------------------------------------------------- Server key (optional)

let serverKeyCache = { secret: null, keys: null };

async function serverKeys(env) {
  const secret = env.SERVER_KEY ? String(env.SERVER_KEY) : "";
  if (!secret) return null;
  if (serverKeyCache.secret === secret) return serverKeyCache.keys;
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), "HKDF", false, ["deriveKey"]);
  const params = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("doc-vault-server"), info: new TextEncoder().encode(info) });
  const keys = {
    seal: await crypto.subtle.deriveKey(params("seal"), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
    mac: await crypto.subtle.deriveKey(params("mac"), base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]),
  };
  serverKeyCache = { secret, keys };
  return keys;
}

async function sealWrapped(env, b64) {
  const keys = await serverKeys(env);
  if (!keys || b64 == null) return b64;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, keys.seal, new TextEncoder().encode(b64)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return "s1:" + btoa(String.fromCharCode(...out));
}

async function openWrapped(env, stored) {
  if (stored == null || !stored.startsWith("s1:")) return stored;
  const keys = await serverKeys(env);
  if (!keys) throw new ServerKeyError();
  const raw = Uint8Array.from(atob(stored.slice(3)), (c) => c.charCodeAt(0));
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12) }, keys.seal, raw.subarray(12));
    return new TextDecoder().decode(pt);
  } catch {
    throw new ServerKeyError();
  }
}

async function macHex(keys, text) {
  const sig = await crypto.subtle.sign("HMAC", keys.mac, new TextEncoder().encode(text));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sealHash(env, hex) {
  const keys = await serverKeys(env);
  return keys ? "h1:" + (await macHex(keys, hex)) : hex;
}

async function checkPwAuth(env, authB64, stored) {
  const sha = await sha256Hex(authB64);
  if (typeof stored === "string" && stored.startsWith("h1:")) {
    const keys = await serverKeys(env);
    if (!keys) throw new ServerKeyError();
    return timingSafeEqual("h1:" + (await macHex(keys, sha)), stored);
  }
  return isHash(stored) && timingSafeEqual(sha, stored);
}

// After SERVER_KEY is first set, seal existing password fields on the next login.
async function resealIfNeeded(env, row) {
  if (!(await serverKeys(env))) return;
  const sets = [], vals = [];
  if (row.pw_wrapped && !row.pw_wrapped.startsWith("s1:")) { sets.push("pw_wrapped = ?"); vals.push(await sealWrapped(env, row.pw_wrapped)); }
  if (isHash(row.pw_auth_hash)) { sets.push("pw_auth_hash = ?"); vals.push(await sealHash(env, row.pw_auth_hash)); }
  if (row.pending_pw_wrapped && !row.pending_pw_wrapped.startsWith("s1:")) { sets.push("pending_pw_wrapped = ?"); vals.push(await sealWrapped(env, row.pending_pw_wrapped)); }
  if (!sets.length) return;
  await env.DB.prepare(`UPDATE vault SET ${sets.join(", ")} WHERE id = 1`).bind(...vals).run();
}

// ---------------------------------------------------------------- Files

// Each key epoch writes to its own KV key, so a re-encrypted file never
// collides with a stale cached copy of the old one.
function objectKey(id, epoch) {
  return epoch > 1 ? `files/${id}/e${epoch}` : `files/${id}`;
}

async function writableEpochs(env) {
  const row = await env.DB.prepare("SELECT key_epoch, pending_epoch FROM vault WHERE id = 1").first();
  return row ? [row.key_epoch, row.pending_epoch].filter(Boolean) : [];
}

function parseEpoch(value, allowed, fallback) {
  if (value == null || value === "") return fallback;
  const n = Number(value);
  return Number.isInteger(n) && allowed.includes(n) ? n : null;
}

async function listFiles(env) {
  const { results } = await env.DB.prepare(
    "SELECT id, meta_iv, meta_ct, file_iv, size, key_epoch, created_at, updated_at FROM files ORDER BY created_at DESC"
  ).all();
  return json({ files: results, storage_limit: STORAGE_LIMIT_BYTES });
}

function readUploadHeaders(request) {
  const length = Number(request.headers.get("Content-Length"));
  if (!Number.isInteger(length) || length <= 16) return { error: json({ error: "Missing or invalid Content-Length" }, 411) };
  if (length > MAX_UPLOAD_BYTES) return { error: json({ error: "File is too large (max 24 MB)" }, 413) };
  const metaIv = request.headers.get("X-Meta-Iv");
  const metaCt = request.headers.get("X-Meta-Ct");
  const fileIv = request.headers.get("X-File-Iv");
  if (!isB64(metaIv, 64) || !isB64(metaCt, 8192) || !isB64(fileIv, 64)) {
    return { error: json({ error: "Invalid encryption headers" }, 400) };
  }
  return { length, metaIv, metaCt, fileIv };
}

async function uploadFile(request, env, id) {
  const h = readUploadHeaders(request);
  if (h.error) return h.error;
  const allowed = await writableEpochs(env);
  const epoch = parseEpoch(request.headers.get("X-Key-Epoch"), allowed, allowed[0]);
  if (!epoch) return json({ error: "Invalid key epoch" }, 400);

  const exists = await env.DB.prepare("SELECT 1 FROM files WHERE id = ?").bind(id).first();
  if (exists) return json({ error: "File already exists" }, 409);

  const { total } = await env.DB.prepare("SELECT COALESCE(SUM(size), 0) AS total FROM files").first();
  if (total + h.length > STORAGE_LIMIT_BYTES) {
    return json({ error: "Storage limit reached (900 MB). Delete some files first." }, 507);
  }

  const data = await request.arrayBuffer();
  if (data.byteLength !== h.length) return json({ error: "Upload incomplete" }, 400);
  const key = objectKey(id, epoch);
  await env.DOCS.put(key, data);

  const now = Date.now();
  try {
    await env.DB.prepare(
      "INSERT INTO files (id, meta_iv, meta_ct, file_iv, size, key_epoch, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(id, h.metaIv, h.metaCt, h.fileIv, h.length, epoch, now, now)
      .run();
  } catch (err) {
    await env.DOCS.delete(key);
    throw err;
  }
  return json({ id, size: h.length, key_epoch: epoch, created_at: now, updated_at: now }, 201);
}

// PUT /api/files/:id/rekey — replaces a file with its copy encrypted under the
// pending (new) key during a key rotation.
async function rekeyFile(request, env, id) {
  const h = readUploadHeaders(request);
  if (h.error) return h.error;
  const vault = await env.DB.prepare("SELECT pending_epoch FROM vault WHERE id = 1").first();
  if (!vault || !vault.pending_epoch) return json({ error: "No key rotation in progress" }, 409);
  if (Number(request.headers.get("X-Key-Epoch")) !== vault.pending_epoch) return json({ error: "Invalid key epoch" }, 400);
  const row = await env.DB.prepare("SELECT key_epoch FROM files WHERE id = ?").bind(id).first();
  if (!row) return json({ error: "Not found" }, 404);
  if (row.key_epoch === vault.pending_epoch) return json({ ok: true, key_epoch: row.key_epoch });

  const data = await request.arrayBuffer();
  if (data.byteLength !== h.length) return json({ error: "Upload incomplete" }, 400);
  await env.DOCS.put(objectKey(id, vault.pending_epoch), data);
  const now = Date.now();
  const result = await env.DB.prepare(
    "UPDATE files SET meta_iv = ?, meta_ct = ?, file_iv = ?, size = ?, key_epoch = ?, updated_at = ? WHERE id = ? AND key_epoch = ?"
  )
    .bind(h.metaIv, h.metaCt, h.fileIv, h.length, vault.pending_epoch, now, id, row.key_epoch)
    .run();
  if (result.meta.changes) await env.DOCS.delete(objectKey(id, row.key_epoch));
  return json({ ok: true, key_epoch: vault.pending_epoch, size: h.length, updated_at: now });
}

async function updateFileMeta(request, env, id) {
  const body = await readJson(request);
  if (!body || !isB64(body.meta_iv, 64) || !isB64(body.meta_ct, 8192)) {
    return json({ error: "Invalid data" }, 400);
  }
  const now = Date.now();
  const result = await env.DB.prepare("UPDATE files SET meta_iv = ?, meta_ct = ?, updated_at = ? WHERE id = ?")
    .bind(body.meta_iv, body.meta_ct, now, id)
    .run();
  if (!result.meta.changes) return json({ error: "Not found" }, 404);
  return json({ ok: true, updated_at: now });
}

async function deleteFile(env, id) {
  const row = await env.DB.prepare("SELECT key_epoch FROM files WHERE id = ?").bind(id).first();
  if (!row) return json({ error: "Not found" }, 404);
  await env.DOCS.delete(objectKey(id, row.key_epoch));
  await env.DB.prepare("DELETE FROM files WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function downloadFile(env, id) {
  const row = await env.DB.prepare("SELECT key_epoch FROM files WHERE id = ?").bind(id).first();
  if (!row) return json({ error: "Not found" }, 404);
  const data = await env.DOCS.get(objectKey(id, row.key_epoch), { type: "arrayBuffer" });
  if (!data) return json({ error: "Not found" }, 404);
  return new Response(data, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(data.byteLength),
    },
  });
}

// ---------------------------------------------------------------- Passwords

const MAX_PASSWORDS = 5000;

async function listPasswords(env) {
  const { results } = await env.DB.prepare(
    "SELECT id, iv, ct, key_epoch, created_at, updated_at FROM passwords ORDER BY created_at DESC"
  ).all();
  return json({ passwords: results });
}

// Creates or replaces one encrypted password entry (also used to re-encrypt
// entries with the new key during a rotation).
async function savePassword(request, env, id) {
  const body = await readJson(request);
  if (!body || !isB64(body.iv, 64) || !isB64(body.ct, 16384)) return json({ error: "Invalid data" }, 400);
  const allowed = await writableEpochs(env);
  const epoch = parseEpoch(body.key_epoch, allowed, allowed[0]);
  if (!epoch) return json({ error: "Invalid key epoch" }, 400);
  const exists = await env.DB.prepare("SELECT 1 FROM passwords WHERE id = ?").bind(id).first();
  if (!exists) {
    const { n } = await env.DB.prepare("SELECT COUNT(*) AS n FROM passwords").first();
    if (n >= MAX_PASSWORDS) return json({ error: `Limit of ${MAX_PASSWORDS} passwords reached.` }, 507);
  }
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO passwords (id, iv, ct, key_epoch, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET iv = excluded.iv, ct = excluded.ct, key_epoch = excluded.key_epoch, updated_at = excluded.updated_at`
  )
    .bind(id, body.iv, body.ct, epoch, now, now)
    .run();
  const row = await env.DB.prepare("SELECT created_at, updated_at, key_epoch FROM passwords WHERE id = ?").bind(id).first();
  return json({ ok: true, ...row });
}

async function deletePassword(env, id) {
  const result = await env.DB.prepare("DELETE FROM passwords WHERE id = ?").bind(id).run();
  if (!result.meta.changes) return json({ error: "Not found" }, 404);
  return json({ ok: true });
}

// ---------------------------------------------------------------- Optional Cloudflare Access

let jwksCache = { keys: [], fetchedAt: 0 };

// Only enforced when TEAM_DOMAIN and POLICY_AUD are set.
async function authenticate(request, env, url) {
  const team = String(env.TEAM_DOMAIN || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/+$/, "");
  const aud = String(env.POLICY_AUD || "").trim();
  if (!team && !aud) return { ok: true, email: null }; // Access not used
  if (!team || !aud) {
    return { ok: false, status: 503, error: "Cloudflare Access is half-configured: set both TEAM_DOMAIN and POLICY_AUD, or neither." };
  }

  // Local development only: .dev.vars sets DEV_BYPASS_AUTH, which is never
  // deployed, and it only applies to localhost.
  if (env.DEV_BYPASS_AUTH === "true" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")) {
    return { ok: true, email: "dev@localhost" };
  }

  const token = request.headers.get("Cf-Access-Jwt-Assertion") || getCookie(request, "CF_Authorization");
  if (!token) return { ok: false, status: 401, error: "Not signed in." };

  let payload;
  try {
    payload = await verifyAccessJwt(token, team, aud);
  } catch {
    return { ok: false, status: 401, error: "Login expired or invalid. Reload the page to sign in again." };
  }

  const owner = String(env.OWNER_EMAIL || "").trim().toLowerCase();
  const email = String(payload.email || "").toLowerCase();
  if (owner && email !== owner) return { ok: false, status: 403, error: "This account is not allowed." };

  return { ok: true, email };
}

async function verifyAccessJwt(token, team, aud) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed");
  const [h, p, s] = parts;
  const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(h)));
  if (header.alg !== "RS256" || !header.kid) throw new Error("bad header");

  const jwk = await findKey(team, header.kid);
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(s), new TextEncoder().encode(`${h}.${p}`));
  if (!valid) throw new Error("bad signature");

  const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(p)));
  const now = Math.floor(Date.now() / 1000);
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(aud)) throw new Error("bad audience");
  if (payload.iss !== `https://${team}`) throw new Error("bad issuer");
  if (typeof payload.exp !== "number" || payload.exp < now) throw new Error("expired");
  if (typeof payload.nbf === "number" && payload.nbf > now + 60) throw new Error("not yet valid");
  return payload;
}

async function findKey(team, kid) {
  const fresh = Date.now() - jwksCache.fetchedAt < 60 * 60 * 1000;
  let jwk = fresh && jwksCache.keys.find((k) => k.kid === kid);
  if (jwk) return jwk;
  const res = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error("could not fetch Access keys");
  const data = await res.json();
  jwksCache = { keys: data.keys || [], fetchedAt: Date.now() };
  jwk = jwksCache.keys.find((k) => k.kid === kid);
  if (!jwk) throw new Error("unknown key");
  return jwk;
}

// ---------------------------------------------------------------- Helpers

function validIterations(n) {
  return Number.isInteger(n) && n >= 100_000 && n <= 10_000_000;
}

function isB64(value, maxLength) {
  return typeof value === "string" && value.length > 0 && value.length <= maxLength && /^[A-Za-z0-9+/]+={0,2}$/.test(value);
}

function randomHex(bytes) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Compares secrets of any length without leaking where they differ.
async function safeEqualStrings(a, b) {
  return timingSafeEqual(await sha256Hex(a), await sha256Hex(b));
}

async function readJson(request) {
  const text = await request.text();
  if (text.length > MAX_JSON_BYTES) return null;
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function b64urlToBytes(str) {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function methodNotAllowed() {
  return json({ error: "Method not allowed" }, 405);
}

function withSecurityHeaders(res) {
  const out = new Response(res.body, res);
  const h = out.headers;
  h.set(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' blob: data:",
      "frame-src blob:",
      "object-src 'self' blob:",
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; ")
  );
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  h.set("Referrer-Policy", "no-referrer");
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  h.set("Cache-Control", "no-store");
  return out;
}
