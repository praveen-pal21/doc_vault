// Doc Vault — Cloudflare Worker
//
// Every request must carry a valid Cloudflare Access login (JWT), checked
// here on top of Access itself. The Worker only ever handles ENCRYPTED data:
// files and their details are encrypted in the browser before upload.

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024 + 1024; // 50 MB file + encryption overhead
const STORAGE_LIMIT_BYTES = 9 * 1024 ** 3; // stay under R2's 10 GB free tier
const MAX_JSON_BYTES = 64 * 1024;
const ID_RE = /^[0-9a-f]{32}$/;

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
      console.error(err);
      res = json({ error: "Internal error" }, 500);
    }
    return withSecurityHeaders(res);
  },
};

// ---------------------------------------------------------------- API

async function handleApi(request, env, url) {
  // Custom header blocks cross-site requests (browsers would need a CORS
  // preflight, which this Worker never approves).
  if (request.headers.get("X-Vault-Client") !== "1") {
    return json({ error: "Bad request" }, 400);
  }

  const parts = url.pathname.split("/").filter(Boolean); // ["api", ...]
  const method = request.method;

  if (parts[1] === "vault" && parts.length === 2) {
    if (method === "GET") return getVault(env);
    if (method === "POST") return createVault(request, env);
    if (method === "PUT") return updateVaultPassword(request, env);
    return methodNotAllowed();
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
  }

  return json({ error: "Not found" }, 404);
}

async function getVault(env) {
  const row = await env.DB.prepare("SELECT * FROM vault WHERE id = 1").first();
  if (!row) return json({ error: "not_initialized" }, 404);
  const { id, created_at, updated_at, ...record } = row;
  return json(record);
}

async function createVault(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON" }, 400);
  const fields = ["pw_salt", "pw_iv", "pw_wrapped", "rc_salt", "rc_iv", "rc_wrapped"];
  if (body.version !== 1 || !validIterations(body.kdf_iterations) || !fields.every((f) => isB64(body[f], 512))) {
    return json({ error: "Invalid vault data" }, 400);
  }
  const now = Date.now();
  const result = await env.DB.prepare(
    `INSERT INTO vault (id, version, kdf_iterations, pw_salt, pw_iv, pw_wrapped, rc_salt, rc_iv, rc_wrapped, created_at, updated_at)
     VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`
  )
    .bind(body.version, body.kdf_iterations, body.pw_salt, body.pw_iv, body.pw_wrapped, body.rc_salt, body.rc_iv, body.rc_wrapped, now, now)
    .run();
  if (!result.meta.changes) return json({ error: "Vault already exists" }, 409);
  return json({ ok: true }, 201);
}

// Re-wraps the same vault key with a new password (change password or
// recovery). Files are untouched, so this is instant.
async function updateVaultPassword(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON" }, 400);
  if (!validIterations(body.kdf_iterations) || !["pw_salt", "pw_iv", "pw_wrapped"].every((f) => isB64(body[f], 512))) {
    return json({ error: "Invalid vault data" }, 400);
  }
  const result = await env.DB.prepare(
    "UPDATE vault SET kdf_iterations = ?, pw_salt = ?, pw_iv = ?, pw_wrapped = ?, updated_at = ? WHERE id = 1"
  )
    .bind(body.kdf_iterations, body.pw_salt, body.pw_iv, body.pw_wrapped, Date.now())
    .run();
  if (!result.meta.changes) return json({ error: "not_initialized" }, 404);
  return json({ ok: true });
}

async function listFiles(env) {
  const { results } = await env.DB.prepare(
    "SELECT id, meta_iv, meta_ct, file_iv, size, created_at, updated_at FROM files ORDER BY created_at DESC"
  ).all();
  return json({ files: results, storage_limit: STORAGE_LIMIT_BYTES });
}

async function uploadFile(request, env, id) {
  const length = Number(request.headers.get("Content-Length"));
  if (!Number.isInteger(length) || length <= 16) return json({ error: "Missing or invalid Content-Length" }, 411);
  if (length > MAX_UPLOAD_BYTES) return json({ error: "File is too large (max 50 MB)" }, 413);

  const metaIv = request.headers.get("X-Meta-Iv");
  const metaCt = request.headers.get("X-Meta-Ct");
  const fileIv = request.headers.get("X-File-Iv");
  if (!isB64(metaIv, 64) || !isB64(metaCt, 8192) || !isB64(fileIv, 64)) {
    return json({ error: "Invalid encryption headers" }, 400);
  }

  const exists = await env.DB.prepare("SELECT 1 FROM files WHERE id = ?").bind(id).first();
  if (exists) return json({ error: "File already exists" }, 409);

  const { total } = await env.DB.prepare("SELECT COALESCE(SUM(size), 0) AS total FROM files").first();
  if (total + length > STORAGE_LIMIT_BYTES) {
    return json({ error: "Storage limit reached (9 GB). Delete some files first." }, 507);
  }

  const key = objectKey(id);
  const obj = await env.DOCS.put(key, request.body, {
    httpMetadata: { contentType: "application/octet-stream" },
  });
  if (!obj || obj.size !== length) {
    await env.DOCS.delete(key);
    return json({ error: "Upload incomplete" }, 400);
  }

  const now = Date.now();
  try {
    await env.DB.prepare(
      "INSERT INTO files (id, meta_iv, meta_ct, file_iv, size, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(id, metaIv, metaCt, fileIv, length, now, now)
      .run();
  } catch (err) {
    await env.DOCS.delete(key);
    throw err;
  }
  return json({ id, size: length, created_at: now, updated_at: now }, 201);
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
  const row = await env.DB.prepare("SELECT 1 FROM files WHERE id = ?").bind(id).first();
  if (!row) return json({ error: "Not found" }, 404);
  await env.DOCS.delete(objectKey(id));
  await env.DB.prepare("DELETE FROM files WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function downloadFile(env, id) {
  const obj = await env.DOCS.get(objectKey(id));
  if (!obj) return json({ error: "Not found" }, 404);
  return new Response(obj.body, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(obj.size),
    },
  });
}

// ---------------------------------------------------------------- Auth

let jwksCache = { keys: [], fetchedAt: 0 };

async function authenticate(request, env, url) {
  // Local development only: .dev.vars sets DEV_BYPASS_AUTH, which is never
  // deployed, and it only applies to localhost.
  if (env.DEV_BYPASS_AUTH === "true" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")) {
    return { ok: true, email: "dev@localhost" };
  }

  const team = String(env.TEAM_DOMAIN || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/+$/, "");
  const aud = String(env.POLICY_AUD || "").trim();
  if (!team || !aud) {
    return { ok: false, status: 503, error: "Cloudflare Access is not configured yet (set TEAM_DOMAIN and POLICY_AUD)." };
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

function objectKey(id) {
  return `files/${id}`;
}

function validIterations(n) {
  return Number.isInteger(n) && n >= 100_000 && n <= 10_000_000;
}

function isB64(value, maxLength) {
  return typeof value === "string" && value.length > 0 && value.length <= maxLength && /^[A-Za-z0-9+/]+={0,2}$/.test(value);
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
