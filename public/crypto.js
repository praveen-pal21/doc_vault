// Doc Vault — browser-side encryption (Web Crypto API, no libraries).
//
// Key design (vault version 2):
//
//   master password ─PBKDF2-SHA256(600k, salt)─▶ 256-bit secret ─HKDF─┬─▶ ENCRYPTION key: unlocks the vault key
//                                                                    └─▶ LOGIN key: sent to the server to log in
//   recovery code   ─(same, own salt)──────────────────────────────────▶ its own encryption + login keys
//
//   The server stores only SHA-256(login key). It never sees the password or
//   the encryption key, and sends the locked vault key only after a correct
//   login, so nobody can download it and guess passwords offline.
//
//   vault key (random AES-256-GCM) ─▶ encrypts every file, file detail and
//   saved password (random IV, bound to the item's id so the server cannot
//   swap items around).
//
// Version 1 (older vaults) used the PBKDF2 output directly as the wrapping key
// and a separate access token. Those vaults are upgraded on the next unlock.

const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_ITERATIONS = 600_000;
const WRAP_AAD_V1 = enc.encode("doc-vault:vault-key:v1");
const WRAP_AAD_V2 = enc.encode("doc-vault:vault-key:v2");
const LEGACY_TOKEN_AAD = "doc-vault:auth-token:v1";

// ------------------------------------------------------------ encoding

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function toB64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i += 0x8000) bin += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(bin);
}

export function fromB64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomId() {
  return Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------------ recovery code

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function makeRecoveryCode() {
  // 20 random bytes = 160 bits = 32 base32 characters, shown as 8 groups of 4.
  const bytes = randomBytes(20);
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out.match(/.{4}/g).join("-");
}

export function normalizeRecoveryCode(code) {
  return String(code).toUpperCase().replace(/[^A-Z2-7]/g, "");
}

const secretFor = (method, secret) => (method === "recovery" ? normalizeRecoveryCode(secret) : secret);

// ------------------------------------------------------------ version 2 keys

/** Derives the encryption key and the login key from a password or recovery code. */
async function deriveV2(secret, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, base, 256);
  const hkdf = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey", "deriveBits"]);
  new Uint8Array(bits).fill(0);
  const params = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) });
  const encKey = await crypto.subtle.deriveKey(params("doc-vault:v2:encryption"), hkdf, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  const login = await crypto.subtle.deriveBits(params("doc-vault:v2:login"), hkdf, 256);
  return { encKey, auth: toB64(login) };
}

/** Locks the vault key with a new secret. Returns the fields to store. */
async function wrapV2(vaultKey, secret) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const { encKey, auth } = await deriveV2(secret, salt, KDF_ITERATIONS);
  const wrapped = await crypto.subtle.wrapKey("raw", vaultKey, encKey, { name: "AES-GCM", iv, additionalData: WRAP_AAD_V2 });
  return { salt: toB64(salt), iv: toB64(iv), wrapped: toB64(wrapped), auth_hash: await sha256Hex(auth) };
}

async function recordFor(vaultKey, password) {
  const recoveryCode = makeRecoveryCode();
  const pw = await wrapV2(vaultKey, password);
  const rc = await wrapV2(vaultKey, normalizeRecoveryCode(recoveryCode));
  return {
    recoveryCode,
    fields: {
      version: 2,
      kdf_iterations: KDF_ITERATIONS,
      pw_salt: pw.salt, pw_iv: pw.iv, pw_wrapped: pw.wrapped, pw_auth_hash: pw.auth_hash,
      rc_salt: rc.salt, rc_iv: rc.iv, rc_wrapped: rc.wrapped, rc_auth_hash: rc.auth_hash,
    },
  };
}

// The key kept in memory while unlocked cannot be exported by page scripts.
export async function toSessionKey(extractableKey) {
  const raw = await crypto.subtle.exportKey("raw", extractableKey);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  new Uint8Array(raw).fill(0);
  return key;
}

/** New vault: random vault key, password + recovery code locks. */
export async function createVault(password) {
  const vaultKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const { fields, recoveryCode } = await recordFor(vaultKey, password);
  return { record: fields, recoveryCode, key: await toSessionKey(vaultKey) };
}

/**
 * Step 1 of logging in: derive keys locally. `params` is the public
 * { kdf_iterations, pw_salt, rc_salt } from GET /api/vault.
 * Send `auth` to the server; keep `encKey` to unlock what it returns.
 */
export function deriveLogin(params, method, secret) {
  const salt = method === "recovery" ? params.rc_salt : params.pw_salt;
  return deriveV2(secretFor(method, secret), fromB64(salt), params.kdf_iterations);
}

/** Step 2: unlock the vault key the server returned after a correct login. */
export function unwrapVaultKey(encKey, ivB64, wrappedB64, extractable = false) {
  return crypto.subtle.unwrapKey(
    "raw", fromB64(wrappedB64), encKey,
    { name: "AES-GCM", iv: fromB64(ivB64), additionalData: WRAP_AAD_V2 },
    { name: "AES-GCM" }, extractable, ["encrypt", "decrypt"]
  );
}

/** Fields for PUT /api/vault/password (needs the vault key unlocked as extractable). */
export async function newPasswordFields(vaultKey, newPassword) {
  const pw = await wrapV2(vaultKey, newPassword);
  return { kdf_iterations: KDF_ITERATIONS, pw_salt: pw.salt, pw_iv: pw.iv, pw_wrapped: pw.wrapped, pw_auth_hash: pw.auth_hash };
}

// ------------------------------------------------------------ new recovery code & key rotation

const OLD_KEY_AAD = "doc-vault:previous-vault-key";

/** A brand-new random vault key (extractable so it can be locked). */
export function newVaultKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

/** Locks a vault key with an encryption key from deriveLogin (same password, same salt). */
export async function wrapWithEncKey(encKey, vaultKey) {
  const iv = randomBytes(12);
  const wrapped = await crypto.subtle.wrapKey("raw", vaultKey, encKey, { name: "AES-GCM", iv, additionalData: WRAP_AAD_V2 });
  return { iv: toB64(iv), wrapped: toB64(wrapped) };
}

/** A new recovery code and the fields that lock `vaultKey` with it. */
export async function newRecoveryFields(vaultKey) {
  const code = makeRecoveryCode();
  const rc = await wrapV2(vaultKey, normalizeRecoveryCode(code));
  return { code, fields: { rc_salt: rc.salt, rc_iv: rc.iv, rc_wrapped: rc.wrapped, rc_auth_hash: rc.auth_hash } };
}

/** The old vault key, encrypted with the new one, so a rotation can always be finished. */
export async function sealOldKey(newKey, oldExtractableKey) {
  const raw = await crypto.subtle.exportKey("raw", oldExtractableKey);
  const { iv, ct } = await encryptBytes(newKey, raw, OLD_KEY_AAD);
  new Uint8Array(raw).fill(0);
  return { iv, ct: toB64(ct) };
}

export async function openOldKey(newKey, ivB64, ctB64) {
  const raw = await decryptBytes(newKey, ivB64, fromB64(ctB64), OLD_KEY_AAD);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  new Uint8Array(raw).fill(0);
  return key;
}

// ------------------------------------------------------------ version 1 upgrade

/**
 * Unlocks an old (version 1) vault with its password or recovery code.
 * Throws if wrong. Returns the extractable vault key and the old access token.
 */
export async function legacyUnlock(record, method, secret) {
  const pre = method === "recovery" ? "rc" : "pw";
  const base = await crypto.subtle.importKey("raw", enc.encode(secretFor(method, secret)), "PBKDF2", false, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: fromB64(record[`${pre}_salt`]), iterations: record.kdf_iterations, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["unwrapKey"]
  );
  const vaultKey = await crypto.subtle.unwrapKey(
    "raw", fromB64(record[`${pre}_wrapped`]), kek,
    { name: "AES-GCM", iv: fromB64(record[`${pre}_iv`]), additionalData: WRAP_AAD_V1 },
    { name: "AES-GCM" }, true, ["encrypt", "decrypt"]
  );
  const token = dec.decode(await decryptBytes(vaultKey, record.auth_iv, fromB64(record.auth_ct), LEGACY_TOKEN_AAD));
  return { vaultKey, token };
}

/** Version 2 fields for an old vault: same vault key, new locks, NEW recovery code. */
export function upgradeFields(vaultKey, password) {
  return recordFor(vaultKey, password);
}

// ------------------------------------------------------------ data encryption

export async function encryptBytes(key, data, aad) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, data);
  return { iv: toB64(iv), ct: new Uint8Array(ct) };
}

export function decryptBytes(key, ivB64, ct, aad) {
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(ivB64), additionalData: enc.encode(aad) }, key, ct);
}

export async function encryptJson(key, value, aad) {
  const { iv, ct } = await encryptBytes(key, enc.encode(JSON.stringify(value)), aad);
  return { iv, ct: toB64(ct) };
}

export async function decryptJson(key, ivB64, ctB64, aad) {
  return JSON.parse(dec.decode(await decryptBytes(key, ivB64, fromB64(ctB64), aad)));
}
