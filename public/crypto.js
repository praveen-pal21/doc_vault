// Doc Vault — browser-side encryption (Web Crypto API, no libraries).
//
// Key design:
//   master password ─PBKDF2(600k)─▶ password key ─┐
//                                                  ├─ each wraps the same random VAULT KEY (AES-256-GCM)
//   recovery code   ─PBKDF2(600k)─▶ recovery key ─┘
//   vault key ─▶ encrypts every file and every file's details (AES-256-GCM, random IV,
//                bound to the file's id so the server cannot swap files around).
//
// Changing the password only re-wraps the vault key; files are not re-encrypted.

const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_ITERATIONS = 600_000;
const WRAP_AAD = enc.encode("doc-vault:vault-key:v1");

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

// ------------------------------------------------------------ key wrapping

async function deriveWrappingKey(secret, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"]
  );
}

async function wrapVaultKey(vaultKey, secret, iterations) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const kek = await deriveWrappingKey(secret, salt, iterations);
  const wrapped = await crypto.subtle.wrapKey("raw", vaultKey, kek, { name: "AES-GCM", iv, additionalData: WRAP_AAD });
  return { salt: toB64(salt), iv: toB64(iv), wrapped: toB64(wrapped) };
}

async function unwrapVaultKey(secret, salt, iv, wrapped, iterations, extractable) {
  const kek = await deriveWrappingKey(secret, fromB64(salt), iterations);
  return crypto.subtle.unwrapKey(
    "raw",
    fromB64(wrapped),
    kek,
    { name: "AES-GCM", iv: fromB64(iv), additionalData: WRAP_AAD },
    { name: "AES-GCM" },
    extractable,
    ["encrypt", "decrypt"]
  );
}

// The key kept in memory while unlocked cannot be exported by page scripts.
async function toSessionKey(extractableKey) {
  const raw = await crypto.subtle.exportKey("raw", extractableKey);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  new Uint8Array(raw).fill(0);
  return key;
}

// ------------------------------------------------------------ vault API

export async function createVault(password) {
  const vaultKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const recoveryCode = makeRecoveryCode();
  const pw = await wrapVaultKey(vaultKey, password, KDF_ITERATIONS);
  const rc = await wrapVaultKey(vaultKey, normalizeRecoveryCode(recoveryCode), KDF_ITERATIONS);

  // Access token for the server: random, stored encrypted with the vault key.
  // The server only gets its SHA-256 hash.
  const authToken = toB64(randomBytes(32));
  const auth = await encryptBytes(vaultKey, enc.encode(authToken), AUTH_AAD);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(authToken)));

  return {
    record: {
      version: 1,
      kdf_iterations: KDF_ITERATIONS,
      pw_salt: pw.salt, pw_iv: pw.iv, pw_wrapped: pw.wrapped,
      rc_salt: rc.salt, rc_iv: rc.iv, rc_wrapped: rc.wrapped,
      auth_iv: auth.iv, auth_ct: toB64(auth.ct),
      auth_hash: Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join(""),
    },
    recoveryCode,
    authToken,
    key: await toSessionKey(vaultKey),
  };
}

const AUTH_AAD = "doc-vault:auth-token:v1";

/** Decrypts the server access token with the unlocked vault key. */
export async function getAuthToken(key, record) {
  return dec.decode(await decryptBytes(key, record.auth_iv, fromB64(record.auth_ct), AUTH_AAD));
}

/** Throws if the password is wrong. */
export function unlockWithPassword(record, password) {
  return unwrapVaultKey(password, record.pw_salt, record.pw_iv, record.pw_wrapped, record.kdf_iterations, false);
}

async function passwordUpdate(vaultKey, newPassword) {
  const pw = await wrapVaultKey(vaultKey, newPassword, KDF_ITERATIONS);
  return { kdf_iterations: KDF_ITERATIONS, pw_salt: pw.salt, pw_iv: pw.iv, pw_wrapped: pw.wrapped };
}

/** Throws if the current password is wrong. Returns the fields to save. */
export async function changePassword(record, currentPassword, newPassword) {
  const vaultKey = await unwrapVaultKey(currentPassword, record.pw_salt, record.pw_iv, record.pw_wrapped, record.kdf_iterations, true);
  return passwordUpdate(vaultKey, newPassword);
}

/** Throws if the recovery code is wrong. Returns the fields to save and an unlocked key. */
export async function recoverWithCode(record, code, newPassword) {
  const vaultKey = await unwrapVaultKey(normalizeRecoveryCode(code), record.rc_salt, record.rc_iv, record.rc_wrapped, record.kdf_iterations, true);
  return { update: await passwordUpdate(vaultKey, newPassword), key: await toSessionKey(vaultKey) };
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
