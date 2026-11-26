-- The vault row holds the vault key, wrapped (encrypted) twice:
-- once with a key derived from the master password and once with a key
-- derived from the recovery code. The server never sees either secret.
CREATE TABLE IF NOT EXISTS vault (
  id             INTEGER PRIMARY KEY CHECK (id = 1),
  version        INTEGER NOT NULL,
  kdf_iterations INTEGER NOT NULL,
  pw_salt        TEXT NOT NULL,
  pw_iv          TEXT NOT NULL,
  pw_wrapped     TEXT NOT NULL,
  rc_salt        TEXT NOT NULL,
  rc_iv          TEXT NOT NULL,
  rc_wrapped     TEXT NOT NULL,
  -- Access token: random, stored encrypted with the vault key (auth_iv/auth_ct).
  -- The server keeps only its SHA-256 hash to check requests.
  auth_iv        TEXT NOT NULL,
  auth_ct        TEXT NOT NULL,
  auth_hash      TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

-- One row per document. Title, file name, category, expiry date and notes
-- are all inside meta_ct (encrypted). The file itself lives in Workers KV, encrypted.
CREATE TABLE IF NOT EXISTS files (
  id         TEXT PRIMARY KEY,
  meta_iv    TEXT NOT NULL,
  meta_ct    TEXT NOT NULL,
  file_iv    TEXT NOT NULL,
  size       INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
