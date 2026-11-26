-- Login redesign (vault version 2).
--
-- The master password (and recovery code) now produce two separate keys in
-- the browser: one that unlocks the vault key, and one used only to log in.
-- The server stores a SHA-256 hash of each login key. The locked vault key
-- is only sent after a successful login, never to the public.

ALTER TABLE vault ADD COLUMN pw_auth_hash TEXT;
ALTER TABLE vault ADD COLUMN rc_auth_hash TEXT;

-- Logged-in sessions. Only a hash of each session token is stored.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

-- Failed-login counters for rate limiting (per IP address, plus a global row "*").
CREATE TABLE IF NOT EXISTS login_failures (
  ip           TEXT PRIMARY KEY,
  failures     INTEGER NOT NULL,
  locked_until INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);
