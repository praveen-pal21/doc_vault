-- Saved passwords. Everything about an entry (name, username, password,
-- website, notes) is inside ct, encrypted in the browser with the vault key.
CREATE TABLE IF NOT EXISTS passwords (
  id         TEXT PRIMARY KEY,
  iv         TEXT NOT NULL,
  ct         TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
