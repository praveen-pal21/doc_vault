-- Key rotation, new recovery codes and trusted devices.

-- Every vault key gets a number ("epoch"). Rotating keys creates the next
-- epoch; items are re-encrypted one by one until none use the old epoch.
ALTER TABLE vault ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE vault ADD COLUMN pending_epoch INTEGER;
-- New vault key locked with the (unchanged) password's encryption key
ALTER TABLE vault ADD COLUMN pending_pw_iv TEXT;
ALTER TABLE vault ADD COLUMN pending_pw_wrapped TEXT;
-- New vault key locked with the NEW recovery code
ALTER TABLE vault ADD COLUMN pending_rc_salt TEXT;
ALTER TABLE vault ADD COLUMN pending_rc_iv TEXT;
ALTER TABLE vault ADD COLUMN pending_rc_wrapped TEXT;
ALTER TABLE vault ADD COLUMN pending_rc_auth_hash TEXT;
-- Old vault key encrypted with the new one, so a rotation can always be finished
ALTER TABLE vault ADD COLUMN pending_old_iv TEXT;
ALTER TABLE vault ADD COLUMN pending_old_ct TEXT;

ALTER TABLE files ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE passwords ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1;

-- Devices that have logged in successfully (HttpOnly cookie, only a hash is
-- stored). Wrong guesses from strangers can't lock these devices out.
CREATE TABLE IF NOT EXISTS devices (
  token_hash   TEXT PRIMARY KEY,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  failures     INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);
