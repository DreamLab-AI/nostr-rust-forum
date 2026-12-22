-- NOT A MIGRATION. An operator runs this once on the auth database, before loading reviews
-- (docs/runbooks/normalising-mixed-case-pubkeys.md). It holds the reviews and the record of what
-- normalise-mixed-case-pubkeys-auth.sql changed; no worker reads or writes it.
CREATE TABLE IF NOT EXISTS pubkey_case_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_pubkey TEXT NOT NULL,
  action TEXT NOT NULL,
  target_pubkey TEXT,
  target_id TEXT,
  previous_value TEXT,
  new_value TEXT,
  reason TEXT,
  created_at INTEGER NOT NULL
);
