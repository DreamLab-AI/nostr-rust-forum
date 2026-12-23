-- ADR-2040: removal from an encrypted zone owes a key rotation.
--
-- All six tables are new; nothing existing is altered, dropped or backfilled.
-- The relay creates them idempotently in `ensure_schema` whatever the
-- ZONE_ROTATION_ENABLED var says, and reads or writes them only when it is
-- "true". Each statement is held identical to its constant in
-- src/zone_rotation.rs (and nostr-bbs-core's zone_rotation_sql.rs for the
-- queue) by a test.

-- One row per zone, never deleted: `seq` only grows. The debt is open while
-- `owed_since` is not NULL; clearing sets it to NULL.
CREATE TABLE IF NOT EXISTS zone_rotation_debt (
    zone       TEXT PRIMARY KEY,
    seq        INTEGER NOT NULL,
    owed_since INTEGER,
    reason     TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);

-- Admin-only: who left which zone, while the rotation they owe is outstanding.
CREATE TABLE IF NOT EXISTS zone_removed_pubkeys (
    zone       TEXT NOT NULL,
    pubkey     TEXT NOT NULL,
    removed_at INTEGER NOT NULL,
    reason     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    PRIMARY KEY (zone, pubkey)
);

-- Every epoch number ever handed out; abandoned numbers are never reissued.
CREATE TABLE IF NOT EXISTS zone_epoch_registry (
    zone          TEXT NOT NULL,
    epoch         INTEGER NOT NULL,
    pubkey        TEXT NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at INTEGER NOT NULL,
    state         TEXT NOT NULL DEFAULT 'claimed',
    completed_at  INTEGER,
    PRIMARY KEY (zone, epoch)
);

-- At most one claim per zone (the primary key is what makes a claim atomic).
CREATE TABLE IF NOT EXISTS zone_rotation_claims (
    zone         TEXT PRIMARY KEY,
    epoch        INTEGER NOT NULL,
    claimed_by   TEXT NOT NULL,
    claimed_at   INTEGER NOT NULL,
    heartbeat_at INTEGER NOT NULL,
    debt_seq     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS zone_rotation_fingerprints (
    zone        TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- Admin demotions written by the auth worker, drained by the relay.
CREATE TABLE IF NOT EXISTS zone_rotation_demotions (
    pubkey     TEXT NOT NULL,
    demoted_at INTEGER NOT NULL,
    PRIMARY KEY (pubkey, demoted_at)
);
