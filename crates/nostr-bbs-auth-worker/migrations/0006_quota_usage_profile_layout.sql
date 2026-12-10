-- Migration 0006: the recorded WebID layout of a member's pod
--
-- A member's pod keeps its WebID profile card in one of two layouts:
--   NULL      Legacy: HTML at profile/card,          WebID .../profile/card#me
--   'jsonld'  JSON-LD: plain JSON-LD at profile/card.jsonld,
--                                                    WebID .../profile/card.jsonld#me
-- Any other value is an error, never read as Legacy.
--
-- The layout is written once, when the pod is provisioned, and is never
-- inferred from which files exist. Every existing row keeps NULL, so every
-- pod that exists today stays Legacy for ever and its WebID does not move.
-- `quota_usage` is the one per-pod row the kit keeps (pod worker REPLAY_DB and
-- auth worker DB are the same database, nostr-bbs-auth).
--
-- Applied idempotently at worker start-up by the pod worker's
-- `payments::ensure_payment_schema` and the auth worker's `schema::ensure_schema`,
-- which run the identical statements (`nostr_bbs_core::pod_layout`; a test
-- compares this file with them). SQLite has no ADD COLUMN IF NOT EXISTS: if a
-- worker has already started against this database, the column exists and the
-- ALTER below fails with "duplicate column name", and wrangler stops there. The
-- data is fine (every row reads NULL); mark the migration applied. As with 0003,
-- apply it BEFORE the new worker versions first start
-- (docs/runbooks/profile-layout-rollout.md).

-- UP:
CREATE TABLE IF NOT EXISTS quota_usage (
    pubkey TEXT PRIMARY KEY,
    limit_bytes INTEGER NOT NULL DEFAULT 52428800,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

ALTER TABLE quota_usage ADD COLUMN profile_layout TEXT;
-- DOWN: ALTER TABLE quota_usage DROP COLUMN profile_layout;
