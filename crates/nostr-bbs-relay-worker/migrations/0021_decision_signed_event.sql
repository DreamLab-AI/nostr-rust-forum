-- KF-44 follow-up (2026-12-21): a decision row keeps the signed 31403 it was
-- projected from.
--
-- A 31403 is addressable by (kind, signer, d) and d is the case, so a signer's
-- newer decision on a case replaces their older envelope on the relay, by
-- design. A subscriber that verifies each 31403 itself could then no longer
-- check an older link of a decision chain. The relay now writes the full
-- signed event (NIP-01 JSON: id, pubkey, created_at, kind, tags, content, sig)
-- into the row when it projects a first-order decision or a supersession, and
-- the auth worker's GET /api/governance/decisions serves it as signed_event.
-- NULL on every row written before this change; those rows cannot be filled in
-- from the rows alone.
--
-- Not idempotent on its own (SQLite has no ADD COLUMN IF NOT EXISTS). The
-- relay's ensure_schema issues the same statement on every schema pass and
-- accepts the duplicate-column outcome, so a database it has already touched
-- does not need this file applied.

ALTER TABLE broker_decisions ADD COLUMN signed_event TEXT;
