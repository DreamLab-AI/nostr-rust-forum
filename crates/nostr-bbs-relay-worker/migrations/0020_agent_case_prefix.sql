-- ADR-2024 option 2 (note of 2026-12-21): a per-agent case-id namespace.
--
-- Adds the case-id prefix an admin assigns to each registered agent
-- (POST /api/governance/agents/case-prefix on the auth worker, which keeps
-- prefixes unique and non-overlapping, and clear of the kanban namespace).
-- NULL means unassigned, which is every existing row. Under
-- GOVERNANCE_CASE_NAMESPACE=warn (the default) the relay admits a non-kanban
-- 31402 outside its author's prefix and logs it; under enforce it refuses it
-- before storage.
--
-- Not idempotent on its own (SQLite has no ADD COLUMN IF NOT EXISTS). The
-- relay's ensure_schema issues the same statement on every schema pass and
-- accepts the duplicate-column outcome, so a database it has already touched
-- does not need this file applied. The statement is held identical to
-- AGENT_CASE_PREFIX_ALTER_SQL in src/relay_do/case_namespace.rs by a test.

ALTER TABLE agent_registry ADD COLUMN case_prefix TEXT;
