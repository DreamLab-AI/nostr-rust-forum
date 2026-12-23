-- ADR-2024: escalation panels are bound to agents by the operator.
--
-- Adds the operator's binding to the agent registry: the `31400:<author>:<d>`
-- address of the panel that governs the agent's 31402s. NULL means unbound,
-- which is every existing row. The relay reads it only to compute the
-- ADR-2024 boundary; under GOVERNANCE_PANEL_BINDING=warn (the default) that
-- boundary is logged, never stored.
--
-- Not idempotent on its own (SQLite has no ADD COLUMN IF NOT EXISTS). The
-- relay's ensure_schema issues the same statement on start and ignores the
-- duplicate-column error, so a database it has already touched does not need
-- this file applied. The statement is held identical to
-- AGENT_PANEL_ADDRESS_ALTER_SQL in src/relay_do/panel_binding.rs by a test.

ALTER TABLE agent_registry ADD COLUMN panel_address TEXT;
