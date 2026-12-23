-- The indexes the relay's encrypted-post lookups name and this database lacks.
-- Read-only. No row means both are there; run migration 0004 if one is listed.
-- See docs/runbooks/applying-pending-relay-schema-changes.md, section 4.
WITH named(missing_index) AS (VALUES ('idx_event_tags_lookup'), ('idx_event_tags_event'))
SELECT missing_index FROM named
WHERE missing_index NOT IN (SELECT name FROM sqlite_master WHERE type = 'index');
