-- Read-only. Relay database (binding DB of the relay worker, RELAY_DB of the auth worker).
--
-- One row per whitelist entry that normalise-mixed-case-pubkeys-relay.sql would change, beside the
-- lower-case entry it would be merged into (the lower_* columns are NULL when there is none).
-- No rows means there is nothing to do. How to read it: docs/runbooks/normalising-mixed-case-pubkeys.md.
SELECT
  m.pubkey           AS mixed_pubkey,
  m.cohorts          AS mixed_cohorts,
  m.is_admin         AS mixed_is_admin,
  m.added_at         AS mixed_added_at,
  m.added_by         AS mixed_added_by,
  m.expires_at       AS mixed_expires_at,
  m.suspended_until  AS mixed_suspended_until,
  m.silenced         AS mixed_silenced,
  l.pubkey           AS lower_pubkey,
  l.cohorts          AS lower_cohorts,
  l.is_admin         AS lower_is_admin,
  l.expires_at       AS lower_expires_at,
  l.suspended_until  AS lower_suspended_until,
  l.silenced         AS lower_silenced
FROM whitelist m
LEFT JOIN whitelist l ON l.pubkey = lower(m.pubkey)
WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
ORDER BY lower(m.pubkey), m.added_at, m.pubkey;
