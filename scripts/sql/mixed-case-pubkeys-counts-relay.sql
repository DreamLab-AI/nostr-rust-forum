-- Read-only. Relay database. What is still stored under a pubkey with upper-case letters.
-- How to read it: docs/runbooks/normalising-mixed-case-pubkeys.md.
SELECT 'whitelist' AS t, count(*) AS n FROM whitelist WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64
UNION ALL SELECT 'moderation_actions', count(*) FROM moderation_actions WHERE target_pubkey <> lower(target_pubkey)
UNION ALL SELECT 'events', count(*) FROM events WHERE pubkey <> lower(pubkey);
