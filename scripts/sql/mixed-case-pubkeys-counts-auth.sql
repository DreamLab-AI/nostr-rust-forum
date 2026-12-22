-- Read-only. Auth database. What is still stored under a pubkey with upper-case letters.
-- How to read it: docs/runbooks/normalising-mixed-case-pubkeys.md.
SELECT 'members' AS t, count(*) AS n FROM members WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64
UNION ALL SELECT 'wot_entries', count(*) FROM wot_entries WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64
UNION ALL SELECT 'moderation_actions', count(*) FROM moderation_actions WHERE target_pubkey <> lower(target_pubkey)
UNION ALL SELECT 'mod_reports', count(*) FROM mod_reports WHERE target_pubkey <> lower(target_pubkey)
UNION ALL SELECT 'instance_settings', count(*) FROM instance_settings WHERE wot_referente_pubkey <> lower(wot_referente_pubkey);
