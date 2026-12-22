-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, after
-- reading what it will change (step 1 of the runbook).
-- Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- Auth database. The same fold for the tables an admin's typed key reached. As in the relay file, an
-- admin flag is never raised (members.is_admin confers nothing by itself; the relay whitelist decides).
-- Bans and mutes recorded against an upper-case key start to apply, which is what was asked for.
-- Running the file twice changes nothing the second time.

INSERT INTO members (pubkey, is_admin, joined_via_invite_id, first_seen_at, created_at)
SELECT lower(m.pubkey), 0, m.joined_via_invite_id, m.first_seen_at, m.created_at
FROM members m
WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
ORDER BY m.created_at, m.pubkey
ON CONFLICT (pubkey) DO UPDATE SET created_at = min(members.created_at, excluded.created_at);

DELETE FROM members WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64;

-- A manual override outranks an entry imported from the referente's follow list.
INSERT INTO wot_entries (pubkey, added_at, source)
SELECT lower(w.pubkey), w.added_at, w.source
FROM wot_entries w
WHERE w.pubkey <> lower(w.pubkey) AND length(w.pubkey) = 64
ORDER BY w.added_at, w.pubkey
ON CONFLICT (pubkey) DO UPDATE SET source =
  CASE WHEN excluded.source = 'manual_override' THEN excluded.source ELSE wot_entries.source END;

DELETE FROM wot_entries WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64;

UPDATE moderation_actions SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey);
UPDATE mod_reports SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey);
UPDATE instance_settings SET wot_referente_pubkey = lower(wot_referente_pubkey)
WHERE wot_referente_pubkey <> lower(wot_referente_pubkey);
