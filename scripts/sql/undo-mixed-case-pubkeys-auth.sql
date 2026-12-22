-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, to take back changes made by
-- normalise-mixed-case-pubkeys-auth.sql. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md, "Undo".
--
-- It undoes the records (pubkey_case_log, action 'pubkey_case_merge') that an open request (action 'pubkey_case_undo',
-- target_id = the record's id) names, and only the newest fold of a key and table. Run without requests, it changes
-- nothing. A request ends as 'undone' or 'refused: ...'; an undone record says 'undone'.
--
-- The row that was folded in comes back as it was. The lower-case row gets back each value the fold changed, unless
-- somebody has changed that value since, and keeps everything else. A row that only got a lower-case key gets its
-- old key back, and any admin flag it had, so the entry is no longer found.

UPDATE pubkey_case_log SET new_value = coalesce((
    SELECT CASE
      WHEN a.new_value = 'undone' THEN NULL
      WHEN a.new_value IS NOT 'folded' THEN 'refused: that record is not a finished fold'
      WHEN EXISTS (SELECT 1 FROM pubkey_case_log n WHERE n.action = 'pubkey_case_merge' AND n.new_value = 'folded'
        AND n.target_pubkey = a.target_pubkey AND n.id > a.id
        AND substr(n.target_id, 1, instr(n.target_id, ':')) = substr(a.target_id, 1, instr(a.target_id, ':')))
        THEN 'refused: undo the newer fold of this key first'
      WHEN a.target_id LIKE 'members:%' AND EXISTS (SELECT 1 FROM members m WHERE a.target_id = 'members:' || m.pubkey
        AND CASE WHEN json_extract(a.previous_value, '$.lower_before') IS NULL THEN EXISTS (SELECT 1 FROM members l WHERE l.pubkey = a.target_pubkey)
            ELSE json_object('pubkey', m.pubkey, 'is_admin', m.is_admin,
           'joined_via_invite_id', m.joined_via_invite_id, 'first_seen_at', m.first_seen_at,
           'created_at', m.created_at) <> json_extract(a.previous_value, '$.row') END)
        THEN 'refused: that spelling is stored again'
      WHEN a.target_id LIKE 'members:%' AND NOT EXISTS (SELECT 1 FROM members l WHERE l.pubkey = a.target_pubkey)
        AND (json_extract(a.previous_value, '$.lower_before') IS NOT NULL OR NOT EXISTS (SELECT 1 FROM members m WHERE a.target_id = 'members:' || m.pubkey))
        THEN 'refused: the row was removed since'
      WHEN a.target_id LIKE 'members:%' AND json_extract(a.previous_value, '$.lower_before') IS NULL
        AND EXISTS (SELECT 1 FROM members l WHERE l.pubkey = a.target_pubkey AND l.is_admin = 1)
        THEN 'refused: made an admin since; take that back first'
      WHEN a.target_id LIKE 'wot_entries:%' AND EXISTS (SELECT 1 FROM wot_entries m WHERE a.target_id = 'wot_entries:' || m.pubkey
        AND CASE WHEN json_extract(a.previous_value, '$.lower_before') IS NULL THEN EXISTS (SELECT 1 FROM wot_entries l WHERE l.pubkey = a.target_pubkey)
            ELSE json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source) <> json_extract(a.previous_value, '$.row') END)
        THEN 'refused: that spelling is stored again'
      WHEN a.target_id LIKE 'wot_entries:%' AND NOT EXISTS (SELECT 1 FROM wot_entries l WHERE l.pubkey = a.target_pubkey)
        AND (json_extract(a.previous_value, '$.lower_before') IS NOT NULL OR NOT EXISTS (SELECT 1 FROM wot_entries m WHERE a.target_id = 'wot_entries:' || m.pubkey))
        THEN 'refused: the row was removed since'
      WHEN a.target_id LIKE 'moderation_actions:%' AND NOT EXISTS (SELECT 1 FROM moderation_actions m WHERE a.target_id = 'moderation_actions:' || m.id
        AND m.target_pubkey IN (a.target_pubkey, json_extract(a.previous_value, '$.row.target_pubkey'))) THEN 'refused: the row changed since'
      WHEN a.target_id LIKE 'mod_reports:%' AND NOT EXISTS (SELECT 1 FROM mod_reports m WHERE a.target_id = 'mod_reports:' || m.id
        AND m.target_pubkey IN (a.target_pubkey, json_extract(a.previous_value, '$.row.target_pubkey'))) THEN 'refused: the row changed since'
      WHEN a.target_id LIKE 'instance_settings:%' AND NOT EXISTS (SELECT 1 FROM instance_settings m WHERE a.target_id = 'instance_settings:' || m.id
        AND m.wot_referente_pubkey IN (a.target_pubkey, json_extract(a.previous_value, '$.row.wot_referente_pubkey'))) THEN 'refused: the row changed since'
      END
    FROM pubkey_case_log a WHERE a.id = CAST(pubkey_case_log.target_id AS INTEGER) AND a.action = 'pubkey_case_merge'
    UNION ALL SELECT 'refused: no such record' WHERE NOT EXISTS (
      SELECT 1 FROM pubkey_case_log a WHERE a.id = CAST(pubkey_case_log.target_id AS INTEGER) AND a.action = 'pubkey_case_merge')), new_value)
WHERE action = 'pubkey_case_undo' AND new_value IS NULL;

-- members: the row had no lower-case one to join.
UPDATE members SET (pubkey, is_admin) = (
    SELECT json_extract(a.previous_value, '$.row.pubkey'), json_extract(a.previous_value, '$.row.is_admin')
    FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'members:%' WHERE a.target_pubkey = members.pubkey)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'members:%'
  WHERE a.target_pubkey = members.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NULL);

-- members: it had one. That row first, then the other spelling; once that is back, neither runs again.
UPDATE members SET (created_at) = (
    SELECT CASE WHEN members.created_at IS json_extract(a.previous_value, '$.lower_after.created_at') THEN json_extract(a.previous_value, '$.lower_before.created_at') ELSE members.created_at END
    FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'members:%' WHERE a.target_pubkey = members.pubkey)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'members:%'
  WHERE a.target_pubkey = members.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM members m WHERE a.target_id = 'members:' || m.pubkey));

INSERT INTO members (pubkey, is_admin, joined_via_invite_id, first_seen_at, created_at)
SELECT json_extract(a.previous_value, '$.row.pubkey'), json_extract(a.previous_value, '$.row.is_admin'), json_extract(a.previous_value, '$.row.joined_via_invite_id'), json_extract(a.previous_value, '$.row.first_seen_at'), json_extract(a.previous_value, '$.row.created_at')
FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'members:%'
WHERE json_extract(a.previous_value, '$.lower_before') IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM members m WHERE a.target_id = 'members:' || m.pubkey);

-- wot_entries: the row had no lower-case one to join.
UPDATE wot_entries SET (pubkey) = (
    SELECT json_extract(a.previous_value, '$.row.pubkey')
    FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'wot_entries:%' WHERE a.target_pubkey = wot_entries.pubkey)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'wot_entries:%'
  WHERE a.target_pubkey = wot_entries.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NULL);

-- wot_entries: it had one. That row first, then the other spelling; once that is back, neither runs again.
UPDATE wot_entries SET (source) = (
    SELECT CASE WHEN wot_entries.source IS json_extract(a.previous_value, '$.lower_after.source') THEN json_extract(a.previous_value, '$.lower_before.source') ELSE wot_entries.source END
    FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'wot_entries:%' WHERE a.target_pubkey = wot_entries.pubkey)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'wot_entries:%'
  WHERE a.target_pubkey = wot_entries.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM wot_entries m WHERE a.target_id = 'wot_entries:' || m.pubkey));

INSERT INTO wot_entries (pubkey, added_at, source)
SELECT json_extract(a.previous_value, '$.row.pubkey'), json_extract(a.previous_value, '$.row.added_at'), json_extract(a.previous_value, '$.row.source')
FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'wot_entries:%'
WHERE json_extract(a.previous_value, '$.lower_before') IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM wot_entries m WHERE a.target_id = 'wot_entries:' || m.pubkey);

UPDATE moderation_actions SET target_pubkey = (SELECT json_extract(a.previous_value, '$.row.target_pubkey') FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'moderation_actions:%' WHERE a.target_id = 'moderation_actions:' || moderation_actions.id)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'moderation_actions:%' WHERE a.target_id = 'moderation_actions:' || moderation_actions.id);

UPDATE mod_reports SET target_pubkey = (SELECT json_extract(a.previous_value, '$.row.target_pubkey') FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'mod_reports:%' WHERE a.target_id = 'mod_reports:' || mod_reports.id)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'mod_reports:%' WHERE a.target_id = 'mod_reports:' || mod_reports.id);

UPDATE instance_settings SET wot_referente_pubkey = (SELECT json_extract(a.previous_value, '$.row.wot_referente_pubkey') FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'instance_settings:%' WHERE a.target_id = 'instance_settings:' || instance_settings.id)
WHERE EXISTS (SELECT 1 FROM pubkey_case_log u JOIN pubkey_case_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'instance_settings:%' WHERE a.target_id = 'instance_settings:' || instance_settings.id);

UPDATE pubkey_case_log SET new_value = 'undone' WHERE action = 'pubkey_case_merge' AND new_value = 'folded'
  AND id IN (SELECT CAST(u.target_id AS INTEGER) FROM pubkey_case_log u WHERE u.action = 'pubkey_case_undo' AND u.new_value IS NULL)
  AND (EXISTS (SELECT 1 FROM members m WHERE pubkey_case_log.target_id = 'members:' || m.pubkey)
    OR EXISTS (SELECT 1 FROM wot_entries m WHERE pubkey_case_log.target_id = 'wot_entries:' || m.pubkey)
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE pubkey_case_log.target_id = 'moderation_actions:' || m.id AND m.target_pubkey = json_extract(pubkey_case_log.previous_value, '$.row.target_pubkey'))
    OR EXISTS (SELECT 1 FROM mod_reports m WHERE pubkey_case_log.target_id = 'mod_reports:' || m.id AND m.target_pubkey = json_extract(pubkey_case_log.previous_value, '$.row.target_pubkey'))
    OR EXISTS (SELECT 1 FROM instance_settings m WHERE pubkey_case_log.target_id = 'instance_settings:' || m.id AND m.wot_referente_pubkey = json_extract(pubkey_case_log.previous_value, '$.row.wot_referente_pubkey')));

UPDATE pubkey_case_log SET new_value = 'undone' WHERE action = 'pubkey_case_undo' AND new_value IS NULL
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.id = CAST(pubkey_case_log.target_id AS INTEGER) AND a.new_value = 'undone');
