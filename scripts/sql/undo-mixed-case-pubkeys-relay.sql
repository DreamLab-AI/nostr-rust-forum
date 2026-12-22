-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, to take back changes made by
-- normalise-mixed-case-pubkeys-relay.sql. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md, "Undo".
--
-- It undoes the records (admin_log, action 'pubkey_case_merge') that an open request (action 'pubkey_case_undo',
-- target_id = the record's id) names, and only the newest fold of a key and table. Run without requests, it changes
-- nothing. A request ends as 'undone' or 'refused: ...'; an undone record says 'undone'.
--
-- The row that was folded in comes back as it was. The lower-case row gets back each value the fold changed, unless
-- somebody has changed that value since, and keeps everything else. A row that only got a lower-case key gets its
-- old key back, and any admin flag it had, so the person is no longer a member.

UPDATE admin_log SET new_value = coalesce((
    SELECT CASE
      WHEN a.new_value = 'undone' THEN NULL
      WHEN a.new_value IS NOT 'folded' THEN 'refused: that record is not a finished fold'
      WHEN EXISTS (SELECT 1 FROM admin_log n WHERE n.action = 'pubkey_case_merge' AND n.new_value = 'folded'
        AND n.target_pubkey = a.target_pubkey AND n.id > a.id
        AND substr(n.target_id, 1, instr(n.target_id, ':')) = substr(a.target_id, 1, instr(a.target_id, ':')))
        THEN 'refused: undo the newer fold of this key first'
      WHEN a.target_id LIKE 'whitelist:%' AND EXISTS (SELECT 1 FROM whitelist m WHERE a.target_id = 'whitelist:' || m.pubkey
        AND CASE WHEN json_extract(a.previous_value, '$.lower_before') IS NULL THEN EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = a.target_pubkey)
            ELSE json_object('pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at) <> json_extract(a.previous_value, '$.row') END)
        THEN 'refused: that spelling is stored again'
      WHEN a.target_id LIKE 'whitelist:%' AND NOT EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = a.target_pubkey)
        AND (json_extract(a.previous_value, '$.lower_before') IS NOT NULL OR NOT EXISTS (SELECT 1 FROM whitelist m WHERE a.target_id = 'whitelist:' || m.pubkey))
        THEN 'refused: the row was removed since'
      WHEN a.target_id LIKE 'whitelist:%' AND json_extract(a.previous_value, '$.lower_before') IS NULL
        AND EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = a.target_pubkey AND l.is_admin = 1)
        THEN 'refused: made an admin since; take that back first'
      WHEN a.target_id LIKE 'moderation_actions:%' AND NOT EXISTS (SELECT 1 FROM moderation_actions m WHERE a.target_id = 'moderation_actions:' || m.id
        AND m.target_pubkey IN (a.target_pubkey, json_extract(a.previous_value, '$.row.target_pubkey'))) THEN 'refused: the row changed since'
      END
    FROM admin_log a WHERE a.id = CAST(admin_log.target_id AS INTEGER) AND a.action = 'pubkey_case_merge'
    UNION ALL SELECT 'refused: no such record' WHERE NOT EXISTS (
      SELECT 1 FROM admin_log a WHERE a.id = CAST(admin_log.target_id AS INTEGER) AND a.action = 'pubkey_case_merge')), new_value)
WHERE action = 'pubkey_case_undo' AND new_value IS NULL;

-- whitelist: the row had no lower-case one to join.
UPDATE whitelist SET (pubkey, is_admin) = (
    SELECT json_extract(a.previous_value, '$.row.pubkey'), json_extract(a.previous_value, '$.row.is_admin')
    FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'whitelist:%' WHERE a.target_pubkey = whitelist.pubkey)
WHERE EXISTS (SELECT 1 FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'whitelist:%'
  WHERE a.target_pubkey = whitelist.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NULL);

-- whitelist: it had one. That row first, then the other spelling; once that is back, neither runs again.
UPDATE whitelist SET (cohorts, added_at, mod_actions_against, suspended_until, silenced, user_notes) = (
    SELECT CASE WHEN whitelist.cohorts IS json_extract(a.previous_value, '$.lower_after.cohorts') THEN json_extract(a.previous_value, '$.lower_before.cohorts') ELSE (
        SELECT json_group_array(j.value) FROM json_each(CASE WHEN json_valid(whitelist.cohorts) AND json_type(whitelist.cohorts) = 'array' THEN whitelist.cohorts ELSE '[]' END) j
        WHERE j.value NOT IN (SELECT value FROM json_each(json_extract(a.previous_value, '$.lower_after.cohorts')))
           OR j.value IN (SELECT value FROM json_each(CASE WHEN json_valid(json_extract(a.previous_value, '$.lower_before.cohorts')) AND json_type(json_extract(a.previous_value, '$.lower_before.cohorts')) = 'array' THEN json_extract(a.previous_value, '$.lower_before.cohorts') ELSE '[]' END))) END,
      CASE WHEN whitelist.added_at IS json_extract(a.previous_value, '$.lower_after.added_at') THEN json_extract(a.previous_value, '$.lower_before.added_at') ELSE whitelist.added_at END,
      CASE WHEN whitelist.mod_actions_against IS json_extract(a.previous_value, '$.lower_after.mod_actions_against') THEN json_extract(a.previous_value, '$.lower_before.mod_actions_against') ELSE whitelist.mod_actions_against END,
      CASE WHEN whitelist.suspended_until IS json_extract(a.previous_value, '$.lower_after.suspended_until') THEN json_extract(a.previous_value, '$.lower_before.suspended_until') ELSE whitelist.suspended_until END,
      CASE WHEN whitelist.silenced IS json_extract(a.previous_value, '$.lower_after.silenced') THEN json_extract(a.previous_value, '$.lower_before.silenced') ELSE whitelist.silenced END,
      CASE WHEN whitelist.user_notes IS json_extract(a.previous_value, '$.lower_after.user_notes') THEN json_extract(a.previous_value, '$.lower_before.user_notes') ELSE whitelist.user_notes END
    FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'whitelist:%' WHERE a.target_pubkey = whitelist.pubkey)
WHERE EXISTS (SELECT 1 FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'whitelist:%'
  WHERE a.target_pubkey = whitelist.pubkey AND json_extract(a.previous_value, '$.lower_before') IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM whitelist m WHERE a.target_id = 'whitelist:' || m.pubkey));

INSERT INTO whitelist (pubkey, cohorts, added_at, added_by, is_admin, trust_level, days_active, posts_read, posts_created, mod_actions_against, last_active_at, trust_level_updated_at, suspended_until, silenced, user_notes, expires_at)
SELECT json_extract(a.previous_value, '$.row.pubkey'), json_extract(a.previous_value, '$.row.cohorts'), json_extract(a.previous_value, '$.row.added_at'), json_extract(a.previous_value, '$.row.added_by'), json_extract(a.previous_value, '$.row.is_admin'), json_extract(a.previous_value, '$.row.trust_level'), json_extract(a.previous_value, '$.row.days_active'), json_extract(a.previous_value, '$.row.posts_read'), json_extract(a.previous_value, '$.row.posts_created'), json_extract(a.previous_value, '$.row.mod_actions_against'), json_extract(a.previous_value, '$.row.last_active_at'), json_extract(a.previous_value, '$.row.trust_level_updated_at'), json_extract(a.previous_value, '$.row.suspended_until'), json_extract(a.previous_value, '$.row.silenced'), json_extract(a.previous_value, '$.row.user_notes'), json_extract(a.previous_value, '$.row.expires_at')
FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'whitelist:%'
WHERE json_extract(a.previous_value, '$.lower_before') IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM whitelist m WHERE a.target_id = 'whitelist:' || m.pubkey);

UPDATE moderation_actions SET target_pubkey = (SELECT json_extract(a.previous_value, '$.row.target_pubkey') FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'moderation_actions:%' WHERE a.target_id = 'moderation_actions:' || moderation_actions.id)
WHERE EXISTS (SELECT 1 FROM admin_log u JOIN admin_log a ON u.action = 'pubkey_case_undo' AND u.new_value IS NULL AND CAST(u.target_id AS INTEGER) = a.id AND a.action = 'pubkey_case_merge' AND a.new_value = 'folded' AND a.target_id LIKE 'moderation_actions:%' WHERE a.target_id = 'moderation_actions:' || moderation_actions.id);

UPDATE admin_log SET new_value = 'undone' WHERE action = 'pubkey_case_merge' AND new_value = 'folded'
  AND id IN (SELECT CAST(u.target_id AS INTEGER) FROM admin_log u WHERE u.action = 'pubkey_case_undo' AND u.new_value IS NULL)
  AND (EXISTS (SELECT 1 FROM whitelist m WHERE admin_log.target_id = 'whitelist:' || m.pubkey)
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE admin_log.target_id = 'moderation_actions:' || m.id AND m.target_pubkey = json_extract(admin_log.previous_value, '$.row.target_pubkey')));

UPDATE admin_log SET new_value = 'undone' WHERE action = 'pubkey_case_undo' AND new_value IS NULL
  AND EXISTS (SELECT 1 FROM admin_log a WHERE a.id = CAST(admin_log.target_id AS INTEGER) AND a.new_value = 'undone');
