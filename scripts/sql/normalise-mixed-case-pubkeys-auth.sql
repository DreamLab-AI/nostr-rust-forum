-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, after loading the reviewed list.
-- Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- What a review is: the statement the dry run (mixed-case-pubkeys-plan-auth.sql) prints for a row, with a reason
-- written in. It holds the row as it was read and the effect it was read to have. This file refuses the rest: a
-- row with no review, one that changed since, one whose effect is another by now, and a review already used.
-- Refused rows stay as they are, and the dry run still lists them. Run without reviews, it changes nothing.
--
-- Auth database. The same fold for the tables an admin's typed key reached. As in the relay file, an
-- admin flag is never raised (members.is_admin confers nothing by itself; the relay whitelist decides).
-- Every row it changes is first kept in pubkey_case_log (action 'pubkey_case_merge'), the table this
-- database gets from mixed-case-pubkeys-log-auth.sql because it has no admin_log.
-- Running the file twice changes nothing the second time, and a run that stopped part way is
-- finished by running it again.

-- A row that changed after a cut-short run logged it is not folded: it needs a new review.
WITH plan (target, member, effect, stored) AS (
  SELECT 'members:' || m.pubkey, lower(m.pubkey),
         CASE WHEN EXISTS (SELECT 1 FROM members l WHERE l.pubkey = lower(m.pubkey))
              THEN 'merges the member record' ELSE 'adds a member record' END,
         json_object('pubkey', m.pubkey, 'is_admin', m.is_admin, 'joined_via_invite_id', m.joined_via_invite_id,
           'first_seen_at', m.first_seen_at, 'created_at', m.created_at)
  FROM members m
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'wot_entries:' || m.pubkey, lower(m.pubkey),
         CASE WHEN l.pubkey IS NULL THEN 'ADDS TO THE WEB OF TRUST as ' || m.source
              WHEN m.source = 'manual_override' AND l.source <> m.source THEN 'MAKES THE WEB-OF-TRUST ENTRY a manual_override'
              ELSE 'nothing: the entry is there' END,
         json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source)
  FROM wot_entries m LEFT JOIN wot_entries l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'moderation_actions:' || m.id, lower(m.target_pubkey),
         CASE m.action
           WHEN 'ban' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions u
             WHERE u.target_pubkey = lower(m.target_pubkey) AND u.action = 'unban' AND u.created_at >= m.created_at)
             THEN 'nothing: a later unban stands' ELSE 'BANS' END
           WHEN 'mute' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions u
             WHERE u.target_pubkey = lower(m.target_pubkey) AND u.action = 'unmute' AND u.created_at >= max(m.created_at,
               coalesce((SELECT max(x.created_at) FROM moderation_actions x
                         WHERE x.target_pubkey = lower(m.target_pubkey) AND x.action = 'mute'), 0)))
             THEN 'nothing: a later unmute stands' ELSE 'MUTES' END
           WHEN 'unban' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions b
             WHERE lower(b.target_pubkey) = lower(m.target_pubkey) AND b.action = 'ban' AND b.created_at <= m.created_at
               AND NOT EXISTS (SELECT 1 FROM moderation_actions u WHERE u.target_pubkey = lower(m.target_pubkey)
                 AND ((u.action = 'unban' AND u.created_at >= b.created_at) OR (u.action = 'ban' AND u.created_at > m.created_at))))
             THEN 'LIFTS A BAN' ELSE 'nothing: no ban for it to lift' END
           WHEN 'unmute' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions b
             WHERE lower(b.target_pubkey) = lower(m.target_pubkey) AND b.action = 'mute' AND b.created_at <= m.created_at
               AND NOT EXISTS (SELECT 1 FROM moderation_actions u WHERE u.target_pubkey = lower(m.target_pubkey)
                 AND ((u.action = 'unmute' AND u.created_at >= b.created_at) OR (u.action = 'mute' AND u.created_at > m.created_at))))
             THEN 'LIFTS A MUTE' ELSE 'nothing: no mute for it to lift' END
           ELSE 'nothing: a ' || m.action || ' blocks nobody' END,
         json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey, 'performed_by', m.performed_by,
           'reason', m.reason, 'expires_at', m.expires_at, 'event_id', m.event_id, 'created_at', m.created_at)
  FROM moderation_actions m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  SELECT 'mod_reports:' || m.id, lower(m.target_pubkey), 'files the report under the member',
         json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status, 'event_id', m.event_id,
           'created_at', m.created_at, 'actioned_by', m.actioned_by, 'actioned_at', m.actioned_at)
  FROM mod_reports m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  -- Only this column: the row also holds an encrypted key, which has no place in a log.
  SELECT 'instance_settings:' || m.id, lower(m.wot_referente_pubkey), 'respells the web-of-trust referente',
         json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey)
  FROM instance_settings m
  WHERE m.wot_referente_pubkey <> lower(m.wot_referente_pubkey)
)
UPDATE pubkey_case_log SET new_value = 'abandoned: the row changed'
WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND EXISTS (SELECT 1 FROM plan p WHERE p.target = pubkey_case_log.target_id AND p.stored <> pubkey_case_log.previous_value);

-- The work list. Only the newest review of a row counts, once, with a reason written in, and only while the row
-- and the effect are the ones it names.
WITH plan (target, member, effect, stored) AS (
  SELECT 'members:' || m.pubkey, lower(m.pubkey),
         CASE WHEN EXISTS (SELECT 1 FROM members l WHERE l.pubkey = lower(m.pubkey))
              THEN 'merges the member record' ELSE 'adds a member record' END,
         json_object('pubkey', m.pubkey, 'is_admin', m.is_admin, 'joined_via_invite_id', m.joined_via_invite_id,
           'first_seen_at', m.first_seen_at, 'created_at', m.created_at)
  FROM members m
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'wot_entries:' || m.pubkey, lower(m.pubkey),
         CASE WHEN l.pubkey IS NULL THEN 'ADDS TO THE WEB OF TRUST as ' || m.source
              WHEN m.source = 'manual_override' AND l.source <> m.source THEN 'MAKES THE WEB-OF-TRUST ENTRY a manual_override'
              ELSE 'nothing: the entry is there' END,
         json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source)
  FROM wot_entries m LEFT JOIN wot_entries l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'moderation_actions:' || m.id, lower(m.target_pubkey),
         CASE m.action
           WHEN 'ban' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions u
             WHERE u.target_pubkey = lower(m.target_pubkey) AND u.action = 'unban' AND u.created_at >= m.created_at)
             THEN 'nothing: a later unban stands' ELSE 'BANS' END
           WHEN 'mute' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions u
             WHERE u.target_pubkey = lower(m.target_pubkey) AND u.action = 'unmute' AND u.created_at >= max(m.created_at,
               coalesce((SELECT max(x.created_at) FROM moderation_actions x
                         WHERE x.target_pubkey = lower(m.target_pubkey) AND x.action = 'mute'), 0)))
             THEN 'nothing: a later unmute stands' ELSE 'MUTES' END
           WHEN 'unban' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions b
             WHERE lower(b.target_pubkey) = lower(m.target_pubkey) AND b.action = 'ban' AND b.created_at <= m.created_at
               AND NOT EXISTS (SELECT 1 FROM moderation_actions u WHERE u.target_pubkey = lower(m.target_pubkey)
                 AND ((u.action = 'unban' AND u.created_at >= b.created_at) OR (u.action = 'ban' AND u.created_at > m.created_at))))
             THEN 'LIFTS A BAN' ELSE 'nothing: no ban for it to lift' END
           WHEN 'unmute' THEN CASE WHEN EXISTS (SELECT 1 FROM moderation_actions b
             WHERE lower(b.target_pubkey) = lower(m.target_pubkey) AND b.action = 'mute' AND b.created_at <= m.created_at
               AND NOT EXISTS (SELECT 1 FROM moderation_actions u WHERE u.target_pubkey = lower(m.target_pubkey)
                 AND ((u.action = 'unmute' AND u.created_at >= b.created_at) OR (u.action = 'mute' AND u.created_at > m.created_at))))
             THEN 'LIFTS A MUTE' ELSE 'nothing: no mute for it to lift' END
           ELSE 'nothing: a ' || m.action || ' blocks nobody' END,
         json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey, 'performed_by', m.performed_by,
           'reason', m.reason, 'expires_at', m.expires_at, 'event_id', m.event_id, 'created_at', m.created_at)
  FROM moderation_actions m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  SELECT 'mod_reports:' || m.id, lower(m.target_pubkey), 'files the report under the member',
         json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status, 'event_id', m.event_id,
           'created_at', m.created_at, 'actioned_by', m.actioned_by, 'actioned_at', m.actioned_at)
  FROM mod_reports m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  -- Only this column: the row also holds an encrypted key, which has no place in a log.
  SELECT 'instance_settings:' || m.id, lower(m.wot_referente_pubkey), 'respells the web-of-trust referente',
         json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey)
  FROM instance_settings m
  WHERE m.wot_referente_pubkey <> lower(m.wot_referente_pubkey)
)
INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at)
SELECT 'operator', 'pubkey_case_merge', p.member, p.target, p.stored, NULL,
       p.effect || ' (review ' || r.id || ': ' || r.reason || ')', CAST(strftime('%s', 'now') AS INTEGER)
FROM plan p JOIN pubkey_case_log r ON r.action = 'pubkey_case_reviewed' AND r.target_id = p.target
WHERE r.previous_value = p.stored AND r.new_value = p.effect AND trim(r.reason) NOT IN ('', '<why>')
  AND NOT EXISTS (
    SELECT 1 FROM pubkey_case_log a
    WHERE a.target_id = p.target AND a.id > r.id AND a.action IN ('pubkey_case_reviewed', 'pubkey_case_merge'));

INSERT INTO members (pubkey, is_admin, joined_via_invite_id, first_seen_at, created_at)
SELECT lower(m.pubkey), 0, m.joined_via_invite_id, m.first_seen_at, m.created_at
FROM members m
WHERE EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'members:' || m.pubkey)
ORDER BY m.created_at, m.pubkey
ON CONFLICT (pubkey) DO UPDATE SET created_at = min(members.created_at, excluded.created_at);

DELETE FROM members WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'members:' || members.pubkey);

-- A manual override outranks an entry imported from the referente's follow list.
INSERT INTO wot_entries (pubkey, added_at, source)
SELECT lower(w.pubkey), w.added_at, w.source
FROM wot_entries w
WHERE EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'wot_entries:' || w.pubkey)
ORDER BY w.added_at, w.pubkey
ON CONFLICT (pubkey) DO UPDATE SET source =
  CASE WHEN excluded.source = 'manual_override' THEN excluded.source ELSE wot_entries.source END;

DELETE FROM wot_entries WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'wot_entries:' || wot_entries.pubkey);

UPDATE moderation_actions SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'moderation_actions:' || moderation_actions.id);

UPDATE mod_reports SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'mod_reports:' || mod_reports.id);

UPDATE instance_settings SET wot_referente_pubkey = lower(wot_referente_pubkey)
WHERE wot_referente_pubkey <> lower(wot_referente_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'instance_settings:' || instance_settings.id);

UPDATE pubkey_case_log SET new_value = 'folded' WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND NOT EXISTS (SELECT 1 FROM members m WHERE 'members:' || m.pubkey = pubkey_case_log.target_id)
  AND NOT EXISTS (SELECT 1 FROM wot_entries m WHERE 'wot_entries:' || m.pubkey = pubkey_case_log.target_id)
  AND NOT EXISTS (SELECT 1 FROM moderation_actions m
    WHERE 'moderation_actions:' || m.id = pubkey_case_log.target_id AND m.target_pubkey <> lower(m.target_pubkey))
  AND NOT EXISTS (SELECT 1 FROM mod_reports m
    WHERE 'mod_reports:' || m.id = pubkey_case_log.target_id AND m.target_pubkey <> lower(m.target_pubkey))
  AND NOT EXISTS (SELECT 1 FROM instance_settings m
    WHERE 'instance_settings:' || m.id = pubkey_case_log.target_id AND m.wot_referente_pubkey <> lower(m.wot_referente_pubkey));
