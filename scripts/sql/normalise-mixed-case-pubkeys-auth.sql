-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, after loading the reviewed list.
-- Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- What a review is: the statement the dry run (mixed-case-pubkeys-plan-auth.sql) prints for a row, with a reason
-- written in. It holds the row as it was read and the effect it was read to have. This file refuses the rest: a
-- row with no review, one that changed since, one whose effect is another by now, and a review already used.
-- Refused rows stay as they are, and the dry run still lists them. Run without reviews, it changes nothing.
--
-- ONE ROW PER KEY AND TABLE IN EACH RUN, the oldest reviewed one: an effect is that of its row alone, on what is
-- stored now. For a key with several rows, repeat the dry run before the next one.
--
-- Auth database. The same fold for the tables an admin's typed key reached. As in the relay file, an
-- admin flag is never raised (members.is_admin confers nothing by itself; the relay whitelist decides).
-- The record goes to pubkey_case_log, the table this database gets from mixed-case-pubkeys-log-auth.sql because it
-- has no admin_log.
--
-- The record (pubkey_case_log, action 'pubkey_case_merge') is written first. Its previous_value holds the effect, the row, and
-- the lower-case row before and after, which is what undo-mixed-case-pubkeys-auth.sql needs. new_value is NULL until
-- the change is made, then 'folded'. Every statement compares the stored rows with the record, so a run that stopped
-- is finished by running it again, and only if nobody changed those rows, or what the change would do, in between.

-- Records of a run that stopped, whose rows or effect are no longer the ones recorded. They need a new review.
WITH plan (tbl, target, member, at, effect, stored, lower_before, lower_after) AS (
  SELECT 'members', 'members:' || m.pubkey, lower(m.pubkey), m.created_at,
         CASE WHEN l.pubkey IS NULL THEN 'adds a member record' ELSE 'merges the member record' END,
         json_object('pubkey', m.pubkey, 'is_admin', m.is_admin,
           'joined_via_invite_id', m.joined_via_invite_id, 'first_seen_at', m.first_seen_at,
           'created_at', m.created_at),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', l.created_at) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'is_admin', 0, 'joined_via_invite_id', m.joined_via_invite_id,
           'first_seen_at', m.first_seen_at, 'created_at', m.created_at)
         ELSE json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', min(l.created_at, m.created_at)) END
  FROM members m LEFT JOIN members l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'wot_entries', 'wot_entries:' || m.pubkey, lower(m.pubkey), m.added_at,
         CASE WHEN l.pubkey IS NULL THEN 'ADDS TO THE WEB OF TRUST as ' || m.source
              WHEN m.source = 'manual_override' AND l.source <> m.source THEN 'MAKES THE WEB-OF-TRUST ENTRY a manual_override'
              ELSE 'nothing: the entry is there' END,
         json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'added_at', l.added_at, 'source', l.source) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'added_at', m.added_at, 'source', m.source)
         ELSE json_object('pubkey', l.pubkey, 'added_at', l.added_at,
           'source', CASE WHEN m.source = 'manual_override' THEN m.source ELSE l.source END) END
  FROM wot_entries m LEFT JOIN wot_entries l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'moderation_actions', 'moderation_actions:' || m.id, m.member, m.created_at,
         CASE WHEN m.was = m.becomes THEN 'nothing: stays ' || m.was
              ELSE CASE m.action WHEN 'ban' THEN 'BANS' WHEN 'mute' THEN 'MUTES'
                                 WHEN 'unban' THEN 'LIFTS A BAN' ELSE 'LIFTS A MUTE' END
                   || ': was ' || m.was || '; becomes ' || m.becomes END,
         json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at),
         NULL, NULL
  FROM (
    SELECT m.*, lower(m.target_pubkey) AS member,
           (SELECT CASE WHEN max(CASE WHEN x.action = 'ban' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unban' THEN x.created_at END), -1) THEN 'banned' ELSE 'not banned' END
             || CASE WHEN max(CASE WHEN x.action = 'mute' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unmute' THEN x.created_at END), -1)
                THEN CASE WHEN max(x.action = 'mute' AND x.expires_at IS NULL) THEN ', muted for good'
                     ELSE ', muted until ' || max(CASE WHEN x.action = 'mute' THEN x.expires_at END) END
                ELSE ', not muted' END
             FROM moderation_actions x WHERE x.target_pubkey = lower(m.target_pubkey)) AS was,
           (SELECT CASE WHEN max(CASE WHEN x.action = 'ban' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unban' THEN x.created_at END), -1) THEN 'banned' ELSE 'not banned' END
             || CASE WHEN max(CASE WHEN x.action = 'mute' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unmute' THEN x.created_at END), -1)
                THEN CASE WHEN max(x.action = 'mute' AND x.expires_at IS NULL) THEN ', muted for good'
                     ELSE ', muted until ' || max(CASE WHEN x.action = 'mute' THEN x.expires_at END) END
                ELSE ', not muted' END
             FROM moderation_actions x WHERE x.target_pubkey = lower(m.target_pubkey) OR x.id = m.id) AS becomes
    FROM moderation_actions m
    WHERE m.target_pubkey <> lower(m.target_pubkey)) m
  UNION ALL
  SELECT 'mod_reports', 'mod_reports:' || m.id, lower(m.target_pubkey), m.created_at, 'files the report under the member',
         json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status,
           'event_id', m.event_id, 'created_at', m.created_at, 'actioned_by', m.actioned_by,
           'actioned_at', m.actioned_at),
         NULL, NULL
  FROM mod_reports m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  -- Only this column: the row also holds an encrypted key, which has no place in a log.
  SELECT 'instance_settings', 'instance_settings:' || m.id, lower(m.wot_referente_pubkey), 0, 'respells the web-of-trust referente',
         json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey),
         NULL, NULL
  FROM instance_settings m
  WHERE m.wot_referente_pubkey <> lower(m.wot_referente_pubkey)
)
UPDATE pubkey_case_log SET new_value = 'abandoned: the row, the member or the effect changed'
WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM plan p WHERE p.target = pubkey_case_log.target_id AND p.stored = json_extract(pubkey_case_log.previous_value, '$.row')
      AND ((p.effect = json_extract(pubkey_case_log.previous_value, '$.effect') AND p.lower_before IS json_extract(pubkey_case_log.previous_value, '$.lower_before'))
        OR (json_extract(pubkey_case_log.previous_value, '$.lower_before') IS NOT NULL AND p.lower_before IS json_extract(pubkey_case_log.previous_value, '$.lower_after'))))
  AND NOT (EXISTS (SELECT 1 FROM members l WHERE l.pubkey = pubkey_case_log.target_pubkey AND pubkey_case_log.target_id LIKE 'members:%'
      AND json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', l.created_at) = json_extract(pubkey_case_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM members m WHERE 'members:' || m.pubkey = pubkey_case_log.target_id))
    OR EXISTS (SELECT 1 FROM wot_entries l WHERE l.pubkey = pubkey_case_log.target_pubkey AND pubkey_case_log.target_id LIKE 'wot_entries:%'
      AND json_object('pubkey', l.pubkey, 'added_at', l.added_at, 'source', l.source) = json_extract(pubkey_case_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM wot_entries m WHERE 'wot_entries:' || m.pubkey = pubkey_case_log.target_id))
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE 'moderation_actions:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.target_pubkey', pubkey_case_log.target_pubkey))
    OR EXISTS (SELECT 1 FROM mod_reports m WHERE 'mod_reports:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status,
           'event_id', m.event_id, 'created_at', m.created_at, 'actioned_by', m.actioned_by,
           'actioned_at', m.actioned_at)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.target_pubkey', pubkey_case_log.target_pubkey))
    OR EXISTS (SELECT 1 FROM instance_settings m WHERE 'instance_settings:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.wot_referente_pubkey', pubkey_case_log.target_pubkey)));

-- The work list. Only the newest review of a row counts, once, with a reason written in, and only while the row
-- and the effect are the ones it names. A key with an unfinished record waits for it.
WITH plan (tbl, target, member, at, effect, stored, lower_before, lower_after) AS (
  SELECT 'members', 'members:' || m.pubkey, lower(m.pubkey), m.created_at,
         CASE WHEN l.pubkey IS NULL THEN 'adds a member record' ELSE 'merges the member record' END,
         json_object('pubkey', m.pubkey, 'is_admin', m.is_admin,
           'joined_via_invite_id', m.joined_via_invite_id, 'first_seen_at', m.first_seen_at,
           'created_at', m.created_at),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', l.created_at) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'is_admin', 0, 'joined_via_invite_id', m.joined_via_invite_id,
           'first_seen_at', m.first_seen_at, 'created_at', m.created_at)
         ELSE json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', min(l.created_at, m.created_at)) END
  FROM members m LEFT JOIN members l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'wot_entries', 'wot_entries:' || m.pubkey, lower(m.pubkey), m.added_at,
         CASE WHEN l.pubkey IS NULL THEN 'ADDS TO THE WEB OF TRUST as ' || m.source
              WHEN m.source = 'manual_override' AND l.source <> m.source THEN 'MAKES THE WEB-OF-TRUST ENTRY a manual_override'
              ELSE 'nothing: the entry is there' END,
         json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'added_at', l.added_at, 'source', l.source) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'added_at', m.added_at, 'source', m.source)
         ELSE json_object('pubkey', l.pubkey, 'added_at', l.added_at,
           'source', CASE WHEN m.source = 'manual_override' THEN m.source ELSE l.source END) END
  FROM wot_entries m LEFT JOIN wot_entries l ON l.pubkey = lower(m.pubkey)
  WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  UNION ALL
  SELECT 'moderation_actions', 'moderation_actions:' || m.id, m.member, m.created_at,
         CASE WHEN m.was = m.becomes THEN 'nothing: stays ' || m.was
              ELSE CASE m.action WHEN 'ban' THEN 'BANS' WHEN 'mute' THEN 'MUTES'
                                 WHEN 'unban' THEN 'LIFTS A BAN' ELSE 'LIFTS A MUTE' END
                   || ': was ' || m.was || '; becomes ' || m.becomes END,
         json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at),
         NULL, NULL
  FROM (
    SELECT m.*, lower(m.target_pubkey) AS member,
           (SELECT CASE WHEN max(CASE WHEN x.action = 'ban' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unban' THEN x.created_at END), -1) THEN 'banned' ELSE 'not banned' END
             || CASE WHEN max(CASE WHEN x.action = 'mute' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unmute' THEN x.created_at END), -1)
                THEN CASE WHEN max(x.action = 'mute' AND x.expires_at IS NULL) THEN ', muted for good'
                     ELSE ', muted until ' || max(CASE WHEN x.action = 'mute' THEN x.expires_at END) END
                ELSE ', not muted' END
             FROM moderation_actions x WHERE x.target_pubkey = lower(m.target_pubkey)) AS was,
           (SELECT CASE WHEN max(CASE WHEN x.action = 'ban' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unban' THEN x.created_at END), -1) THEN 'banned' ELSE 'not banned' END
             || CASE WHEN max(CASE WHEN x.action = 'mute' THEN x.created_at END)
                      > coalesce(max(CASE WHEN x.action = 'unmute' THEN x.created_at END), -1)
                THEN CASE WHEN max(x.action = 'mute' AND x.expires_at IS NULL) THEN ', muted for good'
                     ELSE ', muted until ' || max(CASE WHEN x.action = 'mute' THEN x.expires_at END) END
                ELSE ', not muted' END
             FROM moderation_actions x WHERE x.target_pubkey = lower(m.target_pubkey) OR x.id = m.id) AS becomes
    FROM moderation_actions m
    WHERE m.target_pubkey <> lower(m.target_pubkey)) m
  UNION ALL
  SELECT 'mod_reports', 'mod_reports:' || m.id, lower(m.target_pubkey), m.created_at, 'files the report under the member',
         json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status,
           'event_id', m.event_id, 'created_at', m.created_at, 'actioned_by', m.actioned_by,
           'actioned_at', m.actioned_at),
         NULL, NULL
  FROM mod_reports m
  WHERE m.target_pubkey <> lower(m.target_pubkey)
  UNION ALL
  -- Only this column: the row also holds an encrypted key, which has no place in a log.
  SELECT 'instance_settings', 'instance_settings:' || m.id, lower(m.wot_referente_pubkey), 0, 'respells the web-of-trust referente',
         json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey),
         NULL, NULL
  FROM instance_settings m
  WHERE m.wot_referente_pubkey <> lower(m.wot_referente_pubkey)
)
INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at)
SELECT 'operator', 'pubkey_case_merge', member, target,
       json_object('effect', effect, 'row', json(stored), 'lower_before', json(lower_before), 'lower_after', json(lower_after)),
       NULL, effect || ' (review ' || review || ': ' || why || ')', CAST(strftime('%s', 'now') AS INTEGER)
FROM (
  SELECT p.*, r.id AS review, r.reason AS why, row_number() OVER (PARTITION BY p.tbl, p.member ORDER BY p.at, p.target) AS turn
  FROM plan p JOIN pubkey_case_log r ON r.action = 'pubkey_case_reviewed' AND r.target_id = p.target
  WHERE r.previous_value = p.stored AND r.new_value = p.effect AND trim(r.reason) NOT IN ('', '<why>')
    AND NOT EXISTS (
      SELECT 1 FROM pubkey_case_log a
      WHERE a.target_id = p.target AND a.id > r.id AND a.action IN ('pubkey_case_reviewed', 'pubkey_case_merge'))
    AND NOT EXISTS (
      SELECT 1 FROM pubkey_case_log a
      WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = p.member
        AND a.target_id LIKE p.tbl || ':%'))
WHERE turn = 1;

-- members: a key with no lower-case row. One statement, so there is no half of it.
UPDATE members SET pubkey = lower(pubkey), is_admin = 0
WHERE pubkey <> lower(pubkey)
  AND NOT EXISTS (SELECT 1 FROM members l WHERE l.pubkey = lower(members.pubkey))
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'members:' || members.pubkey
    AND json_extract(a.previous_value, '$.lower_before') IS NULL
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', members.pubkey, 'is_admin', members.is_admin,
           'joined_via_invite_id', members.joined_via_invite_id,
           'first_seen_at', members.first_seen_at, 'created_at', members.created_at));

-- members: a key with one. It takes its recorded new values, then the other spelling goes.
UPDATE members SET (created_at) = (
    SELECT json_extract(a.previous_value, '$.lower_after.created_at')
    FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = members.pubkey AND a.target_id LIKE 'members:%')
WHERE EXISTS (SELECT 1 FROM pubkey_case_log a JOIN members m ON a.target_id = 'members:' || m.pubkey
  WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = members.pubkey
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', m.pubkey, 'is_admin', m.is_admin,
           'joined_via_invite_id', m.joined_via_invite_id, 'first_seen_at', m.first_seen_at,
           'created_at', m.created_at)
    AND json_extract(a.previous_value, '$.lower_before') = json_object('pubkey', members.pubkey, 'is_admin', members.is_admin,
           'joined_via_invite_id', members.joined_via_invite_id,
           'first_seen_at', members.first_seen_at, 'created_at', members.created_at));

DELETE FROM members WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a JOIN members l ON l.pubkey = a.target_pubkey
    WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'members:' || members.pubkey
      AND json_extract(a.previous_value, '$.row') = json_object('pubkey', members.pubkey, 'is_admin', members.is_admin,
           'joined_via_invite_id', members.joined_via_invite_id,
           'first_seen_at', members.first_seen_at, 'created_at', members.created_at)
      AND json_extract(a.previous_value, '$.lower_after') = json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', l.created_at));

-- wot_entries: a key with no lower-case row. One statement, so there is no half of it.
UPDATE wot_entries SET pubkey = lower(pubkey)
WHERE pubkey <> lower(pubkey)
  AND NOT EXISTS (SELECT 1 FROM wot_entries l WHERE l.pubkey = lower(wot_entries.pubkey))
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'wot_entries:' || wot_entries.pubkey
    AND json_extract(a.previous_value, '$.lower_before') IS NULL
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', wot_entries.pubkey, 'added_at', wot_entries.added_at,
           'source', wot_entries.source));

-- wot_entries: a key with one. It takes its recorded new values, then the other spelling goes.
UPDATE wot_entries SET (source) = (
    SELECT json_extract(a.previous_value, '$.lower_after.source')
    FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = wot_entries.pubkey AND a.target_id LIKE 'wot_entries:%')
WHERE EXISTS (SELECT 1 FROM pubkey_case_log a JOIN wot_entries m ON a.target_id = 'wot_entries:' || m.pubkey
  WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = wot_entries.pubkey
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', m.pubkey, 'added_at', m.added_at, 'source', m.source)
    AND json_extract(a.previous_value, '$.lower_before') = json_object('pubkey', wot_entries.pubkey, 'added_at', wot_entries.added_at,
           'source', wot_entries.source));

DELETE FROM wot_entries WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a JOIN wot_entries l ON l.pubkey = a.target_pubkey
    WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'wot_entries:' || wot_entries.pubkey
      AND json_extract(a.previous_value, '$.row') = json_object('pubkey', wot_entries.pubkey, 'added_at', wot_entries.added_at,
           'source', wot_entries.source)
      AND json_extract(a.previous_value, '$.lower_after') = json_object('pubkey', l.pubkey, 'added_at', l.added_at, 'source', l.source));

-- The ban gate looks a member up in lower case, so an action stored against an upper-case key is not enforced.
UPDATE moderation_actions SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'moderation_actions:' || moderation_actions.id
    AND json_extract(a.previous_value, '$.row') = json_object('id', moderation_actions.id, 'action', moderation_actions.action,
           'target_pubkey', moderation_actions.target_pubkey,
           'performed_by', moderation_actions.performed_by, 'reason', moderation_actions.reason,
           'expires_at', moderation_actions.expires_at, 'event_id', moderation_actions.event_id,
           'created_at', moderation_actions.created_at));

UPDATE mod_reports SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'mod_reports:' || mod_reports.id
    AND json_extract(a.previous_value, '$.row') = json_object('id', mod_reports.id, 'reporter_pubkey', mod_reports.reporter_pubkey,
           'target_event_id', mod_reports.target_event_id,
           'target_pubkey', mod_reports.target_pubkey, 'reason', mod_reports.reason,
           'status', mod_reports.status, 'event_id', mod_reports.event_id,
           'created_at', mod_reports.created_at, 'actioned_by', mod_reports.actioned_by,
           'actioned_at', mod_reports.actioned_at));

UPDATE instance_settings SET wot_referente_pubkey = lower(wot_referente_pubkey) WHERE wot_referente_pubkey <> lower(wot_referente_pubkey)
  AND EXISTS (SELECT 1 FROM pubkey_case_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'instance_settings:' || instance_settings.id
    AND json_extract(a.previous_value, '$.row') = json_object('id', instance_settings.id,
           'wot_referente_pubkey', instance_settings.wot_referente_pubkey));

UPDATE pubkey_case_log SET new_value = 'folded' WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND (EXISTS (SELECT 1 FROM members l WHERE l.pubkey = pubkey_case_log.target_pubkey AND pubkey_case_log.target_id LIKE 'members:%'
      AND json_object('pubkey', l.pubkey, 'is_admin', l.is_admin,
           'joined_via_invite_id', l.joined_via_invite_id, 'first_seen_at', l.first_seen_at,
           'created_at', l.created_at) = json_extract(pubkey_case_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM members m WHERE 'members:' || m.pubkey = pubkey_case_log.target_id))
    OR EXISTS (SELECT 1 FROM wot_entries l WHERE l.pubkey = pubkey_case_log.target_pubkey AND pubkey_case_log.target_id LIKE 'wot_entries:%'
      AND json_object('pubkey', l.pubkey, 'added_at', l.added_at, 'source', l.source) = json_extract(pubkey_case_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM wot_entries m WHERE 'wot_entries:' || m.pubkey = pubkey_case_log.target_id))
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE 'moderation_actions:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.target_pubkey', pubkey_case_log.target_pubkey))
    OR EXISTS (SELECT 1 FROM mod_reports m WHERE 'mod_reports:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'reporter_pubkey', m.reporter_pubkey, 'target_event_id', m.target_event_id,
           'target_pubkey', m.target_pubkey, 'reason', m.reason, 'status', m.status,
           'event_id', m.event_id, 'created_at', m.created_at, 'actioned_by', m.actioned_by,
           'actioned_at', m.actioned_at)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.target_pubkey', pubkey_case_log.target_pubkey))
    OR EXISTS (SELECT 1 FROM instance_settings m WHERE 'instance_settings:' || m.id = pubkey_case_log.target_id
      AND json_object('id', m.id, 'wot_referente_pubkey', m.wot_referente_pubkey)
        = json_set(json_extract(pubkey_case_log.previous_value, '$.row'), '$.wot_referente_pubkey', pubkey_case_log.target_pubkey)));
