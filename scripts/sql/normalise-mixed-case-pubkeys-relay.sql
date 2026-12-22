-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, after loading the reviewed list.
-- Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- THIS CAN MAKE A REMOVED MEMBER A MEMBER AGAIN, AND CAN BAN SOMEONE OR LIFT A BAN: a row stored under an
-- upper-case spelling does nothing until it is folded.
--
-- What a review is: the statement the dry run (mixed-case-pubkeys-plan-relay.sql) prints for a row, with a reason
-- written in. It holds the row as it was read and the effect it was read to have. This file refuses the rest: a
-- row with no review, one that changed since, one whose effect is another by now, and a review already used.
-- Refused rows stay as they are, and the dry run still lists them. Run without reviews, it changes nothing.
--
-- ONE ROW PER KEY AND TABLE IN EACH RUN, the oldest reviewed one: an effect is that of its row alone, on what is
-- stored now. For a key with several rows, repeat the dry run before the next one.
--
-- Relay database. Folds a reviewed whitelist row stored under a pubkey with upper-case letters into the lower-case
-- row of the same key (ADR-2014 D5 step 3), and lower-cases the target of a reviewed ban, mute, unban or unmute.
-- With no lower-case row, the row itself gets the lower-case key and loses any admin flag. With one, that row keeps
-- its values except:
--   cohorts           the union, its own first (D5)
--   added_at          the earlier (D5)
--   suspended_until, silenced, mod_actions_against   the more restrictive
--   user_notes        its own, else those of the row folded in
--
-- The record (admin_log, action 'pubkey_case_merge') is written first. Its previous_value holds the effect, the row, and
-- the lower-case row before and after, which is what undo-mixed-case-pubkeys-relay.sql needs. new_value is NULL until
-- the change is made, then 'folded'. Every statement compares the stored rows with the record, so a run that stopped
-- is finished by running it again, and only if nobody changed those rows, or what the change would do, in between.

-- Records of a run that stopped, whose rows or effect are no longer the ones recorded. They need a new review.
WITH plan (tbl, target, member, at, effect, stored, lower_before, lower_after) AS (
  SELECT 'whitelist', 'whitelist:' || m.pubkey, lower(m.pubkey), m.added_at,
         CASE WHEN l.pubkey IS NULL THEN 'BECOMES A MEMBER with ' || coalesce(m.cohorts, '[]')
              ELSE 'merges; gains ' || (
                SELECT json_group_array(j.value) FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END) j
                WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END) k WHERE k.value IS j.value)) END
         || CASE WHEN m.silenced > coalesce(l.silenced, 0) THEN '; silences' ELSE '' END
         || CASE WHEN m.suspended_until > coalesce(l.suspended_until, 0) THEN '; suspends until ' || m.suspended_until ELSE '' END,
         json_object('pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'cohorts', l.cohorts, 'added_at', l.added_at, 'added_by', l.added_by,
           'is_admin', l.is_admin, 'trust_level', l.trust_level, 'days_active', l.days_active,
           'posts_read', l.posts_read, 'posts_created', l.posts_created,
           'mod_actions_against', l.mod_actions_against, 'last_active_at', l.last_active_at,
           'trust_level_updated_at', l.trust_level_updated_at, 'suspended_until', l.suspended_until,
           'silenced', l.silenced, 'user_notes', l.user_notes, 'expires_at', l.expires_at) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'cohorts', m.cohorts, 'added_at', m.added_at,
           'added_by', m.added_by, 'is_admin', 0, 'trust_level', m.trust_level,
           'days_active', m.days_active, 'posts_read', m.posts_read,
           'posts_created', m.posts_created, 'mod_actions_against', m.mod_actions_against,
           'last_active_at', m.last_active_at, 'trust_level_updated_at', m.trust_level_updated_at,
           'suspended_until', m.suspended_until, 'silenced', m.silenced, 'user_notes', m.user_notes,
           'expires_at', m.expires_at)
         ELSE json_object('pubkey', l.pubkey,
           'cohorts', '' || (SELECT json_group_array(value) FROM (
             SELECT value FROM (
               SELECT value, key AS place FROM json_each(CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END)
               UNION ALL
               SELECT value, 1000000 + key FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END))
             GROUP BY value ORDER BY min(place))),
           'added_at', min(l.added_at, m.added_at), 'added_by', l.added_by, 'is_admin', l.is_admin,
           'trust_level', l.trust_level, 'days_active', l.days_active, 'posts_read', l.posts_read,
           'posts_created', l.posts_created,
           'mod_actions_against', coalesce(max(l.mod_actions_against, m.mod_actions_against), l.mod_actions_against, m.mod_actions_against),
           'last_active_at', l.last_active_at, 'trust_level_updated_at', l.trust_level_updated_at,
           'suspended_until', coalesce(max(l.suspended_until, m.suspended_until), l.suspended_until, m.suspended_until),
           'silenced', coalesce(max(l.silenced, m.silenced), l.silenced, m.silenced),
           'user_notes', coalesce(l.user_notes, m.user_notes), 'expires_at', l.expires_at) END
  FROM whitelist m LEFT JOIN whitelist l ON l.pubkey = lower(m.pubkey)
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
)
UPDATE admin_log SET new_value = 'abandoned: the row, the member or the effect changed'
WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM plan p WHERE p.target = admin_log.target_id AND p.stored = json_extract(admin_log.previous_value, '$.row')
      AND ((p.effect = json_extract(admin_log.previous_value, '$.effect') AND p.lower_before IS json_extract(admin_log.previous_value, '$.lower_before'))
        OR (json_extract(admin_log.previous_value, '$.lower_before') IS NOT NULL AND p.lower_before IS json_extract(admin_log.previous_value, '$.lower_after'))))
  AND NOT (EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = admin_log.target_pubkey AND admin_log.target_id LIKE 'whitelist:%'
      AND json_object('pubkey', l.pubkey, 'cohorts', l.cohorts, 'added_at', l.added_at, 'added_by', l.added_by,
           'is_admin', l.is_admin, 'trust_level', l.trust_level, 'days_active', l.days_active,
           'posts_read', l.posts_read, 'posts_created', l.posts_created,
           'mod_actions_against', l.mod_actions_against, 'last_active_at', l.last_active_at,
           'trust_level_updated_at', l.trust_level_updated_at, 'suspended_until', l.suspended_until,
           'silenced', l.silenced, 'user_notes', l.user_notes, 'expires_at', l.expires_at) = json_extract(admin_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM whitelist m WHERE 'whitelist:' || m.pubkey = admin_log.target_id))
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE 'moderation_actions:' || m.id = admin_log.target_id
      AND json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at)
        = json_set(json_extract(admin_log.previous_value, '$.row'), '$.target_pubkey', admin_log.target_pubkey)));

-- The work list. Only the newest review of a row counts, once, with a reason written in, and only while the row
-- and the effect are the ones it names. A key with an unfinished record waits for it.
WITH plan (tbl, target, member, at, effect, stored, lower_before, lower_after) AS (
  SELECT 'whitelist', 'whitelist:' || m.pubkey, lower(m.pubkey), m.added_at,
         CASE WHEN l.pubkey IS NULL THEN 'BECOMES A MEMBER with ' || coalesce(m.cohorts, '[]')
              ELSE 'merges; gains ' || (
                SELECT json_group_array(j.value) FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END) j
                WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END) k WHERE k.value IS j.value)) END
         || CASE WHEN m.silenced > coalesce(l.silenced, 0) THEN '; silences' ELSE '' END
         || CASE WHEN m.suspended_until > coalesce(l.suspended_until, 0) THEN '; suspends until ' || m.suspended_until ELSE '' END,
         json_object('pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at),
         CASE WHEN l.pubkey IS NOT NULL THEN json_object('pubkey', l.pubkey, 'cohorts', l.cohorts, 'added_at', l.added_at, 'added_by', l.added_by,
           'is_admin', l.is_admin, 'trust_level', l.trust_level, 'days_active', l.days_active,
           'posts_read', l.posts_read, 'posts_created', l.posts_created,
           'mod_actions_against', l.mod_actions_against, 'last_active_at', l.last_active_at,
           'trust_level_updated_at', l.trust_level_updated_at, 'suspended_until', l.suspended_until,
           'silenced', l.silenced, 'user_notes', l.user_notes, 'expires_at', l.expires_at) END,
         CASE WHEN l.pubkey IS NULL THEN json_object('pubkey', lower(m.pubkey), 'cohorts', m.cohorts, 'added_at', m.added_at,
           'added_by', m.added_by, 'is_admin', 0, 'trust_level', m.trust_level,
           'days_active', m.days_active, 'posts_read', m.posts_read,
           'posts_created', m.posts_created, 'mod_actions_against', m.mod_actions_against,
           'last_active_at', m.last_active_at, 'trust_level_updated_at', m.trust_level_updated_at,
           'suspended_until', m.suspended_until, 'silenced', m.silenced, 'user_notes', m.user_notes,
           'expires_at', m.expires_at)
         ELSE json_object('pubkey', l.pubkey,
           'cohorts', '' || (SELECT json_group_array(value) FROM (
             SELECT value FROM (
               SELECT value, key AS place FROM json_each(CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END)
               UNION ALL
               SELECT value, 1000000 + key FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END))
             GROUP BY value ORDER BY min(place))),
           'added_at', min(l.added_at, m.added_at), 'added_by', l.added_by, 'is_admin', l.is_admin,
           'trust_level', l.trust_level, 'days_active', l.days_active, 'posts_read', l.posts_read,
           'posts_created', l.posts_created,
           'mod_actions_against', coalesce(max(l.mod_actions_against, m.mod_actions_against), l.mod_actions_against, m.mod_actions_against),
           'last_active_at', l.last_active_at, 'trust_level_updated_at', l.trust_level_updated_at,
           'suspended_until', coalesce(max(l.suspended_until, m.suspended_until), l.suspended_until, m.suspended_until),
           'silenced', coalesce(max(l.silenced, m.silenced), l.silenced, m.silenced),
           'user_notes', coalesce(l.user_notes, m.user_notes), 'expires_at', l.expires_at) END
  FROM whitelist m LEFT JOIN whitelist l ON l.pubkey = lower(m.pubkey)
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
)
INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at)
SELECT 'operator', 'pubkey_case_merge', member, target,
       json_object('effect', effect, 'row', json(stored), 'lower_before', json(lower_before), 'lower_after', json(lower_after)),
       NULL, effect || ' (review ' || review || ': ' || why || ')', CAST(strftime('%s', 'now') AS INTEGER)
FROM (
  SELECT p.*, r.id AS review, r.reason AS why, row_number() OVER (PARTITION BY p.tbl, p.member ORDER BY p.at, p.target) AS turn
  FROM plan p JOIN admin_log r ON r.action = 'pubkey_case_reviewed' AND r.target_id = p.target
  WHERE r.previous_value = p.stored AND r.new_value = p.effect AND trim(r.reason) NOT IN ('', '<why>')
    AND NOT EXISTS (
      SELECT 1 FROM admin_log a
      WHERE a.target_id = p.target AND a.id > r.id AND a.action IN ('pubkey_case_reviewed', 'pubkey_case_merge'))
    AND NOT EXISTS (
      SELECT 1 FROM admin_log a
      WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = p.member
        AND a.target_id LIKE p.tbl || ':%'))
WHERE turn = 1;

-- whitelist: a key with no lower-case row. One statement, so there is no half of it.
UPDATE whitelist SET pubkey = lower(pubkey), is_admin = 0
WHERE pubkey <> lower(pubkey)
  AND NOT EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = lower(whitelist.pubkey))
  AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'whitelist:' || whitelist.pubkey
    AND json_extract(a.previous_value, '$.lower_before') IS NULL
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', whitelist.pubkey, 'cohorts', whitelist.cohorts, 'added_at', whitelist.added_at,
           'added_by', whitelist.added_by, 'is_admin', whitelist.is_admin,
           'trust_level', whitelist.trust_level, 'days_active', whitelist.days_active,
           'posts_read', whitelist.posts_read, 'posts_created', whitelist.posts_created,
           'mod_actions_against', whitelist.mod_actions_against,
           'last_active_at', whitelist.last_active_at,
           'trust_level_updated_at', whitelist.trust_level_updated_at,
           'suspended_until', whitelist.suspended_until, 'silenced', whitelist.silenced,
           'user_notes', whitelist.user_notes, 'expires_at', whitelist.expires_at));

-- whitelist: a key with one. It takes its recorded new values, then the other spelling goes.
UPDATE whitelist SET (cohorts, added_at, mod_actions_against, suspended_until, silenced, user_notes) = (
    SELECT json_extract(a.previous_value, '$.lower_after.cohorts'), json_extract(a.previous_value, '$.lower_after.added_at'), json_extract(a.previous_value, '$.lower_after.mod_actions_against'), json_extract(a.previous_value, '$.lower_after.suspended_until'), json_extract(a.previous_value, '$.lower_after.silenced'), json_extract(a.previous_value, '$.lower_after.user_notes')
    FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = whitelist.pubkey AND a.target_id LIKE 'whitelist:%')
WHERE EXISTS (SELECT 1 FROM admin_log a JOIN whitelist m ON a.target_id = 'whitelist:' || m.pubkey
  WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_pubkey = whitelist.pubkey
    AND json_extract(a.previous_value, '$.row') = json_object('pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at)
    AND json_extract(a.previous_value, '$.lower_before') = json_object('pubkey', whitelist.pubkey, 'cohorts', whitelist.cohorts, 'added_at', whitelist.added_at,
           'added_by', whitelist.added_by, 'is_admin', whitelist.is_admin,
           'trust_level', whitelist.trust_level, 'days_active', whitelist.days_active,
           'posts_read', whitelist.posts_read, 'posts_created', whitelist.posts_created,
           'mod_actions_against', whitelist.mod_actions_against,
           'last_active_at', whitelist.last_active_at,
           'trust_level_updated_at', whitelist.trust_level_updated_at,
           'suspended_until', whitelist.suspended_until, 'silenced', whitelist.silenced,
           'user_notes', whitelist.user_notes, 'expires_at', whitelist.expires_at));

DELETE FROM whitelist WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM admin_log a JOIN whitelist l ON l.pubkey = a.target_pubkey
    WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL AND a.target_id = 'whitelist:' || whitelist.pubkey
      AND json_extract(a.previous_value, '$.row') = json_object('pubkey', whitelist.pubkey, 'cohorts', whitelist.cohorts, 'added_at', whitelist.added_at,
           'added_by', whitelist.added_by, 'is_admin', whitelist.is_admin,
           'trust_level', whitelist.trust_level, 'days_active', whitelist.days_active,
           'posts_read', whitelist.posts_read, 'posts_created', whitelist.posts_created,
           'mod_actions_against', whitelist.mod_actions_against,
           'last_active_at', whitelist.last_active_at,
           'trust_level_updated_at', whitelist.trust_level_updated_at,
           'suspended_until', whitelist.suspended_until, 'silenced', whitelist.silenced,
           'user_notes', whitelist.user_notes, 'expires_at', whitelist.expires_at)
      AND json_extract(a.previous_value, '$.lower_after') = json_object('pubkey', l.pubkey, 'cohorts', l.cohorts, 'added_at', l.added_at, 'added_by', l.added_by,
           'is_admin', l.is_admin, 'trust_level', l.trust_level, 'days_active', l.days_active,
           'posts_read', l.posts_read, 'posts_created', l.posts_created,
           'mod_actions_against', l.mod_actions_against, 'last_active_at', l.last_active_at,
           'trust_level_updated_at', l.trust_level_updated_at, 'suspended_until', l.suspended_until,
           'silenced', l.silenced, 'user_notes', l.user_notes, 'expires_at', l.expires_at));

-- The ban gate looks a member up in lower case, so an action stored against an upper-case key is not enforced.
UPDATE moderation_actions SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'moderation_actions:' || moderation_actions.id
    AND json_extract(a.previous_value, '$.row') = json_object('id', moderation_actions.id, 'action', moderation_actions.action,
           'target_pubkey', moderation_actions.target_pubkey,
           'performed_by', moderation_actions.performed_by, 'reason', moderation_actions.reason,
           'expires_at', moderation_actions.expires_at, 'event_id', moderation_actions.event_id,
           'created_at', moderation_actions.created_at));

UPDATE admin_log SET new_value = 'folded' WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND (EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = admin_log.target_pubkey AND admin_log.target_id LIKE 'whitelist:%'
      AND json_object('pubkey', l.pubkey, 'cohorts', l.cohorts, 'added_at', l.added_at, 'added_by', l.added_by,
           'is_admin', l.is_admin, 'trust_level', l.trust_level, 'days_active', l.days_active,
           'posts_read', l.posts_read, 'posts_created', l.posts_created,
           'mod_actions_against', l.mod_actions_against, 'last_active_at', l.last_active_at,
           'trust_level_updated_at', l.trust_level_updated_at, 'suspended_until', l.suspended_until,
           'silenced', l.silenced, 'user_notes', l.user_notes, 'expires_at', l.expires_at) = json_extract(admin_log.previous_value, '$.lower_after')
      AND NOT EXISTS (SELECT 1 FROM whitelist m WHERE 'whitelist:' || m.pubkey = admin_log.target_id))
    OR EXISTS (SELECT 1 FROM moderation_actions m WHERE 'moderation_actions:' || m.id = admin_log.target_id
      AND json_object('id', m.id, 'action', m.action, 'target_pubkey', m.target_pubkey,
           'performed_by', m.performed_by, 'reason', m.reason, 'expires_at', m.expires_at,
           'event_id', m.event_id, 'created_at', m.created_at)
        = json_set(json_extract(admin_log.previous_value, '$.row'), '$.target_pubkey', admin_log.target_pubkey)));
