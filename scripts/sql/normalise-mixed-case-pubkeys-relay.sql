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
-- Relay database. Folds each reviewed whitelist row stored under a pubkey with upper-case letters into
-- the lower-case row of the same key (ADR-2014 D5 step 3), and lower-cases the target of each reviewed ban,
-- mute, unban and unmute. The rules for a whitelist row:
--   cohorts           the union, those of the lower-case row first (D5)
--   added_at          the earliest (D5)
--   is_admin          never raised: the lower-case row's value, 0 when there was none
--   expires_at        the lower-case row's; without one, that of the oldest mixed-case row
--   suspended_until, silenced, mod_actions_against   the most restrictive of all
--   user_notes        the lower-case row's, else the oldest one present
--   everything else   the lower-case row's; without one, that of the oldest mixed-case row
-- Every row it changes is first kept whole in admin_log (action 'pubkey_case_merge', the row in previous_value,
-- the effect and the review in reason). new_value is NULL until the change is made, then 'folded'.
-- Running the file twice changes nothing the second time, and a run that stopped part way is
-- finished by running it again.

-- A row that changed after a cut-short run logged it is not folded: it needs a new review.
WITH plan (target, member, effect, stored) AS (
  SELECT 'whitelist:' || m.pubkey, lower(m.pubkey),
         CASE WHEN l.pubkey IS NULL THEN 'BECOMES A MEMBER with ' || coalesce(m.cohorts, '[]')
              ELSE 'merges; gains ' || (
                SELECT json_group_array(j.value)
                FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END) j
                WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(
                    CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END) k
                  WHERE k.value IS j.value)) END
         || CASE WHEN m.silenced > coalesce(l.silenced, 0) THEN '; silences' ELSE '' END
         || CASE WHEN m.suspended_until > coalesce(l.suspended_until, 0) THEN '; suspends until ' || m.suspended_until ELSE '' END,
         json_object(
           'pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at)
  FROM whitelist m LEFT JOIN whitelist l ON l.pubkey = lower(m.pubkey)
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
)
UPDATE admin_log SET new_value = 'abandoned: the row changed'
WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND EXISTS (SELECT 1 FROM plan p WHERE p.target = admin_log.target_id AND p.stored <> admin_log.previous_value);

-- The work list. Only the newest review of a row counts, once, with a reason written in, and only while the row
-- and the effect are the ones it names.
WITH plan (target, member, effect, stored) AS (
  SELECT 'whitelist:' || m.pubkey, lower(m.pubkey),
         CASE WHEN l.pubkey IS NULL THEN 'BECOMES A MEMBER with ' || coalesce(m.cohorts, '[]')
              ELSE 'merges; gains ' || (
                SELECT json_group_array(j.value)
                FROM json_each(CASE WHEN json_valid(m.cohorts) AND json_type(m.cohorts) = 'array' THEN m.cohorts ELSE '[]' END) j
                WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(
                    CASE WHEN json_valid(l.cohorts) AND json_type(l.cohorts) = 'array' THEN l.cohorts ELSE '[]' END) k
                  WHERE k.value IS j.value)) END
         || CASE WHEN m.silenced > coalesce(l.silenced, 0) THEN '; silences' ELSE '' END
         || CASE WHEN m.suspended_until > coalesce(l.suspended_until, 0) THEN '; suspends until ' || m.suspended_until ELSE '' END,
         json_object(
           'pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
           'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
           'posts_read', m.posts_read, 'posts_created', m.posts_created,
           'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
           'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
           'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at)
  FROM whitelist m LEFT JOIN whitelist l ON l.pubkey = lower(m.pubkey)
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
)
INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at)
SELECT 'operator', 'pubkey_case_merge', p.member, p.target, p.stored, NULL,
       p.effect || ' (review ' || r.id || ': ' || r.reason || ')', CAST(strftime('%s', 'now') AS INTEGER)
FROM plan p JOIN admin_log r ON r.action = 'pubkey_case_reviewed' AND r.target_id = p.target
WHERE r.previous_value = p.stored AND r.new_value = p.effect AND trim(r.reason) NOT IN ('', '<why>')
  AND NOT EXISTS (
    SELECT 1 FROM admin_log a
    WHERE a.target_id = p.target AND a.id > r.id AND a.action IN ('pubkey_case_reviewed', 'pubkey_case_merge'));

-- A lower-case row for every key that has only mixed-case ones, from the oldest of them.
INSERT INTO whitelist (pubkey, cohorts, added_at, added_by, is_admin, trust_level, days_active,
                       posts_read, posts_created, mod_actions_against, last_active_at,
                       trust_level_updated_at, suspended_until, silenced, user_notes, expires_at)
SELECT lower(m.pubkey), m.cohorts, m.added_at, m.added_by, 0, m.trust_level, m.days_active,
       m.posts_read, m.posts_created, m.mod_actions_against, m.last_active_at,
       m.trust_level_updated_at, m.suspended_until, m.silenced, m.user_notes, m.expires_at
FROM whitelist m
WHERE NOT EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = lower(m.pubkey))
  AND m.pubkey = (
    SELECT o.pubkey FROM whitelist o WHERE lower(o.pubkey) = lower(m.pubkey)
      AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || o.pubkey)
    ORDER BY o.added_at, o.pubkey LIMIT 1);

UPDATE whitelist SET
  cohorts = (
    SELECT json_group_array(value) FROM (
      SELECT j.value AS value
      FROM whitelist g,
           json_each(CASE WHEN json_valid(g.cohorts) AND json_type(g.cohorts) = 'array'
                          THEN g.cohorts ELSE '[]' END) j
      WHERE lower(g.pubkey) = whitelist.pubkey AND (g.pubkey = whitelist.pubkey OR EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || g.pubkey))
      GROUP BY j.value
      ORDER BY min(CASE WHEN g.pubkey = whitelist.pubkey THEN 0 ELSE 1 END), min(g.added_at), min(j.key))),
  (added_at, suspended_until, silenced, mod_actions_against) = (
    SELECT min(g.added_at), max(g.suspended_until), max(g.silenced), max(g.mod_actions_against)
    FROM whitelist g
    WHERE lower(g.pubkey) = whitelist.pubkey AND (g.pubkey = whitelist.pubkey OR EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || g.pubkey))),
  user_notes = coalesce(user_notes, (
    SELECT g.user_notes FROM whitelist g
    WHERE lower(g.pubkey) = whitelist.pubkey AND g.user_notes IS NOT NULL
      AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || g.pubkey)
    ORDER BY g.added_at, g.pubkey LIMIT 1))
WHERE pubkey = lower(pubkey)
  AND EXISTS (SELECT 1 FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey AND g.pubkey <> whitelist.pubkey
    AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || g.pubkey));

DELETE FROM whitelist WHERE pubkey <> lower(pubkey)
  AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'whitelist:' || whitelist.pubkey);

-- The relay's ban gate looks a member up in lower case, so an action stored against an upper-case key is
-- not enforced. The newest action per member and kind decides, as for any other row.
UPDATE moderation_actions SET target_pubkey = lower(target_pubkey) WHERE target_pubkey <> lower(target_pubkey)
  AND EXISTS (SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.new_value IS NULL
    AND a.target_id = 'moderation_actions:' || moderation_actions.id);

UPDATE admin_log SET new_value = 'folded' WHERE action = 'pubkey_case_merge' AND new_value IS NULL
  AND NOT EXISTS (SELECT 1 FROM whitelist m WHERE 'whitelist:' || m.pubkey = admin_log.target_id)
  AND NOT EXISTS (SELECT 1 FROM moderation_actions m
    WHERE 'moderation_actions:' || m.id = admin_log.target_id AND m.target_pubkey <> lower(m.target_pubkey));
