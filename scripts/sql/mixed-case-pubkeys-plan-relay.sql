-- Read-only: the dry run of normalise-mixed-case-pubkeys-relay.sql, and like any SELECT it writes nothing.
-- Relay database.
--
-- One row for every row the fold could change: what would happen (effect), the row as it is stored, and the
-- statement that records its review (review_sql). The fold changes only what a review names, as it was when it
-- was read. No rows means there is nothing to do. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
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
SELECT effect, target, stored,
  'INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at) VALUES (''operator'', ''pubkey_case_reviewed'', '
    || quote(member) || ', ' || quote(target) || ', ' || quote(stored) || ', ' || quote(effect)
    || ', ''<why>'', CAST(strftime(''%s'', ''now'') AS INTEGER));' AS review_sql
FROM plan ORDER BY member, target;
