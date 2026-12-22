-- Read-only: the dry run of normalise-mixed-case-pubkeys-relay.sql, and like any SELECT it writes nothing.
-- Relay database.
--
-- One row for every row the fold could change: what would happen (effect), the row as it is stored, and the
-- statement that records its review (review_sql). The fold changes only what a review names, as it was when it
-- was read. No rows means there is nothing to do. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- An effect is that of its row alone, on what is stored now. rows_for_key above 1 means that folding one of them can
-- change what the others do: fold one, then run this again.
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
SELECT effect, target, count(*) OVER (PARTITION BY tbl, member) AS rows_for_key, stored,
  'INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at) VALUES (''operator'', ''pubkey_case_reviewed'', '
    || quote(member) || ', ' || quote(target) || ', ' || quote(stored) || ', ' || quote(effect)
    || ', ''<why>'', CAST(strftime(''%s'', ''now'') AS INTEGER));' AS review_sql
FROM plan ORDER BY member, tbl, at, target;
