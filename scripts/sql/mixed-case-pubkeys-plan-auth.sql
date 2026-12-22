-- Read-only: the dry run of normalise-mixed-case-pubkeys-auth.sql, and like any SELECT it writes nothing.
-- Auth database.
--
-- One row for every row the fold could change: what would happen (effect), the row as it is stored, and the
-- statement that records its review (review_sql). The fold changes only what a review names, as it was when it
-- was read. No rows means there is nothing to do. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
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
SELECT effect, target, stored,
  'INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at) VALUES (''operator'', ''pubkey_case_reviewed'', '
    || quote(member) || ', ' || quote(target) || ', ' || quote(stored) || ', ' || quote(effect)
    || ', ''<why>'', CAST(strftime(''%s'', ''now'') AS INTEGER));' AS review_sql
FROM plan ORDER BY member, target;
