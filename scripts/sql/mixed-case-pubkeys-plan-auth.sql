-- Read-only: the dry run of normalise-mixed-case-pubkeys-auth.sql, and like any SELECT it writes nothing.
-- Auth database.
--
-- One row for every row the fold could change: what would happen (effect), the row as it is stored, and the
-- statement that records its review (review_sql). The fold changes only what a review names, as it was when it
-- was read. No rows means there is nothing to do. Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- An effect is that of its row alone, on what is stored now. rows_for_key above 1 means that folding one of them can
-- change what the others do: fold one, then run this again.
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
SELECT effect, target, count(*) OVER (PARTITION BY tbl, member) AS rows_for_key, stored,
  'INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at) VALUES (''operator'', ''pubkey_case_reviewed'', '
    || quote(member) || ', ' || quote(target) || ', ' || quote(stored) || ', ' || quote(effect)
    || ', ''<why>'', CAST(strftime(''%s'', ''now'') AS INTEGER));' AS review_sql
FROM plan ORDER BY member, tbl, at, target;
