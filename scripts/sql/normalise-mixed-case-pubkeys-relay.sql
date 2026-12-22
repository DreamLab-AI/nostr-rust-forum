-- NOT A MIGRATION. No worker and no deploy runs this file; an operator does, once, after reading
-- the preview (mixed-case-pubkeys-preview.sql). Steps: docs/runbooks/normalising-mixed-case-pubkeys.md.
--
-- Relay database. Folds every whitelist row stored under a pubkey with upper-case letters into the
-- lower-case row of the same key (ADR-2014 D5 step 3). No lookup binds an upper-case key, so such a
-- row grants nothing today and merging one can grant something. The rules are therefore:
--   cohorts           the union, those of the lower-case row first (D5)
--   added_at          the earliest (D5)
--   is_admin          never raised: the lower-case row's value, 0 when there was none
--   expires_at        the lower-case row's; without one, that of the oldest mixed-case row
--   suspended_until, silenced, mod_actions_against   the most restrictive of all
--   user_notes        the lower-case row's, else the oldest one present
--   everything else   the lower-case row's; without one, that of the oldest mixed-case row
-- Each folded row is kept whole in admin_log (action 'pubkey_case_merge') before it goes.
-- Running the file twice changes nothing the second time, and a run that stopped part way is
-- finished by running it again.

INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, previous_value, new_value, reason, created_at)
SELECT 'operator', 'pubkey_case_merge', lower(m.pubkey), m.pubkey,
       json_object(
         'pubkey', m.pubkey, 'cohorts', m.cohorts, 'added_at', m.added_at, 'added_by', m.added_by,
         'is_admin', m.is_admin, 'trust_level', m.trust_level, 'days_active', m.days_active,
         'posts_read', m.posts_read, 'posts_created', m.posts_created,
         'mod_actions_against', m.mod_actions_against, 'last_active_at', m.last_active_at,
         'trust_level_updated_at', m.trust_level_updated_at, 'suspended_until', m.suspended_until,
         'silenced', m.silenced, 'user_notes', m.user_notes, 'expires_at', m.expires_at),
       NULL,
       'pubkey stored in mixed case', CAST(strftime('%s', 'now') AS INTEGER)
FROM whitelist m
WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  AND NOT EXISTS (
    SELECT 1 FROM admin_log a WHERE a.action = 'pubkey_case_merge' AND a.target_id = m.pubkey);

-- A lower-case row for every key that has only mixed-case ones, from the oldest of them.
INSERT INTO whitelist (pubkey, cohorts, added_at, added_by, is_admin, trust_level, days_active,
                       posts_read, posts_created, mod_actions_against, last_active_at,
                       trust_level_updated_at, suspended_until, silenced, user_notes, expires_at)
SELECT lower(m.pubkey), m.cohorts, m.added_at, m.added_by, 0, m.trust_level, m.days_active,
       m.posts_read, m.posts_created, m.mod_actions_against, m.last_active_at,
       m.trust_level_updated_at, m.suspended_until, m.silenced, m.user_notes, m.expires_at
FROM whitelist m
WHERE m.pubkey <> lower(m.pubkey) AND length(m.pubkey) = 64
  AND NOT EXISTS (SELECT 1 FROM whitelist l WHERE l.pubkey = lower(m.pubkey))
  AND m.pubkey = (
    SELECT o.pubkey FROM whitelist o WHERE lower(o.pubkey) = lower(m.pubkey)
    ORDER BY o.added_at, o.pubkey LIMIT 1);

UPDATE whitelist SET
  cohorts = (
    SELECT json_group_array(value) FROM (
      SELECT j.value AS value
      FROM whitelist g,
           json_each(CASE WHEN json_valid(g.cohorts) AND json_type(g.cohorts) = 'array'
                          THEN g.cohorts ELSE '[]' END) j
      WHERE lower(g.pubkey) = whitelist.pubkey
      GROUP BY j.value
      ORDER BY min(CASE WHEN g.pubkey = whitelist.pubkey THEN 0 ELSE 1 END), min(g.added_at), min(j.key))),
  added_at = (SELECT min(g.added_at) FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey),
  suspended_until = (SELECT max(g.suspended_until) FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey),
  silenced = (SELECT max(g.silenced) FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey),
  mod_actions_against = (SELECT max(g.mod_actions_against) FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey),
  user_notes = coalesce(user_notes, (
    SELECT g.user_notes FROM whitelist g
    WHERE lower(g.pubkey) = whitelist.pubkey AND g.user_notes IS NOT NULL
    ORDER BY g.added_at, g.pubkey LIMIT 1))
WHERE pubkey = lower(pubkey)
  AND EXISTS (SELECT 1 FROM whitelist g WHERE lower(g.pubkey) = whitelist.pubkey AND g.pubkey <> whitelist.pubkey);

DELETE FROM whitelist WHERE pubkey <> lower(pubkey) AND length(pubkey) = 64;
