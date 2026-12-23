-- Read-only. Relay database.
--
-- Every zone-key public key that stored events name for each (zone, epoch), most used first.
-- A `zk` tag is written by the event's author, so this shows what was used, not what is right: check
-- each key against one the zone's owner holds before recording it. How it is used:
-- docs/runbooks/deploy-phase-0-4.md, "Recording the epochs that already exist".
SELECT
  json_extract(t.value, '$[1]')                  AS zone,
  CAST(json_extract(t.value, '$[2]') AS INTEGER) AS epoch,
  lower(json_extract(t.value, '$[3]'))           AS pubkey,
  count(*)                                       AS events,
  count(DISTINCT e.pubkey)                       AS authors
FROM events e, json_each(e.tags) t
WHERE json_type(t.value) = 'array' AND json_extract(t.value, '$[0]') = 'zk'
GROUP BY 1, 2, 3
ORDER BY 1, 2, 4 DESC, 3;
