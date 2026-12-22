-- Stored agent intents (38000), approval requests (31402) and decisions (31403)
-- about a kanban board, counted by kind and by the zone of that board, with how
-- many carry another zone tag or none. Read-only; no names and no text.
-- See docs/runbooks/kanban-card-zones.md.
WITH named AS (
  SELECT e.id, e.kind, e.created_at,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') = 'zone' AND json_array_length(t.value) >= 2
      ORDER BY t.key LIMIT 1) AS zone,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') IN ('a', 'board')
        AND substr(json_extract(t.value, '$[1]'), 1, 6) = '30301:'
      ORDER BY t.key LIMIT 1) AS board
  FROM events e WHERE e.kind IN (38000, 31402, 31403)
), boards AS (
  SELECT b.pubkey, b.d_tag,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(b.tags) t
      WHERE json_extract(t.value, '$[0]') = 'zone' AND json_array_length(t.value) >= 2
      ORDER BY t.key LIMIT 1) AS zone
  FROM events b WHERE b.kind = 30301
)
SELECT n.kind, b.zone AS board_zone, count(*) AS events,
       sum(n.zone IS NOT b.zone) AS other_tag,
       min(n.created_at) AS oldest, max(n.created_at) AS newest
FROM named n
JOIN boards b ON b.pubkey = substr(n.board, 7, 64) AND b.d_tag = substr(n.board, 72)
GROUP BY n.kind, b.zone
ORDER BY n.kind, b.zone;
