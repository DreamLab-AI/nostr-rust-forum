-- Kanban card versions (kind 30302) whose zone is not their stored board's.
-- Read-only. The clients do not show these versions and the relay serves them
-- only to their author and to admins; see docs/runbooks/kanban-card-zones.md.
WITH kanban AS (
  SELECT e.id, e.pubkey, e.created_at, e.kind, e.d_tag,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') = 'zone' AND json_array_length(t.value) >= 2
      ORDER BY t.key LIMIT 1) AS zone,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') = 'a'
        AND substr(json_extract(t.value, '$[1]'), 1, 6) = '30301:'
      ORDER BY t.key LIMIT 1) AS board
  FROM events e WHERE e.kind IN (30301, 30302)
)
SELECT c.id, c.pubkey AS author, c.created_at, c.d_tag AS card, c.zone AS card_zone,
       c.board, b.zone AS board_zone
FROM kanban c
JOIN kanban b ON b.kind = 30301
  AND b.pubkey = substr(c.board, 7, 64) AND b.d_tag = substr(c.board, 72)
WHERE c.kind = 30302 AND c.zone IS NOT b.zone
ORDER BY c.board, c.d_tag, c.created_at;
