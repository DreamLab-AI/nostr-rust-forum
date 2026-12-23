-- Stored card versions (30302) in a column that needs an approval, by an author
-- who is no admin now, where the relay has recorded no approval of that card for
-- that column. Read-only; ids and keys, no names and no text. A row is a card to
-- look at, not a fault: see docs/runbooks/kanban-card-zones.md.
WITH cards AS (
  SELECT e.id, e.pubkey, e.created_at, e.d_tag,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') = 'a'
        AND substr(json_extract(t.value, '$[1]'), 1, 6) = '30301:'
      ORDER BY t.key LIMIT 1) AS board,
    (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
      WHERE json_extract(t.value, '$[0]') = 's' ORDER BY t.key LIMIT 1) AS col
  FROM events e WHERE e.kind = 30302
)
SELECT c.id, c.pubkey AS author, c.created_at, c.d_tag AS card, c.board, c.col AS column_id
FROM cards c
JOIN events b ON b.kind = 30301
  AND b.pubkey = substr(c.board, 7, 64) AND b.d_tag = substr(c.board, 72)
WHERE EXISTS (SELECT 1 FROM json_each(b.tags) t
    WHERE json_extract(t.value, '$[0]') = 'approval_col' AND json_extract(t.value, '$[1]') = c.col)
  AND NOT EXISTS (SELECT 1 FROM whitelist w WHERE w.pubkey = c.pubkey AND w.is_admin = 1)
  AND NOT EXISTS (SELECT 1 FROM kanban_move_approvals k
    WHERE k.board = c.board AND k.card_d = c.d_tag AND k.target_col = c.col)
ORDER BY c.board, c.d_tag, c.created_at, c.id;
