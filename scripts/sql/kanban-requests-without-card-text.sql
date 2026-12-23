-- Stored kanban approval requests (31402) that do not name the card's text
-- exactly once (`card_text`): no approver can sign for one. Read-only; ids and
-- keys, no names and no text. `decisions` counts the stored decisions that
-- answer it. See docs/runbooks/kanban-card-zones.md.
SELECT e.id, e.pubkey AS author, e.created_at, e.d_tag AS request,
  (SELECT count(*) FROM events d WHERE d.kind = 31403 AND EXISTS (
    SELECT 1 FROM json_each(d.tags) t
     WHERE json_extract(t.value, '$[0]') = 'e' AND json_extract(t.value, '$[1]') = e.id
  )) AS decisions
FROM events e
WHERE e.kind = 31402
  AND EXISTS (SELECT 1 FROM json_each(e.tags) t
    WHERE json_extract(t.value, '$[0]') = 'k' AND json_extract(t.value, '$[1]') = '30302')
  AND 1 IS NOT (SELECT sum(CASE trim(coalesce(json_extract(t.value, '$[1]'), '')) WHEN '' THEN 2 ELSE 1 END)
    FROM json_each(e.tags) t WHERE json_extract(t.value, '$[0]') = 'card_text')
ORDER BY decisions, e.created_at, e.id;
