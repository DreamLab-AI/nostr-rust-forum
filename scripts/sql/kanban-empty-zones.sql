-- Stored kanban boards (30301) and cards (30302) with a zone tag that names no
-- zone, counted by kind and by the first zone tag that has a value element.
-- Read-only; event ids, no names and no text. See docs/runbooks/kanban-card-zones.md.
SELECT e.kind,
  (SELECT json_extract(t.value, '$[1]') FROM json_each(e.tags) t
    WHERE json_extract(t.value, '$[0]') = 'zone' AND json_array_length(t.value) >= 2
    ORDER BY t.key LIMIT 1) AS zone,
  count(*) AS events, json_group_array(e.id) AS ids
FROM events e
WHERE e.kind IN (30301, 30302)
  AND EXISTS (SELECT 1 FROM json_each(e.tags) t
    WHERE json_extract(t.value, '$[0]') = 'zone'
      AND ifnull(json_extract(t.value, '$[1]'), '') = '')
GROUP BY 1, 2
ORDER BY 1, 2;
