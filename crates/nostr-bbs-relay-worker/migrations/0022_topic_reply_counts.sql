-- 0022: a running reply count per topic (ADR-2057).
--
-- Why: SECTION-STATS counted every listed topic's replies again for each
-- uncached answer, which was three quarters of the relay's D1 time. The two
-- triggers keep the figure instead, whichever path stores or removes a post.
--
-- A topic has no row until the relay first counts it; the triggers only
-- update rows that exist. Nothing is backfilled here. The closing DELETE
-- empties this table alone, so that no count stored before the triggers
-- existed is kept; the relay counts those topics again when next asked.
--
-- Additive and idempotent. The relay's ensure_schema runs the same statements
-- in one batch on the first request after a deploy, so this file need not be
-- applied by hand.
--
-- Rollback: DROP TRIGGER IF EXISTS trg_topic_reply_counts_ai;
--           DROP TRIGGER IF EXISTS trg_topic_reply_counts_ad;
--           DROP TABLE IF EXISTS topic_reply_counts;
-- in that order (the relay then counts live again).

CREATE TABLE IF NOT EXISTS topic_reply_counts (topic TEXT NOT NULL, channel TEXT NOT NULL, replies INTEGER, expiring INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (topic, channel));

CREATE TRIGGER IF NOT EXISTS trg_topic_reply_counts_ai AFTER INSERT ON events WHEN NEW.kind = 42
BEGIN
  UPDATE topic_reply_counts SET
    replies = replies + (1 - (EXISTS (SELECT 1 FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'expiration'))),
    expiring = expiring + (EXISTS (SELECT 1 FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'expiration'))
  WHERE topic = (SELECT json_extract(jt.value, '$[1]') FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'reply' ORDER BY jt.key LIMIT 1)
    AND channel = COALESCE((SELECT json_extract(jt.value, '$[1]') FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'root' ORDER BY jt.key LIMIT 1),
      (SELECT json_extract(jt.value, '$[1]') FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_array_length(jt.value) >= 2 AND json_extract(jt.value, '$[0]') = 'e' ORDER BY jt.key LIMIT 1))
    AND (SELECT json_extract(jt.value, '$[1]') FROM json_each(NEW.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'edit' ORDER BY jt.key LIMIT 1) IS NULL;
END;

CREATE TRIGGER IF NOT EXISTS trg_topic_reply_counts_ad AFTER DELETE ON events WHEN OLD.kind = 42
BEGIN
  UPDATE topic_reply_counts SET
    replies = replies - (1 - (EXISTS (SELECT 1 FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'expiration'))),
    expiring = expiring - (EXISTS (SELECT 1 FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'expiration'))
  WHERE topic = (SELECT json_extract(jt.value, '$[1]') FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'reply' ORDER BY jt.key LIMIT 1)
    AND channel = COALESCE((SELECT json_extract(jt.value, '$[1]') FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'root' ORDER BY jt.key LIMIT 1),
      (SELECT json_extract(jt.value, '$[1]') FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_array_length(jt.value) >= 2 AND json_extract(jt.value, '$[0]') = 'e' ORDER BY jt.key LIMIT 1))
    AND (SELECT json_extract(jt.value, '$[1]') FROM json_each(OLD.tags) jt WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' AND json_extract(jt.value, '$[3]') = 'edit' ORDER BY jt.key LIMIT 1) IS NULL;
END;

DELETE FROM topic_reply_counts;
