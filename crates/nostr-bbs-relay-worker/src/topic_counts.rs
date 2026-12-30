//! A running reply count per topic, kept by the database itself (ADR-2057).
//!
//! `SECTION-STATS` used to count every listed topic's replies again for each
//! uncached answer, up to 1,000 rows per topic, which was most of what the
//! relay read from D1. `topic_reply_counts` holds the figure instead.
//!
//! Two triggers on `events` keep it, not Rust code: posts are removed on many
//! paths (a kind-5, a report, a user purge, the expiry sweep, a reset, the
//! bulk importer), most of them outside the relay's Durable Object, and a
//! trigger sees every one in the same transaction. That holds because rows of
//! `events` are only inserted and deleted: an `UPDATE` of a post's tags, or an
//! `INSERT OR REPLACE` (whose implicit delete fires no trigger), would bypass
//! the count and must not be introduced.
//!
//! A row is absent until its topic is first counted. [`SEED_SQL`] then counts
//! and stores it in one statement, so no write can fall between the two, and
//! the triggers only ever UPDATE a row that exists. No pass over all messages
//! is needed, and emptying the table is always safe: the topics are counted
//! again as they are asked for. Every schema pass does so, which also corrects
//! any figure a hand edit of the database left wrong.
//!
//! What qualifies as a reply is `section_stats::qualifies`, except expiry: a
//! stored figure cannot change as time passes, so replies carrying an
//! `expiration` tag are held apart in `expiring`, and a topic that has any is
//! counted live.

/// The table. `replies` is NULL when the topic had too many references to
/// count (`section_stats::COUNT_VISIT_CAP`) when it was first counted, and
/// stays so (NULL + 1 is NULL).
pub(crate) const TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS topic_reply_counts (\
    topic TEXT NOT NULL, \
    channel TEXT NOT NULL, \
    replies INTEGER, \
    expiring INTEGER NOT NULL DEFAULT 0, \
    PRIMARY KEY (topic, channel)\
)";

/// Whether `$row` carries an `expiration` tag, as 0 or 1.
macro_rules! expiring {
    ($row:literal) => {
        concat!(
            "(EXISTS (SELECT 1 FROM json_each(",
            $row,
            ".tags) jt WHERE json_type(jt.value) = 'array' \
             AND json_extract(jt.value, '$[0]') = 'expiration'))"
        )
    };
}

/// The value of `$row`'s first `e` tag marked `$marker`.
macro_rules! marked {
    ($row:literal, $marker:literal) => {
        concat!(
            "(SELECT json_extract(jt.value, '$[1]') FROM json_each(",
            $row,
            ".tags) jt WHERE json_type(jt.value) = 'array' \
             AND json_extract(jt.value, '$[0]') = 'e' \
             AND json_extract(jt.value, '$[3]') = '",
            $marker,
            "' ORDER BY jt.key LIMIT 1)"
        )
    };
}

/// The trigger applying `$sign` one reply for `$row` when `$event`.
macro_rules! count_trigger {
    ($name:literal, $event:literal, $row:literal, $sign:literal) => {
        concat!(
            "CREATE TRIGGER IF NOT EXISTS ",
            $name,
            " AFTER ",
            $event,
            " ON events WHEN ",
            $row,
            ".kind = 42 BEGIN UPDATE topic_reply_counts SET replies = replies ",
            $sign,
            " (1 - ",
            expiring!($row),
            "), expiring = expiring ",
            $sign,
            " ",
            expiring!($row),
            " WHERE topic = ",
            marked!($row, "reply"),
            " AND channel = COALESCE(",
            marked!($row, "root"),
            ", (SELECT json_extract(jt.value, '$[1]') FROM json_each(",
            $row,
            ".tags) jt WHERE json_type(jt.value) = 'array' AND json_array_length(jt.value) >= 2 \
             AND json_extract(jt.value, '$[0]') = 'e' ORDER BY jt.key LIMIT 1)) \
             AND ",
            marked!($row, "edit"),
            " IS NULL; END"
        )
    };
}

/// The table, its triggers, and a clean start, in one batch (a transaction):
/// a count is never stored while a trigger is missing. Mirrors migration 0022.
pub(crate) const SCHEMA_STMTS: [&str; 4] = [
    TABLE_SQL,
    count_trigger!("trg_topic_reply_counts_ai", "INSERT", "NEW", "+"),
    count_trigger!("trg_topic_reply_counts_ad", "DELETE", "OLD", "-"),
    "DELETE FROM topic_reply_counts",
];

/// Whether a statement failed because the table is not there yet.
pub(crate) fn table_missing(err: &str) -> bool {
    err.contains("no such table: topic_reply_counts")
}
