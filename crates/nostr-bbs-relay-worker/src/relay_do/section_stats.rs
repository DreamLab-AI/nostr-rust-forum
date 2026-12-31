//! Section stats (ADR-2038): one request that returns, for one section
//! (kind-40 channel), every marked topic root with its last activity, its
//! last participant and its reply count, so a client can list the whole
//! section in true order at first paint instead of asking each topic.
//!
//! # Wire
//!
//! ```text
//! client: ["SECTION-STATS", <id>, {"channel": "<64 lowercase hex>"}]
//! relay:  ["SECTION-STATS", <id>, {"channel", "as_of", "truncated", "fields", "topics"}]
//!     or: ["CLOSED", <id>, "<prefix>: <reason>"]
//! ```
//!
//! `topics` holds one array per topic in [`FIELDS`] order, newest activity
//! first (ties by id), exactly the client's `board_order`.
//!
//! # Admission
//!
//! The aggregate covers the channel's kind-42 messages, so it is admitted
//! exactly as each of those messages would be on REQ or COUNT:
//! [`super::nip_handlers::channel_read_decision_for`]`(42, …)` on the zone
//! [`NostrRelayDO::cached_channel_zone`] resolves (the ADR-2037 pin first,
//! then the memo, then D1), for the viewer
//! [`NostrRelayDO::resolve_viewer_context`] builds. There is no second copy
//! of the rules here: [`admission`] only maps that decision to an answer.
//! A refused request gets `CLOSED`, never an empty list, and the refusal for
//! "gated and unreadable" is the same text as for "no such section", so a
//! refusal does not say which ids are gated channels.
//!
//! # What is counted
//!
//! The rules are `classify_topics` (client-core `topics::board`) restricted
//! to what the relay can see in tags:
//!
//! - a **topic root** is a stored kind-42 carrying the topic marker
//!   (`["t","topic"]`), whose `root`-marked `e` tag is the channel and which
//!   has no `reply`-marked `e` tag (sealed roots carry the same outer shape);
//! - a **reply** to root `R` is a stored kind-42 whose own channel (the
//!   `root`-marked `e` tag, else the first `e` tag) is the channel, whose first
//!   `reply`-marked `e` tag is `R`, and which is not an edit (no
//!   `edit`-marked `e` tag);
//! - NIP-40 expired events are neither; an honoured kind-5 deletion removes
//!   the row from `events`, so a deleted root or reply is never seen.
//!
//! A sealed root (ADR-2017) is reported under its envelope id with its
//! original's id in `original`, and replies naming either id count for it.
//! When the plaintext original is still stored beside its envelope, the
//! original is the topic and the envelope is not listed (`classify_topics`
//! shadowing); replies naming the envelope still count for it.
//!
//! # Cost
//!
//! See [`compute`]. The roots statement reads only this channel's topic
//! roots through migration 0017's partial index (until it is applied, a
//! walk of at most [`ROOTS_VISIT_CAP`] topic-marked rows that reports
//! `truncated` when it stops). [`COUNTS_SQL`] reads the reply counts the
//! database keeps (ADR-2057, [`crate::topic_counts`]). One [`stats_sql`]
//! statement per [`STATS_BATCH`] ids gives each id its last activity (a walk
//! of at most [`ACTIVITY_WALK_ROWS`] `e`-tag rows). A topic is counted live
//! only the first time it is listed, while it has replies that expire or
//! something naming it is dated ahead of the relay's clock: a walk of at most
//! [`COUNT_VISIT_CAP`] rows (past it `null`), until [`COUNT_BUDGET`] such rows
//! have been visited. Every walk counts the messages of the channel that it
//! visits, not only the ones that qualify, so edits cannot make an answer
//! expensive. Whatever else names a topic does not count towards those limits
//! ([`counts_towards_limit`]); [`WALK_ROWS_MAX`] bounds what one walk reads in
//! all. A section of
//! 300 topics costs 5 statements. Answers are memoised per channel for
//! [`MEMO_TTL_SECS`] (admission is decided before the memo is read), one
//! computation per channel runs at a time with every concurrent reader
//! waiting for it, and at most [`MAX_CONCURRENT`] run at once.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::nip_handlers::{channel_read_decision_for, ReadDecision, ViewerContext};
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(unused_imports, reason = "SQL is run through D1 only")
)]
use super::post_rules::{
    expired, has_sealed, has_tag, is_edit, marked_e, own_channel, sealed_inner, SEALED_COLUMN,
};
use super::single_flight;
use crate::trust::ZoneLookupError;
use crate::zone_config::ZoneConfig;

/// The frame verb, in both directions.
pub(crate) const VERB: &str = "SECTION-STATS";

/// Wire contract version, advertised in NIP-11 (`nostr_bbs.section_stats`).
pub(crate) const VERSION: u32 = 1;

/// Most topics one answer lists. More marked roots in the channel than this
/// sets `truncated`; the roots kept are the most recently created.
pub(crate) const MAX_TOPICS: usize = 1_000;

/// Most `e`-tag rows one root's last-activity walk visits (newest first), of
/// those that are messages of the channel ([`counts_towards_limit`]). A walk that
/// meets this many without finding a reply (edits, say) reports the last
/// activity as unknown rather than reading further.
pub(crate) const ACTIVITY_WALK_ROWS: i64 = 256;

/// Most `e`-tag rows one id's count walk visits, counted the same way. A topic
/// with more messages naming it (replies, but also edits) reports its count as
/// unknown (`null`); the per-topic COUNT, snapshotted for big topics,
/// still supplies it.
pub(crate) const COUNT_VISIT_CAP: u64 = 1_000;

/// Most `e`-tag rows one walk reads, whoever may read them. Past it a walk that
/// has not found its answer has none: the figure is unknown, as at the other two
/// limits.
pub(crate) const WALK_ROWS_MAX: i64 = 4_000;

/// The longest `tags` text, in bytes, not characters, of a message read to see where it is
/// filed before it counts towards a limit ([`counts_towards_limit`]). A post of
/// the forum has a few hundred.
pub(crate) const TAGS_READ_MAX: usize = 2_000;

/// Count rows visited per answer, across topics, before counting stops (the
/// remaining batches report activity only). Checked between statements.
pub(crate) const COUNT_BUDGET: u64 = 20_000;

/// Ids per [`stats_sql`] statement (bound as one JSON array). For each id one
/// statement runs at most six walks, of at most [`WALK_ROWS_MAX`] rows each.
pub(crate) const STATS_BATCH: usize = 100;

/// Most section-stats computations running at once in this isolate, across
/// channels (one per channel by single flight).
pub(crate) const MAX_CONCURRENT: u32 = 2;

/// After the roots index is found missing, how long the relay goes straight
/// to the fallback walk before trying the index again, in seconds.
pub(crate) const INDEX_RETRY_SECS: u64 = 600;

/// Most topic-marked tag rows the fallback roots walk visits (used only
/// while migration 0017's index is absent); hitting it sets `truncated`.
pub(crate) const ROOTS_VISIT_CAP: usize = 20_000;

/// How long a computed answer is reused for the same channel, in seconds.
pub(crate) const MEMO_TTL_SECS: u64 = 30;

/// The answer's per-topic field order.
pub(crate) const FIELDS: [&str; 6] = [
    "id",
    "created_at",
    "last_at",
    "last_pubkey",
    "replies",
    "original",
];

/// Refusal for a request that is not authenticated (pre-AUTH, ADR-2034):
/// the client asks again after AUTH, and never reads this as "no topics".
pub(crate) const REFUSE_AUTH: &str = "auth-required: section stats need an authenticated reader";
/// Refusal for an authenticated reader who may not read the section, and for
/// a section that does not exist: deliberately the same text.
pub(crate) const REFUSE_RESTRICTED: &str = "restricted: section not readable";
/// D1 could not answer: try again later; not an absence.
pub(crate) const REFUSE_BUSY: &str = "error: section stats unavailable, try again";
/// The request itself is malformed.
pub(crate) const REFUSE_INVALID: &str =
    "invalid: expected {\"channel\": <64-character lowercase hex id>}";
/// The per-IP frame budget is spent.
pub(crate) const REFUSE_RATE: &str = "rate-limited: slow down";

/// The channel a request names, when it is a canonical event id.
pub(crate) fn requested_channel(body: &serde_json::Value) -> Option<String> {
    let c = body.get("channel")?.as_str()?;
    (c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| c.to_string())
}

/// The admission decision, from the shared channel read rule for the
/// channel's kind-42 messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The reader may read every kind-42 of the channel.
    Admit,
    /// Refused with this `CLOSED` reason.
    Refuse(&'static str),
}

/// Map [`channel_read_decision_for`]`(42, …)` to an admission. The decision
/// is the REQ/COUNT rule itself (admin bypass, cohorts, public read, a pin,
/// a failed lookup withholding); only the refusal text is chosen here.
pub(crate) fn admission(
    lookup: &Result<Option<String>, ZoneLookupError>,
    zones: &ZoneConfig,
    ctx: &ViewerContext,
) -> Admission {
    match channel_read_decision_for(42, lookup, zones, ctx) {
        ReadDecision::Deliver | ReadDecision::DeliverAs(_) => Admission::Admit,
        ReadDecision::Withhold => Admission::Refuse(refusal_for(ctx)),
    }
}

/// The refusal for `ctx` (also used for a section that does not exist).
pub(crate) fn refusal_for(ctx: &ViewerContext) -> &'static str {
    if ctx.session_pubkey.is_some() {
        REFUSE_RESTRICTED
    } else {
        REFUSE_AUTH
    }
}

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

/// Whether event `o`, which names a topic of channel `?1` by the tag row `named`,
/// counts towards a walk's limit: it is a message of the channel. What else names the
/// topic (a reaction, a report, a private message, a post of another section) is
/// passed over.
///
/// The forum's clients write the channel a message is filed in as its first tag,
/// marked `root`, and that tag decides. A message written otherwise, or with more
/// than [`TAGS_READ_MAX`] bytes of tags, counts when it names the channel.
///
/// Whether it names the channel is asked of `named`, so the index answers before the
/// event is read. `octet_length` takes the size from the row's header; `length`
/// would read the text.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn counts_towards_limit() -> String {
    format!(
        "EXISTS (SELECT 1 FROM event_tags c \
                 WHERE c.name = 'e' AND c.value = ?1 AND c.event_id = named.event_id) \
         AND o.kind = 42 AND CASE \
         WHEN octet_length(o.tags) <= {TAGS_READ_MAX} \
              AND json_extract(o.tags, '$[0][0]') = 'e' \
              AND json_extract(o.tags, '$[0][3]') = 'root' \
         THEN json_extract(o.tags, '$[0][1]') = ?1 ELSE 1 END"
    )
}

/// The first [`WALK_ROWS_MAX`] tag rows naming `value`, newest first.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn rows_naming(value: &str, when: &str) -> String {
    format!(
        "SELECT t.event_id AS event_id, t.created_at AS created_at FROM event_tags t \
         WHERE t.name = 'e' AND t.value = {value}{when} \
         ORDER BY t.created_at DESC, t.event_id DESC LIMIT {WALK_ROWS_MAX}"
    )
}

/// The newest messages naming `value` that are filed in channel `?1`
/// ([`counts_towards_limit`]), at most `limit`, among [`rows_naming`]. It has no
/// order of its own: the join is in the order of those rows (`CROSS JOIN` fixes
/// which is the outer), and to sort them again would read them all.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn walk_sql(value: &str, when: &str, limit: &str) -> String {
    format!(
        "SELECT named.event_id AS eid \
         FROM ({}) named CROSS JOIN events o ON o.id = named.event_id \
         WHERE {} LIMIT {limit}",
        rows_naming(value, when),
        counts_towards_limit()
    )
}

/// `limit` when so many rows name `value` that a walk may have stopped before the
/// end of them, else `rows`: what a walk that did not see all says it visited.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn visited_sql(value: &str, when: &str, limit: &str, rows: &str) -> String {
    format!(
        "CASE WHEN (SELECT COUNT(*) FROM ({})) >= {WALK_ROWS_MAX} THEN {limit} ELSE {rows} END",
        rows_naming(value, when)
    )
}

/// Whether `r` is a reply to `value` in channel `?1`, expired or not. The
/// triggers of [`crate::topic_counts`] apply the same rule.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn is_reply(value: &str) -> String {
    format!(
        "r.kind = 42 AND {} = ?1 AND {} = {value} AND NOT {}",
        own_channel("r"),
        marked_e("r", "reply"),
        is_edit("r"),
    )
}

/// Whether `r` is a reply to `value` in channel `?1` at time `?2`.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn qualifies(value: &str) -> String {
    format!("{} AND NOT {}", is_reply(value), expired("r", "?2"))
}

#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
/// The checks a candidate root row `ev` must pass for channel `?1` at `?2`.
fn root_shape() -> String {
    format!(
        "ev.kind = 42 AND {} = ?1 AND {} IS NULL AND NOT {}",
        marked_e("ev", "root"),
        marked_e("ev", "reply"),
        expired("ev", "?2"),
    )
}

/// The channel's topic roots through migration 0017's partial index (topic
/// roots only, keyed by the first tag's value): `?1` channel, `?2` now, `?3`
/// row limit. Reads this channel's roots and nothing else. Fails with "no
/// such index" while 0017 is not applied; [`compute`] then uses
/// [`roots_walk_sql`]. Columns `id`, `created_at`, `pubkey`, `sealed`,
/// `walked` (always NULL here).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn roots_indexed_sql() -> String {
    format!(
        "SELECT ev.id AS id, ev.created_at AS created_at, ev.pubkey AS pubkey, {SEALED_COLUMN}, \
         NULL AS walked \
         FROM events ev INDEXED BY idx_events_topic_root_channel \
         WHERE ev.kind = 42 AND instr(ev.tags, '[\"t\",\"topic\"]') > 0 \
           AND json_extract(ev.tags, '$[0][1]') = ?1 AND {} \
         ORDER BY ev.created_at DESC, ev.id DESC LIMIT ?3",
        root_shape()
    )
}

/// The fallback without the index: the relay's topic-marked rows newest
/// first, at most `?4` of them ([`ROOTS_VISIT_CAP`]), kept when they are
/// this channel's roots: `?1` channel, `?2` now, `?3` row limit. Always one
/// row at least: `walked` (rows visited) on every row, and a row with a
/// NULL `id` when no root was found.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn roots_walk_sql() -> String {
    let walk = "SELECT t.event_id AS eid, t.created_at AS tat FROM event_tags t \
                WHERE t.name = 't' AND t.value = 'topic' \
                ORDER BY t.created_at DESC, t.event_id DESC LIMIT ?4";
    format!(
        "SELECT rt.id AS id, rt.created_at AS created_at, rt.pubkey AS pubkey, rt.sealed AS sealed, \
         (SELECT COUNT(*) FROM ({walk})) AS walked \
         FROM (SELECT 1) one LEFT JOIN ( \
           SELECT ev.id AS id, ev.created_at AS created_at, ev.pubkey AS pubkey, {SEALED_COLUMN}, \
                  wk.tat AS tat \
           FROM ({walk}) wk CROSS JOIN events ev ON ev.id = wk.eid \
           WHERE EXISTS (SELECT 1 FROM event_tags c \
                         WHERE c.name = 'e' AND c.value = ?1 AND c.event_id = ev.id) \
             AND {} \
           ORDER BY wk.tat DESC, ev.id DESC LIMIT ?3) rt ON 1",
        root_shape()
    )
}

/// Each id's newest reply and, when `with_counts`, its reply count, in one
/// statement: `?1` channel, `?2` now, `?3` JSON array of ids, `?4` activity
/// walk limit ([`ACTIVITY_WALK_ROWS`]), `?5` count walk limit
/// ([`COUNT_VISIT_CAP`]). Every walk reads the `e`-tag rows naming the id
/// newest first on `idx_event_tags_time` and stops at its limit of messages of the
/// channel ([`counts_towards_limit`]); other rows are passed over, up to
/// [`WALK_ROWS_MAX`] rows in all. Columns: `v`; `last` (`[created_at, pubkey,
/// sealed]` of the newest reply within the activity walk, or NULL);
/// `walked` (activity rows visited, only when `last` is NULL); `n` (replies
/// within the count walk) and `visited` (count rows visited), NULL without
/// counts.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn stats_sql(with_counts: bool) -> String {
    // The walk is newest first, so its first reply is the newest, and the rest of
    // it is not read.
    let walk = |v: &str, lim: &str| walk_sql(v, "", lim);
    let visited = |v: &str, when: &str, lim: &str| {
        let rows = format!("(SELECT COUNT(*) FROM ({}))", walk_sql(v, when, lim));
        visited_sql(v, when, lim, &rows)
    };
    // The count is as of `?2` (the answer's `as_of`), like COUNT's `until`:
    // the client adds replies dated after it, so one dated ahead of the
    // relay's clock must not be in both.
    let by_now = " AND t.created_at <= ?2";
    let counts = if with_counts {
        format!(
            "(SELECT COUNT(*) FROM ({}) y CROSS JOIN events r ON r.id = y.eid WHERE {}) AS n, \
             {} AS visited",
            walk_sql("jv.value", by_now, "?5"),
            qualifies("jv.value"),
            visited("jv.value", by_now, "?5"),
        )
    } else {
        // ?5 stays bound (D1 and SQLite refuse an unused binding).
        "NULL AS n, 0 * ?5 AS visited".to_string()
    };
    format!(
        "SELECT a.v AS v, a.last AS last, \
         CASE WHEN a.last IS NULL THEN {} ELSE 0 END AS walked, \
         a.n AS n, a.visited AS visited \
         FROM (SELECT jv.value AS v, \
           (SELECT json_array(r.created_at, r.pubkey, {}) \
              FROM ({}) x CROSS JOIN events r ON r.id = x.eid \
              WHERE {} LIMIT 1) AS last, \
           {counts} \
           FROM json_each(?3) jv) a",
        visited("a.v", "", "?4"),
        has_sealed("r"),
        walk("jv.value", "?4"),
        qualifies("jv.value"),
    )
}

/// The stored reply counts ([`crate::topic_counts`]) of the ids in `?3` (JSON
/// array) for channel `?1` as of `?2`. Columns: `v`; `counted` (1 when the id
/// has a row); `replies` (NULL: too many to count); `live` (1 when the figure
/// does not answer for `?2`: the topic has replies that expire, or something
/// naming it is dated after `?2` and may be a reply not to be counted yet).
/// Reads a few index entries per id, whatever the topic's size.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const COUNTS_SQL: &str = "SELECT jv.value AS v, \
     c.topic IS NOT NULL AS counted, c.replies AS replies, \
     (COALESCE(c.expiring, 0) > 0 OR EXISTS (SELECT 1 FROM event_tags w \
        WHERE w.name = 'e' AND w.value = jv.value AND w.created_at > ?2)) AS live \
     FROM json_each(?3) jv \
     LEFT JOIN topic_reply_counts c ON c.topic = jv.value AND c.channel = ?1";

/// Count and store the ids in `?2` (JSON array) that have no row yet for
/// channel `?1`, each by a walk of at most `?3` ([`COUNT_VISIT_CAP`]) rows
/// naming it. One statement, so no write falls between the count and the row
/// the triggers then keep; a row stored meanwhile stands.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn seed_sql() -> String {
    format!(
        "INSERT INTO topic_reply_counts (topic, channel, replies, expiring) \
         WITH s AS MATERIALIZED (SELECT jv.value AS v, \
           (SELECT json_array({}, TOTAL(q.reply), TOTAL(q.reply AND q.expires)) FROM ( \
              SELECT CASE WHEN {} THEN 1 ELSE 0 END AS reply, {} AS expires \
              FROM ({}) y LEFT JOIN events r ON r.id = y.eid) q) AS a \
           FROM json_each(?2) jv) \
         SELECT s.v, ?1, \
           CASE WHEN json_extract(s.a, '$[0]') >= ?3 THEN NULL \
                ELSE CAST(json_extract(s.a, '$[1]') - json_extract(s.a, '$[2]') AS INTEGER) END, \
           CAST(json_extract(s.a, '$[2]') AS INTEGER) \
         FROM s WHERE true ON CONFLICT (topic, channel) DO NOTHING",
        visited_sql("jv.value", "", "?3", "COUNT(*)"),
        is_reply("jv.value"),
        has_tag("r", "expiration"),
        walk_sql("jv.value", "", "?3"),
    )
}

/// Whether the section exists: a stored kind-40 or a creator row. `?1`.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "read through D1 only")
)]
pub(crate) const EXISTS_SQL: &str = "SELECT 1 AS x FROM events WHERE id = ?1 AND kind = 40 \
     UNION ALL SELECT 1 AS x FROM channel_creators WHERE channel_id = ?1 LIMIT 1";

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// One row of the roots statements.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RootRow {
    pub(crate) id: Option<String>,
    pub(crate) created_at: Option<f64>,
    pub(crate) pubkey: Option<String>,
    /// JSON array of the event's `sealed` tags.
    pub(crate) sealed: Option<String>,
    /// Topic-marked rows the fallback walk visited (NULL on the index path).
    pub(crate) walked: Option<f64>,
}

/// One row of [`stats_sql`].
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct StatsRow {
    pub(crate) v: String,
    pub(crate) last: Option<String>,
    pub(crate) walked: Option<f64>,
    pub(crate) n: Option<f64>,
    pub(crate) visited: Option<f64>,
}

/// One row of [`COUNTS_SQL`].
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct CountRow {
    pub(crate) v: String,
    pub(crate) counted: f64,
    pub(crate) replies: Option<f64>,
    pub(crate) live: f64,
}

/// What of the optional schema a computation may use, or found missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Parts {
    /// Migration 0017's roots index.
    pub(crate) index: bool,
    /// The stored reply counts, [`crate::topic_counts`].
    pub(crate) counts: bool,
}

/// The statements [`compute`] runs, so the pipeline is the same against D1
/// and against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait StatsDb {
    /// [`roots_indexed_sql`] when `indexed`, else [`roots_walk_sql`].
    async fn roots(
        &self,
        channel: &str,
        now: u64,
        limit: usize,
        indexed: bool,
    ) -> Result<Vec<RootRow>, String>;
    /// [`stats_sql`].
    async fn stats(
        &self,
        channel: &str,
        now: u64,
        ids: &[String],
        with_counts: bool,
    ) -> Result<Vec<StatsRow>, String>;
    /// [`COUNTS_SQL`].
    async fn counts(
        &self,
        channel: &str,
        now: u64,
        ids: &[String],
    ) -> Result<Vec<CountRow>, String>;
    /// [`seed_sql`]. The answer in hand does not need it, so a failure is only
    /// logged: the next answer finds the ids uncounted and tries again.
    async fn seed(&self, channel: &str, ids: &[String]);
    /// [`EXISTS_SQL`]: whether the section exists.
    async fn exists(&self, channel: &str) -> Result<bool, String>;
}

/// One listed topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TopicStat {
    /// The stored root id (a sealed root's envelope id).
    pub(crate) id: String,
    /// The root's `created_at`.
    pub(crate) created_at: u64,
    /// Newest activity: the root or its newest reply. `None` when a walk
    /// ran out of rows before finding the newest reply (unknown).
    pub(crate) last_at: Option<u64>,
    /// Author of that newest activity; `None` when it is unknown or a
    /// sealed envelope (whose outer author is the migrator, not the poster).
    pub(crate) last_pubkey: Option<String>,
    /// Replies, exact; `None` past [`COUNT_VISIT_CAP`] or the budget.
    pub(crate) replies: Option<u64>,
    /// A sealed root's original id.
    pub(crate) original: Option<String>,
    /// Every id replies may name for this topic.
    keys: Vec<String>,
    root_pubkey: Option<String>,
}

/// A computed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SectionAnswer {
    pub(crate) channel: String,
    pub(crate) as_of: u64,
    pub(crate) truncated: bool,
    pub(crate) topics: Vec<TopicStat>,
}

impl SectionAnswer {
    /// The frame payload.
    pub(crate) fn payload(&self) -> serde_json::Value {
        let topics: Vec<serde_json::Value> = self
            .topics
            .iter()
            .map(|t| {
                serde_json::json!([
                    t.id,
                    t.created_at,
                    t.last_at,
                    t.last_pubkey,
                    t.replies,
                    t.original
                ])
            })
            .collect();
        serde_json::json!({
            "channel": self.channel,
            "as_of": self.as_of,
            "truncated": self.truncated,
            "fields": FIELDS,
            "topics": topics,
        })
    }
}

/// A root row's fields, once it names a root.
struct Root {
    id: String,
    created_at: u64,
    pubkey: String,
    sealed: Option<String>,
}

/// The topics the root rows name: sealed originals read from their tags,
/// an envelope whose original is itself listed folded into the original.
fn plan_topics(rows: Vec<Root>) -> Vec<TopicStat> {
    let ids: HashSet<String> = rows.iter().map(|r| r.id.to_ascii_lowercase()).collect();
    let mut shadow: HashMap<String, String> = HashMap::new(); // original -> envelope
    let mut out: Vec<TopicStat> = Vec::new();
    for r in rows {
        let original = sealed_inner(r.sealed.as_deref());
        match original {
            Some(o) if ids.contains(&o) => {
                shadow.insert(o, r.id.clone());
            }
            Some(o) => out.push(TopicStat {
                keys: vec![r.id.clone(), o.clone()],
                id: r.id,
                created_at: r.created_at,
                last_at: None,
                last_pubkey: None,
                replies: None,
                original: Some(o),
                root_pubkey: None,
            }),
            None => out.push(TopicStat {
                keys: vec![r.id.clone()],
                id: r.id,
                created_at: r.created_at,
                last_at: None,
                last_pubkey: None,
                replies: None,
                original: None,
                root_pubkey: Some(r.pubkey),
            }),
        }
    }
    for t in &mut out {
        if let Some(env) = shadow.get(&t.id.to_ascii_lowercase()) {
            t.keys.push(env.clone());
        }
    }
    out
}

/// The client's `board_order`: newest activity first, ties by id. An
/// unknown last activity sorts by the root's creation (its lower bound).
fn board_order(a: &TopicStat, b: &TopicStat) -> std::cmp::Ordering {
    let ka = a.last_at.unwrap_or(a.created_at);
    let kb = b.last_at.unwrap_or(b.created_at);
    kb.cmp(&ka).then_with(|| a.id.cmp(&b.id))
}

/// A newest reply: (created_at, pubkey, sealed).
type Newest = (u64, String, bool);

/// A reply as [`stats_sql`] reports it.
fn parse_last(s: &str) -> Option<Newest> {
    let v: serde_json::Value = serde_json::from_str(s).ok()?;
    let ts = v.get(0)?.as_f64()?.max(0.0) as u64;
    let pk = v.get(1)?.as_str()?.to_string();
    let sealed = v.get(2).and_then(|x| x.as_i64()).unwrap_or(0) != 0;
    Some((ts, pk, sealed))
}

/// What one id's walks found.
struct Found {
    /// The activity walk ran out of rows without a reply.
    exhausted: bool,
    last: Option<Newest>,
    /// Replies, stored or counted live; `None` when neither gave a figure.
    replies: Option<u64>,
}

/// The answer for a request refused a computation slot (all
/// [`MAX_CONCURRENT`] in use), given whether the section exists.
/// A section not known to exist gets the missing-section answer (the
/// reader's own refusal), the same as a gated one, so filling the slots
/// cannot turn the refusal into an existence oracle (PR #134 re-review).
pub(crate) fn busy_answer(exists: Result<bool, String>) -> Shared {
    match exists {
        Ok(false) => Ok(None),
        Ok(true) => Err("busy".into()),
        Err(e) => Err(e),
    }
}

/// Whether a roots error means migration 0017's index is absent.
pub(crate) fn index_missing(err: &str) -> bool {
    // Absent, or present but refused by the planner for INDEXED BY.
    err.contains("no such index") || err.contains("no query solution")
}

/// Compute the answer for `channel` at `now`; `None` when the section does
/// not exist. `with`: the optional schema to try first (the caller remembers
/// what was missing). Returns the answer and what was found missing.
///
/// Statements per uncached answer: one roots statement (a second, the
/// fallback walk, only when the index is missing), one [`COUNTS_SQL`], one
/// [`stats_sql`] per [`STATS_BATCH`] ids, and [`EXISTS_SQL`] only when no root
/// was found. A section of 300 topics costs 5. A batch holding a topic whose
/// stored count does not answer costs one more, which counts it live, and one
/// to store the counts of topics seen for the first time.
///
/// Rows visited: this channel's roots (index path) or at most
/// [`ROOTS_VISIT_CAP`] topic-marked rows (walk); per id a few for the stored
/// count and at most [`ACTIVITY_WALK_ROWS`] activity rows. Only an id counted
/// live visits up to [`COUNT_VISIT_CAP`] more, until [`COUNT_BUDGET`] such rows
/// have been visited; twice that when its count is stored too.
pub(crate) async fn compute<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    with: Parts,
) -> Result<(Option<SectionAnswer>, Parts), String> {
    let mut missing = Parts::default();
    let rows = if with.index {
        match db.roots(channel, now, MAX_TOPICS + 1, true).await {
            Ok(rows) => rows,
            Err(e) if index_missing(&e) => {
                missing.index = true;
                db.roots(channel, now, MAX_TOPICS + 1, false).await?
            }
            Err(e) => return Err(e),
        }
    } else {
        db.roots(channel, now, MAX_TOPICS + 1, false).await?
    };
    let walk_capped = rows
        .iter()
        .filter_map(|r| r.walked)
        .any(|w| w as usize >= ROOTS_VISIT_CAP);
    let mut roots: Vec<Root> = rows
        .into_iter()
        .filter_map(|r| {
            Some(Root {
                id: r.id?,
                created_at: r.created_at.unwrap_or(0.0).max(0.0) as u64,
                pubkey: r.pubkey.unwrap_or_default(),
                sealed: r.sealed,
            })
        })
        .collect();
    let truncated = roots.len() > MAX_TOPICS || walk_capped;
    roots.truncate(MAX_TOPICS);
    if roots.is_empty() && !walk_capped && !db.exists(channel).await? {
        return Ok((None, missing));
    }
    let mut topics = plan_topics(roots);

    // The stored counts: `known` holds those that answer for `now`, `unseen`
    // the ids never counted.
    let mut known: HashMap<String, Option<u64>> = HashMap::new();
    let mut unseen: HashSet<String> = HashSet::new();
    if with.counts && !topics.is_empty() {
        let all: Vec<String> = topics.iter().flat_map(|t| t.keys.clone()).collect();
        match db.counts(channel, now, &all).await {
            Ok(rows) => {
                for r in rows {
                    if r.counted == 0.0 {
                        unseen.insert(r.v);
                    } else if r.replies.is_none() || r.live == 0.0 {
                        // Too many to count stays so: a live count would only
                        // walk to its cap again.
                        known.insert(r.v, r.replies.map(|n| n.max(0.0) as u64));
                    }
                }
            }
            Err(e) if crate::topic_counts::table_missing(&e) => missing.counts = true,
            Err(e) => return Err(e),
        }
    }

    // Activity for every id; live counts, for the ids without a stored one,
    // until the budget is spent.
    let mut found: HashMap<String, Found> = HashMap::new();
    let mut spent: u64 = 0;
    let mut start = 0;
    while start < topics.len() {
        let mut end = start;
        let mut ids: Vec<String> = Vec::new();
        while end < topics.len() && ids.len() + topics[end].keys.len() <= STATS_BATCH {
            ids.extend(topics[end].keys.iter().cloned());
            end += 1;
        }
        let (live, plain): (Vec<String>, Vec<String>) = ids
            .into_iter()
            .partition(|id| spent < COUNT_BUDGET && !known.contains_key(id));
        for (ids, with_counts) in [(&plain, false), (&live, true)] {
            if ids.is_empty() {
                continue;
            }
            for row in db.stats(channel, now, ids, with_counts).await? {
                let visited = row.visited.unwrap_or(0.0).max(0.0) as u64;
                spent += visited;
                let counted = row
                    .n
                    .filter(|_| with_counts && visited < COUNT_VISIT_CAP)
                    .map(|n| n.max(0.0) as u64);
                found.insert(
                    row.v.clone(),
                    Found {
                        exhausted: row.walked.unwrap_or(0.0) as i64 >= ACTIVITY_WALK_ROWS,
                        last: row.last.as_deref().and_then(parse_last),
                        replies: known.get(&row.v).copied().unwrap_or(counted),
                    },
                );
            }
        }
        let first: Vec<String> = live.into_iter().filter(|id| unseen.contains(id)).collect();
        if !first.is_empty() {
            db.seed(channel, &first).await;
        }
        start = end;
    }
    for t in &mut topics {
        let mut newest: Option<Newest> = None;
        let mut unknown = false;
        let mut replies: Option<u64> = Some(0);
        for k in &t.keys {
            match found.get(k) {
                Some(f) => {
                    match &f.last {
                        Some(l) => {
                            if newest.as_ref().is_none_or(|n| l.0 > n.0) {
                                newest = Some(l.clone());
                            }
                        }
                        // Walked its limit without a reply: the newest reply
                        // may be further back; the last activity is unknown.
                        None => unknown |= f.exhausted,
                    }
                    replies = replies.zip(f.replies).map(|(a, b)| a + b);
                }
                None => {
                    unknown = true;
                    replies = None;
                }
            }
        }
        t.replies = replies;
        if unknown {
            continue;
        }
        match newest {
            Some((ts, pk, sealed)) if ts > t.created_at => {
                t.last_at = Some(ts);
                t.last_pubkey = (!sealed).then_some(pk);
            }
            _ => {
                t.last_at = Some(t.created_at);
                t.last_pubkey = t.root_pubkey.clone();
            }
        }
    }
    topics.sort_by(board_order);

    Ok((
        Some(SectionAnswer {
            channel: channel.to_string(),
            as_of: now,
            truncated,
            topics,
        }),
        missing,
    ))
}

// ---------------------------------------------------------------------------
// Single flight
// ---------------------------------------------------------------------------

/// A shared answer: the payload, `None` for a section that does not exist,
/// or the error text.
pub(crate) type Shared = single_flight::Flown<Option<serde_json::Value>>;

/// Single flight per channel, at most [`MAX_CONCURRENT`] computations at
/// once across channels; see [`single_flight::SingleFlight`].
pub(crate) type SingleFlight =
    single_flight::SingleFlight<Option<serde_json::Value>, MAX_CONCURRENT>;

/// A request's part in a section's computation.
pub(crate) type Role<'a> = single_flight::Role<'a, Option<serde_json::Value>, MAX_CONCURRENT>;

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod d1 {
    use super::*;
    use wasm_bindgen::JsValue;

    /// [`StatsDb`] over the relay's D1 binding.
    pub(crate) struct D1Stats<'a>(pub(crate) &'a worker::D1Database);

    impl D1Stats<'_> {
        async fn all<T: serde::de::DeserializeOwned>(
            &self,
            sql: &str,
            params: &[JsValue],
        ) -> Result<Vec<T>, String> {
            self.0
                .prepare(sql)
                .bind(params)
                .map_err(|e| e.to_string())?
                .all()
                .await
                .map_err(|e| e.to_string())?
                .results()
                .map_err(|e| e.to_string())
        }
    }

    fn ids_json(ids: &[String]) -> JsValue {
        JsValue::from_str(&serde_json::to_string(ids).unwrap_or_else(|_| "[]".into()))
    }

    impl StatsDb for D1Stats<'_> {
        async fn roots(
            &self,
            channel: &str,
            now: u64,
            limit: usize,
            indexed: bool,
        ) -> Result<Vec<RootRow>, String> {
            let mut params = vec![
                JsValue::from_str(channel),
                JsValue::from_f64(now as f64),
                JsValue::from_f64(limit as f64),
            ];
            if indexed {
                self.all(&roots_indexed_sql(), &params).await
            } else {
                params.push(JsValue::from_f64(ROOTS_VISIT_CAP as f64));
                self.all(&roots_walk_sql(), &params).await
            }
        }

        async fn stats(
            &self,
            channel: &str,
            now: u64,
            ids: &[String],
            with_counts: bool,
        ) -> Result<Vec<StatsRow>, String> {
            self.all(
                &stats_sql(with_counts),
                &[
                    JsValue::from_str(channel),
                    JsValue::from_f64(now as f64),
                    ids_json(ids),
                    JsValue::from_f64(ACTIVITY_WALK_ROWS as f64),
                    JsValue::from_f64(COUNT_VISIT_CAP as f64),
                ],
            )
            .await
        }

        async fn counts(
            &self,
            channel: &str,
            now: u64,
            ids: &[String],
        ) -> Result<Vec<CountRow>, String> {
            self.all(
                COUNTS_SQL,
                &[
                    JsValue::from_str(channel),
                    JsValue::from_f64(now as f64),
                    ids_json(ids),
                ],
            )
            .await
        }

        async fn seed(&self, channel: &str, ids: &[String]) {
            let bound = self.0.prepare(seed_sql()).bind(&[
                JsValue::from_str(channel),
                ids_json(ids),
                JsValue::from_f64(COUNT_VISIT_CAP as f64),
            ]);
            let ran = match bound {
                Ok(stmt) => stmt.run().await.map(|_| ()),
                Err(e) => Err(e),
            };
            if let Err(e) = ran {
                worker::console_error!("SECTION-STATS: reply counts not stored: {e}");
            }
        }

        async fn exists(&self, channel: &str) -> Result<bool, String> {
            #[derive(Deserialize)]
            struct Hit {
                #[allow(dead_code)]
                x: f64,
            }
            let hits: Vec<Hit> = self.all(EXISTS_SQL, &[JsValue::from_str(channel)]).await?;
            Ok(!hits.is_empty())
        }
    }
}

/// A native build's stand-in for D1: every statement fails.
#[cfg(not(target_arch = "wasm32"))]
struct NoD1;

#[cfg(not(target_arch = "wasm32"))]
impl StatsDb for NoD1 {
    async fn roots(&self, _: &str, _: u64, _: usize, _: bool) -> Result<Vec<RootRow>, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn stats(&self, _: &str, _: u64, _: &[String], _: bool) -> Result<Vec<StatsRow>, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn counts(&self, _: &str, _: u64, _: &[String]) -> Result<Vec<CountRow>, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn seed(&self, _: &str, _: &[String]) {}
    async fn exists(&self, _: &str) -> Result<bool, String> {
        Err("no D1 binding in a native build".into())
    }
}

impl super::NostrRelayDO {
    /// Answer one `SECTION-STATS` frame (see the module docs). Never holds a
    /// subscription, so it does not count against the 20-subscription cap.
    pub(crate) async fn handle_section_stats(
        &self,
        session_id: u64,
        ip: &str,
        ws: &worker::WebSocket,
        id: &str,
        body: &serde_json::Value,
    ) {
        if !self.check_rate_limit(ip) {
            Self::send_closed(ws, id, REFUSE_RATE);
            return;
        }
        let Some(channel) = requested_channel(body) else {
            Self::send_closed(ws, id, REFUSE_INVALID);
            return;
        };
        let session_pubkey = self
            .sessions
            .borrow()
            .get(&session_id)
            .and_then(|s| s.authed_pubkey.clone());

        // Admission first, through the REQ/COUNT rule, before any cache or
        // shared computation.
        let zones = ZoneConfig::load(&self.env);
        let ctx = self.resolve_viewer_context(session_pubkey).await;
        let lookup = self.cached_channel_zone(&channel, &zones).await;
        if let Admission::Refuse(reason) = admission(&lookup, &zones, &ctx) {
            Self::send_closed(ws, id, reason);
            return;
        }

        let now = crate::auth::js_now_secs();
        if let Some(payload) = self.section_stats_cache.get(&channel, now) {
            Self::send_section_stats(ws, id, &payload);
            return;
        }
        let shared: Shared = match self.section_stats_flight.begin(&channel) {
            Role::Busy => busy_answer(self.section_exists(&channel).await),
            Role::Wait(slot) => slot.wait().await,
            Role::Lead(guard) => {
                let with = Parts {
                    index: now >= self.section_stats_index_retry.get(),
                    counts: now >= self.section_stats_counts_retry.get(),
                };
                let result = match self.compute_section_stats(&channel, now, with).await {
                    Ok((answer, missing)) => {
                        let retry_at = now.saturating_add(INDEX_RETRY_SECS);
                        if missing.index {
                            self.section_stats_index_retry.set(retry_at);
                        }
                        if missing.counts {
                            self.section_stats_counts_retry.set(retry_at);
                        }
                        Ok(answer.map(|a| a.payload()))
                    }
                    Err(e) => Err(e),
                };
                if let Ok(Some(payload)) = &result {
                    self.section_stats_cache
                        .insert(&channel, payload.clone(), now);
                }
                guard.finish(result.clone());
                result
            }
        };
        match shared {
            Ok(Some(payload)) => Self::send_section_stats(ws, id, &payload),
            // No such section: the same refusal as an unreadable one.
            Ok(None) => Self::send_closed(ws, id, refusal_for(&ctx)),
            Err(e) => {
                worker::console_error!("SECTION-STATS {id}: {e}");
                Self::send_closed(ws, id, REFUSE_BUSY);
            }
        }
    }

    /// The answer for an admitted request (`None`: no such section), and
    /// what of the optional schema was found missing.
    #[cfg(target_arch = "wasm32")]
    async fn compute_section_stats(
        &self,
        channel: &str,
        now: u64,
        with: Parts,
    ) -> Result<(Option<SectionAnswer>, Parts), String> {
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;
        compute(&d1::D1Stats(&db), channel, now, with).await
    }

    /// Native builds have no D1: the pipeline runs against [`NoD1`], so
    /// every request is answered busy.
    #[cfg(not(target_arch = "wasm32"))]
    async fn compute_section_stats(
        &self,
        channel: &str,
        now: u64,
        with: Parts,
    ) -> Result<(Option<SectionAnswer>, Parts), String> {
        compute(&NoD1, channel, now, with).await
    }

    /// [`EXISTS_SQL`] through D1.
    #[cfg(target_arch = "wasm32")]
    async fn section_exists(&self, channel: &str) -> Result<bool, String> {
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;
        d1::D1Stats(&db).exists(channel).await
    }

    /// Native builds have no D1.
    #[cfg(not(target_arch = "wasm32"))]
    async fn section_exists(&self, channel: &str) -> Result<bool, String> {
        NoD1.exists(channel).await
    }

    fn send_section_stats(ws: &worker::WebSocket, id: &str, payload: &serde_json::Value) {
        Self::send(ws, &serde_json::json!([VERB, id, payload]));
    }
}

#[cfg(test)]
#[path = "section_stats_tests.rs"]
mod tests;
