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
//! database keeps (ADR-2057, [`crate::topic_counts`]). For the rest every
//! topic gets a first look ([`NEAR_ACTIVITY`], [`NEAR_COUNT`]), and those it
//! does not settle a second ([`DEEP_ACTIVITY`], [`DEEP_COUNT`]). What that
//! does not settle either is unknown, `null`.
//!
//! The whole answer is worked out within [`ANSWER_ROWS_BUDGET`] rows: a
//! [`Meter`] is charged with what the database says each statement read, and
//! once the budget is used up no other statement is begun, and the figures
//! still missing are `null`. No statement can read more than
//! [`STATEMENT_ROWS_MAX`], so [`ANSWER_ROWS_CEILING`] holds for any section.
//! Counts taken on the way are kept, so the next answer goes on from there.
//!
//! A post is judged by its first two tags when it is written as the clients
//! write it, whatever follows them. Any other is taken apart only when its
//! tags are few ([`few_tags`]); a figure that depends on one that is not is
//! unknown, never wrong.
//!
//! Walks count towards their limits only messages of the channel
//! ([`counts_towards_limit`]); [`WALK_ROWS_MAX`] bounds what one walk reads in
//! all. Answers, and failures, are memoised per channel for [`MEMO_TTL_SECS`]
//! from when they are ready (admission is decided before the memo is read),
//! one computation per channel runs at a time with every concurrent reader
//! waiting for it, and at most [`MAX_CONCURRENT`] run at once.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::nip_handlers::{channel_read_decision_for, ReadDecision, ViewerContext};
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(unused_imports, reason = "SQL is run through D1 only")
)]
use super::post_rules::{
    expired, has_tag, is_edit, marked_e, own_channel, sealed_inner, SEALED_TAGS,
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

/// How far one walk over the rows naming a topic goes, newest first: `counted`
/// messages of the channel ([`counts_towards_limit`]), and `rows` rows whoever may
/// read them. A walk that reaches either end without its answer has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reach {
    pub(crate) counted: u64,
    pub(crate) rows: u64,
}

/// The first look at every topic, for its last activity and for its replies.
pub(crate) const NEAR_ACTIVITY: Reach = Reach {
    counted: 8,
    rows: 64,
};
/// See [`NEAR_ACTIVITY`].
pub(crate) const NEAR_COUNT: Reach = Reach {
    counted: 64,
    rows: 64,
};

/// The second look, for the topics the first one did not settle. What it does not
/// settle either is unknown.
pub(crate) const DEEP_ACTIVITY: Reach = Reach {
    counted: 256,
    rows: WALK_ROWS_MAX,
};
/// See [`DEEP_ACTIVITY`].
pub(crate) const DEEP_COUNT: Reach = Reach {
    counted: COUNT_VISIT_CAP,
    rows: WALK_ROWS_MAX,
};

/// Most messages of the channel one topic's count visits. A topic with more messages
/// naming it (replies, but also edits) reports its count as unknown (`null`); the
/// per-topic COUNT still supplies it.
pub(crate) const COUNT_VISIT_CAP: u64 = 1_000;

/// Most `e`-tag rows one walk reads, whoever may read them.
pub(crate) const WALK_ROWS_MAX: u64 = 4_000;

/// The longest `tags` text, in bytes, not characters, that is read tag by tag. A post
/// of the forum has a few hundred.
pub(crate) const TAGS_READ_MAX: usize = 2_000;

/// The most tags read one by one, for a post not written as the clients write it.
pub(crate) const TAGS_READ_COUNT: u64 = 16;

/// Rows one answer may read before it stops asking: what it has not found by then
/// is unknown. Checked before each statement, so an answer reads at most this and
/// one statement more ([`ANSWER_ROWS_CEILING`]).
pub(crate) const ANSWER_ROWS_BUDGET: u64 = 1_500_000;

/// The most rows one statement here may read, whatever is stored.
pub(crate) const STATEMENT_ROWS_MAX: u64 = 1_000_000;

/// The most rows one answer reads, whatever is stored.
pub(crate) const ANSWER_ROWS_CEILING: u64 = ANSWER_ROWS_BUDGET + STATEMENT_ROWS_MAX;

/// Rows read for a message that counts: its row again, and at most six passes over
/// its tags, each of which D1 counts as one row for a tag and one or two more.
const COUNTED_ROWS: u64 = 1 + 6 * (TAGS_READ_COUNT + 2);

/// The most rows one topic's last activity costs: the walk, and when it found nothing
/// the walk again to see whether it had come to an end.
const fn activity_rows(r: Reach) -> u64 {
    7 * r.rows + r.counted * COUNTED_ROWS
}

/// The most rows one topic's count costs, stored or not.
const fn count_rows(r: Reach) -> u64 {
    4 * r.rows + r.counted * COUNTED_ROWS
}

/// Topics per statement of the first look (bound as one JSON array).
pub(crate) const STATS_BATCH: usize = 100;
/// Topics per statement of the second look.
pub(crate) const DEEP_ACTIVITY_BATCH: usize = 16;
/// See [`DEEP_ACTIVITY_BATCH`].
pub(crate) const DEEP_COUNT_BATCH: usize = 8;

/// The most rows the roots statements read for a channel.
const ROOTS_ROWS: u64 = ROOTS_READ_MAX as u64 * (2 + COUNTED_ROWS) + 4 * ROOTS_VISIT_CAP as u64;

/// The most rows [`COUNTS_SQL`] reads: a few for each id, of which a topic has two
/// at most.
const COUNTS_ROWS: u64 = 5 * 2 * (MAX_TOPICS as u64 + 1);

const _: () = {
    assert!(STATS_BATCH as u64 * activity_rows(NEAR_ACTIVITY) <= STATEMENT_ROWS_MAX);
    assert!(STATS_BATCH as u64 * count_rows(NEAR_COUNT) <= STATEMENT_ROWS_MAX);
    assert!(DEEP_ACTIVITY_BATCH as u64 * activity_rows(DEEP_ACTIVITY) <= STATEMENT_ROWS_MAX);
    assert!(DEEP_COUNT_BATCH as u64 * count_rows(DEEP_COUNT) <= STATEMENT_ROWS_MAX);
    assert!(ROOTS_ROWS <= STATEMENT_ROWS_MAX);
    assert!(COUNTS_ROWS <= STATEMENT_ROWS_MAX);
    assert!(ANSWER_ROWS_CEILING == 2_500_000);
    assert!(LISTING_ROWS_BUDGET + ROOTS_ROWS < ANSWER_ROWS_BUDGET);
};

/// Most section-stats computations running at once in this isolate, across
/// channels (one per channel by single flight).
pub(crate) const MAX_CONCURRENT: u32 = 2;

/// After the roots index is found missing, how long the relay goes straight
/// to the fallback walk before trying the index again, in seconds.
pub(crate) const INDEX_RETRY_SECS: u64 = 600;

/// Most topic-marked tag rows the fallback roots walk visits (used only
/// while migration 0017's index is absent); hitting it sets `truncated`.
pub(crate) const ROOTS_VISIT_CAP: usize = 20_000;

/// Most messages of the channel marked as topics that one statement looks at to find
/// its topic roots.
pub(crate) const ROOTS_READ_MAX: usize = 2_000;

/// The roots are looked for until so many rows were read. When some were not looked at
/// by then, the answer is `truncated`.
pub(crate) const LISTING_ROWS_BUDGET: u64 = 400_000;

/// How long an answer, or the failure to compute one, is reused for the same channel,
/// in seconds from the end of the computation.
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

/// The first `rows` tag rows naming `value`, newest first.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn rows_naming(value: &str, when: &str, rows: &str) -> String {
    format!(
        "SELECT t.event_id AS event_id, t.created_at AS created_at FROM event_tags t \
         WHERE t.name = 'e' AND t.value = {value}{when} \
         ORDER BY t.created_at DESC, t.event_id DESC LIMIT {rows}"
    )
}

/// The newest messages naming `value` that are filed in channel `?1`
/// ([`counts_towards_limit`]), at most `counted`, among [`rows_naming`]. It has no
/// order of its own: the join is in the order of those rows (`CROSS JOIN` fixes
/// which is the outer), and to sort them again would read them all.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn walk_sql(value: &str, when: &str, counted: &str, rows: &str) -> String {
    format!(
        "SELECT named.event_id AS eid \
         FROM ({}) named CROSS JOIN events o ON o.id = named.event_id \
         WHERE {} LIMIT {counted}",
        rows_naming(value, when, rows),
        counts_towards_limit()
    )
}

/// `counted` when so many rows name `value` that a walk may have stopped before the
/// end of them, else `seen`: what a walk that did not see all says it visited.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn visited_sql(value: &str, when: &str, counted: &str, rows: &str, seen: &str) -> String {
    format!(
        "CASE WHEN (SELECT COUNT(*) FROM ({})) >= {rows} THEN {counted} ELSE {seen} END",
        rows_naming(value, when, rows)
    )
}

/// Whether the tags of `alias` are few and short enough to be read one by one.
pub(crate) fn few_tags(alias: &str) -> String {
    format!(
        "octet_length({alias}.tags) <= {TAGS_READ_MAX} \
         AND json_array_length({alias}.tags) <= {TAGS_READ_COUNT}"
    )
}

/// Whether the text `"name"` is nowhere in the tags of `alias`, so that no tag has
/// that name or marker. (The relay writes the column itself, without escapes.)
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn without(alias: &str, name: &str) -> String {
    format!("instr({alias}.tags, '\"{name}\"') = 0")
}

/// Whether `r` is a reply to `value` in channel `?1`: 1, 0, or NULL when that is not
/// looked into. `and`: a further condition, on the tags read one by one. The triggers
/// of [`crate::topic_counts`] apply the same rule.
///
/// The clients write the channel first, marked `root`, and the topic second, marked
/// `reply`. The first `root` mark decides where a post is filed, so one that begins
/// with another channel's is no reply here, nor is one without any `reply` mark; and
/// one written as the clients do is judged by those two tags, as long as nothing says
/// it is an edit or expires. All that holds however many tags follow. Any other post
/// is read tag by tag when it has few tags, and is not looked into when it has many.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn reply_or_unknown(value: &str, and: &str) -> String {
    let filed =
        "json_extract(r.tags, '$[0][0]') = 'e' AND json_extract(r.tags, '$[0][3]') = 'root'";
    format!(
        "CASE WHEN {} THEN 0 \
         WHEN {filed} AND json_extract(r.tags, '$[0][1]') IS NOT ?1 THEN 0 \
         WHEN {filed} AND json_extract(r.tags, '$[1][0]') = 'e' \
              AND json_extract(r.tags, '$[1][3]') = 'reply' AND {} AND {} \
         THEN json_extract(r.tags, '$[1][1]') IS {value} \
         WHEN {} THEN COALESCE({} = ?1 AND {} = {value} AND NOT {}{and}, 0) END",
        without("r", "reply"),
        without("r", "edit"),
        without("r", "expiration"),
        few_tags("r"),
        own_channel("r"),
        marked_e("r", "reply"),
        is_edit("r"),
    )
}

/// [`reply_or_unknown`] for a reply that has not expired at `?2`.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn reply_now(value: &str) -> String {
    reply_or_unknown(value, &format!(" AND NOT {}", expired("r", "?2")))
}

/// Whether `r` carries a tag `name`; `else_` when that is not looked into.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn carries(alias: &str, name: &str, else_: &str) -> String {
    format!(
        "CASE WHEN {} THEN 0 WHEN {} THEN {} ELSE {else_} END",
        without(alias, name),
        few_tags(alias),
        has_tag(alias, name)
    )
}

/// The checks a candidate root row `ev` must pass for channel `?1` at `?2`: 1, 0, or
/// NULL when that is not looked into (as [`reply_or_unknown`]).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn root_or_unknown() -> String {
    format!(
        "CASE WHEN json_extract(ev.tags, '$[0][0]') = 'e' \
              AND json_extract(ev.tags, '$[0][3]') = 'root' AND {} AND {} \
         THEN json_extract(ev.tags, '$[0][1]') = ?1 \
         WHEN json_extract(ev.tags, '$[1][0]') = 'e' \
              AND json_extract(ev.tags, '$[1][3]') = 'reply' THEN 0 \
         WHEN {} THEN COALESCE({} = ?1 AND {} IS NULL AND NOT {}, 0) END",
        without("ev", "reply"),
        without("ev", "expiration"),
        few_tags("ev"),
        marked_e("ev", "root"),
        marked_e("ev", "reply"),
        expired("ev", "?2"),
    )
}

/// The columns of a candidate root: `root` is [`root_or_unknown`]. A `sealed` that is
/// not looked into makes the row one too.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
fn root_columns() -> String {
    let unread = format!(
        "NOT ({}) AND NOT ({})",
        without("ev", "sealed"),
        few_tags("ev")
    );
    format!(
        "ev.id AS id, ev.created_at AS created_at, ev.pubkey AS pubkey, \
         CASE WHEN {} THEN '[]' WHEN {} THEN {SEALED_TAGS} END AS sealed, \
         CASE WHEN {unread} THEN NULL ELSE {} END AS root",
        without("ev", "sealed"),
        few_tags("ev"),
        root_or_unknown()
    )
}

/// The channel's messages marked as topics, through migration 0017's partial index
/// (keyed by the first tag's value), newest first: `?1` channel, `?2` now, `?3` row
/// limit, and those before the message of second `?4` and id `?5`. Reads this
/// channel's and nothing else. Fails with "no such index" while 0017 is not
/// applied; [`compute`] then uses [`roots_walk_sql`]. Columns `id`, `created_at`,
/// `pubkey`, `sealed`, `root`, `walked` (always NULL here).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn roots_indexed_sql() -> String {
    format!(
        "SELECT {}, NULL AS walked \
         FROM events ev INDEXED BY idx_events_topic_root_channel \
         WHERE ev.kind = 42 AND instr(ev.tags, '[\"t\",\"topic\"]') > 0 \
           AND json_extract(ev.tags, '$[0][1]') = ?1 \
           AND (ev.created_at, ev.id) < (?4, ?5) \
         ORDER BY ev.created_at DESC, ev.id DESC LIMIT ?3",
        root_columns()
    )
}

/// The fallback without the index: the relay's topic-marked rows newest
/// first, at most `?4` of them ([`ROOTS_VISIT_CAP`]), kept when they name
/// this channel: `?1` channel, `?2` now, `?3` row limit, and those before the message
/// of second `?5` and id `?6`. Always one
/// row at least: `walked` (rows visited) on every row, and a row with a
/// NULL `id` when none was found.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn roots_walk_sql() -> String {
    let walk = "SELECT t.event_id AS eid, t.created_at AS tat FROM event_tags t \
                WHERE t.name = 't' AND t.value = 'topic' \
                  AND (t.created_at, t.event_id) < (?5, ?6) \
                ORDER BY t.created_at DESC, t.event_id DESC LIMIT ?4";
    format!(
        "SELECT rt.id AS id, rt.created_at AS created_at, rt.pubkey AS pubkey, rt.sealed AS sealed, \
         rt.root AS root, (SELECT COUNT(*) FROM ({walk})) AS walked \
         FROM (SELECT 1) one LEFT JOIN ( \
           SELECT {} \
           FROM ({walk}) wk CROSS JOIN events ev ON ev.id = wk.eid \
           WHERE EXISTS (SELECT 1 FROM event_tags c \
                         WHERE c.name = 'e' AND c.value = ?1 AND c.event_id = ev.id) \
             AND ev.kind = 42 \
           LIMIT ?3) rt ON 1",
        root_columns()
    )
}

/// Each id's newest reply: `?1` channel, `?2` now, `?3` JSON array of ids, `?4` and
/// `?5` the walk's [`Reach`]. The walk reads the `e`-tag rows naming the id newest
/// first on `idx_event_tags_time`, so its first reply is the newest and the rest of
/// it is not read. Columns: `v`; `last` (`[created_at, pubkey, sealed]` of the newest
/// reply, `[]` when a message that was not looked into comes before one, NULL when
/// the walk found neither); `walked` (messages visited, only when `last` is NULL).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn activity_sql() -> String {
    let seen = format!(
        "(SELECT COUNT(*) FROM ({}))",
        walk_sql("a.v", "", "?4", "?5")
    );
    format!(
        "SELECT a.v AS v, a.last AS last, CASE WHEN a.last IS NULL THEN {} ELSE 0 END AS walked \
         FROM (SELECT jv.value AS v, \
           (SELECT CASE WHEN q.reply IS NULL THEN '[]' \
                        ELSE json_array(q.created_at, q.pubkey, q.sealed) END \
              FROM (SELECT r.created_at AS created_at, r.pubkey AS pubkey, {} AS sealed, \
                           {} AS reply \
                    FROM ({}) x CROSS JOIN events r ON r.id = x.eid) q \
              WHERE q.reply IS NOT 0 LIMIT 1) AS last \
           FROM json_each(?3) jv) a",
        visited_sql("a.v", "", "?4", "?5", &seen),
        carries("r", "sealed", "1"),
        reply_now("jv.value"),
        walk_sql("jv.value", "", "?4", "?5"),
    )
}

/// Each id's replies as of `?2`, counted from the messages: binds as [`activity_sql`].
/// The count is as of the answer's `as_of`, like COUNT's `until`: the client adds
/// replies dated after it, so one dated ahead of the relay's clock must not be in
/// both. Columns: `v`; `n`, NULL when the walk did not see all or one message was not
/// looked into.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn live_counts_sql() -> String {
    let by_now = " AND t.created_at <= ?2";
    format!(
        "SELECT jv.value AS v, (SELECT CASE WHEN {} >= ?4 OR COUNT(q.reply) < COUNT(*) \
                THEN NULL ELSE TOTAL(q.reply) END \
           FROM (SELECT {} AS reply FROM ({}) y CROSS JOIN events r ON r.id = y.eid) q) AS n \
         FROM json_each(?3) jv",
        visited_sql("jv.value", by_now, "?4", "?5", "COUNT(*)"),
        reply_now("jv.value"),
        walk_sql("jv.value", by_now, "?4", "?5"),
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
/// channel `?1`, each by a walk of [`Reach`] `?3`, `?4`. One statement, so no write
/// falls between the count and the row the triggers then keep; a row stored
/// meanwhile stands. An id the walk does not settle gets no row, or with `?5` = 1 the
/// one that says it cannot be counted.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) fn seed_sql() -> String {
    format!(
        "INSERT INTO topic_reply_counts (topic, channel, replies, expiring) \
         WITH found AS MATERIALIZED (SELECT jv.value AS v, \
           (SELECT json_array({} >= ?3 OR COUNT(q.reply) < COUNT(*), \
                              TOTAL(q.reply), TOTAL(q.reply AND q.expires)) FROM ( \
              SELECT {} AS reply, {} AS expires \
              FROM ({}) y CROSS JOIN events r ON r.id = y.eid) q) AS a \
           FROM json_each(?2) jv) \
         SELECT found.v, ?1, \
           CASE WHEN json_extract(found.a, '$[0]') THEN NULL \
                ELSE CAST(json_extract(found.a, '$[1]') - json_extract(found.a, '$[2]') AS INTEGER) END, \
           CAST(json_extract(found.a, '$[2]') AS INTEGER) \
         FROM found WHERE ?5 = 1 OR NOT json_extract(found.a, '$[0]') \
         ON CONFLICT (topic, channel) DO NOTHING",
        visited_sql("jv.value", "", "?3", "?4", "COUNT(*)"),
        reply_or_unknown("jv.value", ""),
        carries("r", "expiration", "0"),
        walk_sql("jv.value", "", "?3", "?4"),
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
    /// Whether it is a root of the channel; NULL when that was not looked into.
    pub(crate) root: Option<f64>,
    /// Topic-marked rows the fallback walk visited (NULL on the index path).
    pub(crate) walked: Option<f64>,
}

/// One row of [`activity_sql`].
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ActivityRow {
    pub(crate) v: String,
    pub(crate) last: Option<String>,
    pub(crate) walked: Option<f64>,
}

/// One row of [`live_counts_sql`].
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct LiveRow {
    pub(crate) v: String,
    pub(crate) n: Option<f64>,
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

/// A statement's rows, and how many rows the database says it read for them.
pub(crate) type Read<T> = Result<(Vec<T>, Option<u64>), String>;

/// The statements [`compute`] runs, so the pipeline is the same against D1
/// and against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait StatsDb {
    /// [`roots_indexed_sql`] when `indexed`, else [`roots_walk_sql`]: at most
    /// [`ROOTS_READ_MAX`] rows, those before the message of second and id `before`.
    async fn roots(
        &self,
        channel: &str,
        now: u64,
        before: &(u64, String),
        indexed: bool,
    ) -> Read<RootRow>;
    /// [`activity_sql`].
    async fn activity(&self, ch: &str, now: u64, ids: &[String], reach: Reach)
        -> Read<ActivityRow>;
    /// [`live_counts_sql`].
    async fn live_counts(&self, ch: &str, now: u64, ids: &[String], reach: Reach) -> Read<LiveRow>;
    /// [`COUNTS_SQL`].
    async fn counts(&self, channel: &str, now: u64, ids: &[String]) -> Read<CountRow>;
    /// [`seed_sql`]; `last`: an id the walk does not settle is stored as not
    /// countable. Answers with the rows read.
    async fn seed(
        &self,
        channel: &str,
        ids: &[String],
        reach: Reach,
        last: bool,
    ) -> Result<Option<u64>, String>;
    /// [`EXISTS_SQL`]: whether the section exists.
    async fn exists(&self, channel: &str) -> Result<bool, String>;
}

/// The rows one answer has read.
#[derive(Debug, Default)]
pub(crate) struct Meter {
    pub(crate) rows: u64,
}

impl Meter {
    /// Charge a statement: what the database says it read, or without that the most
    /// it can read.
    fn charge(&mut self, read: Option<u64>, most: u64) {
        self.rows = self.rows.saturating_add(read.unwrap_or(most));
    }

    /// The rows of an answered statement, charged.
    fn take<T>(&mut self, read: Read<T>, most: u64) -> Result<Vec<T>, String> {
        let (rows, n) = read?;
        self.charge(n, most);
        Ok(rows)
    }

    /// Whether the answer may ask for more.
    fn open(&self) -> bool {
        self.rows < ANSWER_ROWS_BUDGET
    }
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
    /// Replies, exact; `None` past [`COUNT_VISIT_CAP`] or [`ANSWER_ROWS_BUDGET`].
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

/// What is known of one id's newest reply.
enum Newer {
    /// Nothing: its walk came to no end, or it was never asked.
    Unknown,
    /// It has none.
    None,
    Reply(Newest),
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

/// Before the newest message there can be, as a second and an id.
const NEWEST: (u64, String) = (1 << 53, String::new());

/// Compute the answer for `channel` at `now`; `None` when the section does
/// not exist. `with`: the optional schema to try first (the caller remembers
/// what was missing). Returns the answer and what was found missing.
///
/// First the roots and the reply counts the database keeps; then a first look at
/// every topic: its last activity, and its count where none is kept, which is stored
/// at once. The topics the first look does not settle get a second, a few at a
/// time. Before each statement [`Meter::open`] is asked, so that the whole reads at
/// most [`ANSWER_ROWS_CEILING`] rows; what is not found by then is unknown.
pub(crate) async fn compute<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    with: Parts,
) -> Result<(Option<SectionAnswer>, Parts), String> {
    compute_metered(db, channel, now, with, &mut Meter::default()).await
}

/// [`compute`], charging `meter`.
pub(crate) async fn compute_metered<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    with: Parts,
    meter: &mut Meter,
) -> Result<(Option<SectionAnswer>, Parts), String> {
    let mut missing = Parts::default();
    let mut marked: Vec<RootRow> = Vec::new();
    let mut before = NEWEST;
    let mut indexed = with.index;
    // Not all were looked at, or one could not be told.
    let mut cut = loop {
        let mut read = db.roots(channel, now, &before, indexed).await;
        if indexed && matches!(&read, Err(e) if index_missing(e)) {
            missing.index = true;
            indexed = false;
            read = db.roots(channel, now, &before, indexed).await;
        }
        let rows = meter.take(read, ROOTS_ROWS)?;
        let walked = rows.iter().filter_map(|r| r.walked);
        let walk_capped = walked.max_by(f64::total_cmp).unwrap_or(0.0) as usize >= ROOTS_VISIT_CAP;
        let page: Vec<RootRow> = rows.into_iter().filter(|r| r.id.is_some()).collect();
        let more = page.len() >= ROOTS_READ_MAX;
        if let Some(RootRow {
            id: Some(id),
            created_at: Some(at),
            ..
        }) = page.last()
        {
            before = (*at as u64, id.clone());
        }
        marked.extend(page.into_iter().filter(|r| r.root != Some(0.0)));
        if !more {
            break more || walk_capped;
        }
        let found = marked.iter().filter(|r| r.root.is_some()).count();
        if found > MAX_TOPICS || meter.rows >= LISTING_ROWS_BUDGET {
            break true;
        }
    };
    cut |= marked.iter().any(|r| r.root.is_none());
    let mut roots: Vec<Root> = marked
        .into_iter()
        .filter(|r| r.root == Some(1.0))
        .filter_map(|r| {
            Some(Root {
                id: r.id?,
                created_at: r.created_at.unwrap_or(0.0).max(0.0) as u64,
                pubkey: r.pubkey.unwrap_or_default(),
                sealed: r.sealed,
            })
        })
        .collect();
    let truncated = roots.len() > MAX_TOPICS || cut;
    roots.truncate(MAX_TOPICS);
    if roots.is_empty() && !cut && !db.exists(channel).await? {
        return Ok((None, missing));
    }
    let mut topics = plan_topics(roots);
    let all: Vec<String> = topics.iter().flat_map(|t| t.keys.clone()).collect();

    // The kept counts. `replies`: what is settled, `None` when it cannot be counted;
    // `unseen`: never counted; `live`: the kept figure does not answer for `now`.
    let mut replies: HashMap<String, Option<u64>> = HashMap::new();
    let mut unseen: Vec<String> = Vec::new();
    let mut live: Vec<String> = Vec::new();
    if with.counts && !all.is_empty() {
        match db.counts(channel, now, &all).await {
            Err(e) if crate::topic_counts::table_missing(&e) => {
                missing.counts = true;
                live = all.clone();
            }
            read => {
                for r in meter.take(read, COUNTS_ROWS)? {
                    sort_count(r, &mut replies, &mut live, &mut unseen);
                }
            }
        }
    } else {
        live = all.clone();
    }

    // The first look: activity, then counts.
    let mut newer: HashMap<String, Newer> = HashMap::new();
    let mut again: Vec<String> = Vec::new();
    for ids in all.chunks(STATS_BATCH) {
        look(
            db,
            channel,
            now,
            ids,
            NEAR_ACTIVITY,
            meter,
            &mut newer,
            &mut again,
        )
        .await?;
    }
    store_counts(db, channel, &unseen, NEAR_COUNT, STATS_BATCH, meter).await;
    let mut uncounted = recount(db, channel, now, unseen, meter, &mut replies, &mut live).await?;
    count_live(
        db,
        channel,
        now,
        &live,
        NEAR_COUNT,
        STATS_BATCH,
        meter,
        &mut replies,
    )
    .await?;

    // The second, for what the first left open.
    for ids in again.chunks(DEEP_ACTIVITY_BATCH) {
        look(
            db,
            channel,
            now,
            ids,
            DEEP_ACTIVITY,
            meter,
            &mut newer,
            &mut Vec::new(),
        )
        .await?;
    }
    if !uncounted.is_empty() && meter.open() {
        store_counts(db, channel, &uncounted, DEEP_COUNT, DEEP_COUNT_BATCH, meter).await;
        let mut late = Vec::new();
        uncounted = recount(db, channel, now, uncounted, meter, &mut replies, &mut late).await?;
        live.extend(late);
        // Counts could not be stored: count without.
        live.append(&mut uncounted);
    }
    live.retain(|id| !replies.contains_key(id));
    count_live(
        db,
        channel,
        now,
        &live,
        DEEP_COUNT,
        DEEP_COUNT_BATCH,
        meter,
        &mut replies,
    )
    .await?;

    for t in &mut topics {
        t.replies = t
            .keys
            .iter()
            .try_fold(0, |sum, k| Some(sum + replies.get(k).copied().flatten()?));
        let mut newest: Option<Newest> = None;
        let mut unknown = false;
        for k in &t.keys {
            match newer.remove(k).unwrap_or(Newer::Unknown) {
                Newer::Unknown => unknown = true,
                Newer::None => {}
                Newer::Reply(l) => {
                    if newest.as_ref().is_none_or(|n| l.0 > n.0) {
                        newest = Some(l);
                    }
                }
            }
        }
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

/// Put an id where its kept count says it belongs. One that cannot be counted stays
/// so: a live count would only come to its cap again.
fn sort_count(
    r: CountRow,
    replies: &mut HashMap<String, Option<u64>>,
    live: &mut Vec<String>,
    unseen: &mut Vec<String>,
) {
    if r.counted == 0.0 {
        unseen.push(r.v);
    } else if r.replies.is_none() || r.live == 0.0 {
        replies.insert(r.v, r.replies.map(|n| n.max(0.0) as u64));
    } else {
        live.push(r.v);
    }
}

/// One look at the last activity of `ids`. What it does not settle goes to `again`.
#[allow(clippy::too_many_arguments)]
async fn look<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    ids: &[String],
    reach: Reach,
    meter: &mut Meter,
    newer: &mut HashMap<String, Newer>,
    again: &mut Vec<String>,
) -> Result<(), String> {
    if !meter.open() {
        return Ok(());
    }
    let most = ids.len() as u64 * activity_rows(reach);
    let read = db.activity(channel, now, ids, reach).await;
    for row in meter.take(read, most)? {
        let found = match row.last.as_deref() {
            Some(last) => parse_last(last).map_or(Newer::Unknown, Newer::Reply),
            None if row.walked.unwrap_or(0.0).max(0.0) as u64 >= reach.counted => {
                again.push(row.v.clone());
                Newer::Unknown
            }
            None => Newer::None,
        };
        newer.insert(row.v, found);
    }
    Ok(())
}

/// Count and store `ids`. A failure is only logged: the ids are found uncounted, and
/// the next answer tries again.
async fn store_counts<D: StatsDb>(
    db: &D,
    channel: &str,
    ids: &[String],
    reach: Reach,
    batch: usize,
    meter: &mut Meter,
) {
    for ids in ids.chunks(batch) {
        if !meter.open() {
            return;
        }
        let most = ids.len() as u64 * count_rows(reach);
        match db.seed(channel, ids, reach, reach == DEEP_COUNT).await {
            Ok(read) => meter.charge(read, most),
            Err(e) => {
                meter.charge(None, most);
                worker::console_error!("SECTION-STATS: reply counts not stored: {e}");
                return;
            }
        }
    }
}

/// Read the kept counts of `ids` again; those still without one are returned.
async fn recount<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    ids: Vec<String>,
    meter: &mut Meter,
    replies: &mut HashMap<String, Option<u64>>,
    live: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let mut left = Vec::new();
    if !ids.is_empty() {
        for r in meter.take(db.counts(channel, now, &ids).await, COUNTS_ROWS)? {
            sort_count(r, replies, live, &mut left);
        }
    }
    Ok(left)
}

/// Count the replies to `ids` from the messages. An id not settled is left out.
#[allow(clippy::too_many_arguments)]
async fn count_live<D: StatsDb>(
    db: &D,
    channel: &str,
    now: u64,
    ids: &[String],
    reach: Reach,
    batch: usize,
    meter: &mut Meter,
    replies: &mut HashMap<String, Option<u64>>,
) -> Result<(), String> {
    for ids in ids.chunks(batch) {
        if !meter.open() {
            break;
        }
        let most = ids.len() as u64 * count_rows(reach);
        let read = db.live_counts(channel, now, ids, reach).await;
        for row in meter.take(read, most)? {
            if let Some(n) = row.n {
                replies.insert(row.v, Some(n.max(0.0) as u64));
            }
        }
    }
    Ok(())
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
        ) -> Read<T> {
            let answer = self
                .0
                .prepare(sql)
                .bind(params)
                .map_err(|e| e.to_string())?
                .all()
                .await
                .map_err(|e| e.to_string())?;
            let read = super::super::storage::rows_read(&answer);
            Ok((answer.results().map_err(|e| e.to_string())?, read))
        }

        async fn walk<T: serde::de::DeserializeOwned>(
            &self,
            sql: &str,
            channel: &str,
            now: u64,
            ids: &[String],
            reach: Reach,
        ) -> Read<T> {
            let params = [
                JsValue::from_str(channel),
                JsValue::from_f64(now as f64),
                ids_json(ids),
                JsValue::from_f64(reach.counted as f64),
                JsValue::from_f64(reach.rows as f64),
            ];
            self.all(sql, &params).await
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
            before: &(u64, String),
            indexed: bool,
        ) -> Read<RootRow> {
            let mut params = vec![
                JsValue::from_str(channel),
                JsValue::from_f64(now as f64),
                JsValue::from_f64(ROOTS_READ_MAX as f64),
            ];
            if !indexed {
                params.push(JsValue::from_f64(ROOTS_VISIT_CAP as f64));
            }
            params.push(JsValue::from_f64(before.0 as f64));
            params.push(JsValue::from_str(&before.1));
            if indexed {
                self.all(&roots_indexed_sql(), &params).await
            } else {
                self.all(&roots_walk_sql(), &params).await
            }
        }

        async fn activity(
            &self,
            ch: &str,
            now: u64,
            ids: &[String],
            reach: Reach,
        ) -> Read<ActivityRow> {
            self.walk(&activity_sql(), ch, now, ids, reach).await
        }

        async fn live_counts(
            &self,
            ch: &str,
            now: u64,
            ids: &[String],
            reach: Reach,
        ) -> Read<LiveRow> {
            self.walk(&live_counts_sql(), ch, now, ids, reach).await
        }

        async fn counts(&self, channel: &str, now: u64, ids: &[String]) -> Read<CountRow> {
            let params = [
                JsValue::from_str(channel),
                JsValue::from_f64(now as f64),
                ids_json(ids),
            ];
            self.all(COUNTS_SQL, &params).await
        }

        async fn seed(
            &self,
            channel: &str,
            ids: &[String],
            reach: Reach,
            last: bool,
        ) -> Result<Option<u64>, String> {
            let params = [
                JsValue::from_str(channel),
                ids_json(ids),
                JsValue::from_f64(reach.counted as f64),
                JsValue::from_f64(reach.rows as f64),
                JsValue::from_f64(f64::from(u8::from(last))),
            ];
            let bound = self.0.prepare(seed_sql()).bind(&params);
            let answer = bound.map_err(|e| e.to_string())?.run().await;
            Ok(super::super::storage::rows_read(
                &answer.map_err(|e| e.to_string())?,
            ))
        }

        async fn exists(&self, channel: &str) -> Result<bool, String> {
            #[derive(Deserialize)]
            struct Hit {
                #[allow(dead_code)]
                x: f64,
            }
            let (hits, _): (Vec<Hit>, _) =
                self.all(EXISTS_SQL, &[JsValue::from_str(channel)]).await?;
            Ok(!hits.is_empty())
        }
    }
}

/// A native build's stand-in for D1: every statement fails.
#[cfg(not(target_arch = "wasm32"))]
struct NoD1;

#[cfg(not(target_arch = "wasm32"))]
impl StatsDb for NoD1 {
    async fn roots(&self, _: &str, _: u64, _: &(u64, String), _: bool) -> Read<RootRow> {
        Err("no D1 binding in a native build".into())
    }
    async fn activity(&self, _: &str, _: u64, _: &[String], _: Reach) -> Read<ActivityRow> {
        Err("no D1 binding in a native build".into())
    }
    async fn live_counts(&self, _: &str, _: u64, _: &[String], _: Reach) -> Read<LiveRow> {
        Err("no D1 binding in a native build".into())
    }
    async fn counts(&self, _: &str, _: u64, _: &[String]) -> Read<CountRow> {
        Err("no D1 binding in a native build".into())
    }
    async fn seed(&self, _: &str, _: &[String], _: Reach, _: bool) -> Result<Option<u64>, String> {
        Err("no D1 binding in a native build".into())
    }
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
        if let Some(kept) = self.section_stats_cache.get(&channel, now) {
            match kept {
                Ok(payload) => Self::send_section_stats(ws, id, &payload),
                Err(_) => Self::send_closed(ws, id, REFUSE_BUSY),
            }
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
                // Kept from when the work ended, however long it took; a failure is
                // kept too, so that it is not asked for again at once.
                let kept = match &result {
                    Ok(Some(payload)) => Some(Ok(payload.clone())),
                    Ok(None) => None,
                    Err(e) => Some(Err(e.clone())),
                };
                if let Some(kept) = kept {
                    let ended = crate::auth::js_now_secs();
                    self.section_stats_cache.insert(&channel, kept, ended);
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
pub(super) mod tests;
