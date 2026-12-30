//! Topic pages (ADR-2039): one request that names one numbered page of one
//! topic, so a client opens a thread on a page of [`PER_PAGE`] posts instead
//! of walking the topic with cursors.
//!
//! # Wire
//!
//! ```text
//! client: ["TOPIC-PAGE", <id>, {"channel": <hex>, "root": <hex>, <selector>}]
//!         selector, exactly one of:
//!           "page": 3        that page, clamped to 1..=pages
//!           "at": "last"     the last page
//!           "focus": <hex>   the page holding that post (stored id, sealed
//!                            inner id, or the id of an edit of it)
//!           "after": <secs>  the page holding the first post newer than that
//! relay:  ["TOPIC-PAGE", <id>, {"channel", "root", "keys", "as_of",
//!           "per_page", "total", "pages", "page", "fields", "posts",
//!           "edits", "focus", "first_unread", "last"}]
//!     or: ["CLOSED", <id>, "<prefix>: <reason>"]
//! ```
//!
//! `posts` holds one array per post of the page in [`FIELDS`] order, oldest
//! first; `edits` the `[edit id, target id]` pairs the page needs. The
//! answer carries ids only: the client fetches the events with an ordinary
//! REQ, which gates each of them as usual.
//!
//! # What a post is
//!
//! Post #1 is the topic root. After it come the stored kind-42 events that
//! are filed in the topic's channel, whose first `reply`-marked `e` tag
//! names a root key, that carry no `edit`-marked `e` tag and have not
//! expired under NIP-40, in `(created_at, id)` order. The rule is in Rust,
//! in one place for a stored row and for an event just saved
//! ([`Tagged::from_event`], [`classify_row`]); the SQL only finds the
//! channel's kind-42 rows naming a root key. Edits never count. An honoured
//! deletion removes the row (its `deleted_events` tombstone keeps the id,
//! the signer and the time, not the topic), so the posts after it move up
//! by one.
//!
//! A root key is any id replies may name for the topic: the stored root id,
//! a sealed root's original id (ADR-2017), and the envelope of an original
//! still stored beside it. An envelope whose original is itself listed is
//! not a second post.
//!
//! One exception is known: a migrated *edit* hides its `edit` marker inside
//! the ciphertext, so the relay counts its envelope as a post.
//!
//! # Edits
//!
//! An edit is listed with the post its chain of targets ends on. Where the
//! relay can read that post's author (a plaintext post), only that author's
//! edits are kept, and of those the chain the clients follow: the newest
//! edit of the post, then the newest edit of that edit, for at most
//! [`MAX_EDITS_PER_POST`] hops. Where it cannot (a sealed post, whose
//! stored author is the sealer), each signer's newest edit of the post is
//! kept, for the [`MAX_EDITS_PER_POST`] signers who edited it most
//! recently, and the client, which can open the post, uses the author's.
//! One signer therefore cannot displace another's edit, and one post's
//! edits never displace another's.
//!
//! # Admission
//!
//! Exactly [`super::section_stats`]'s: the REQ/COUNT rule for the channel's
//! kind-42 messages, decided before the memo is read. Only rows filed in
//! the requested channel become posts or edits of a page, so a reader of
//! one channel learns nothing about posts filed elsewhere that name its
//! root. The caps are wider than that: [`WALK_CAP`] and
//! [`WALK_TAGS_CHARS`] count every kind-42 row that names the root key
//! and the channel in `e` tags, which a post filed elsewhere can do, and
//! [`WALK_VISIT_CAP`] counts every row naming the root key at all. Such
//! rows can therefore make a topic `too-large` without ever being listed.
//! Not admitted, no such channel and a root that is not a root of that
//! channel get the same refusal. The `too-large` refusal is given only to
//! an admitted reader of an existing topic and says only that a cap was
//! exceeded.
//!
//! # Cost
//!
//! See [`compute`]: one or two root lookups, then per root key one probe
//! and one walk. Both read the index rows naming the key, look each up
//! against the channel on a covering index, and read the post row only of
//! those that name the channel too: other channels' references and
//! reactions never reach a post row, and no row's tags leave D1 when they
//! are longer than [`MAX_TAGS_CHARS`]. No migration and no new index. The
//! index of a topic is memoised for [`MEMO_TTL_SECS`] ([`TopicIndexMemo`]);
//! a new reply or edit is put in its place in the memo, and a deletion or
//! an insert only a walk can place drops it.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use nostr_bbs_core::event::NostrEvent;
use serde::Deserialize;

use super::nip_handlers::{channel_read_decision_for, ReadDecision, ViewerContext};
use super::section_stats::Admission;
use super::single_flight::{Role, SingleFlight};
use super::storage::Stored;
use crate::trust::ZoneLookupError;
use crate::zone_config::ZoneConfig;

/// The frame verb, in both directions.
pub(crate) const VERB: &str = "TOPIC-PAGE";

/// Wire contract version, advertised in NIP-11 (`nostr_bbs.topic_page`).
pub(crate) const VERSION: u32 = 1;

/// Posts per page, including any opening posts on that page. Clients
/// read it from NIP-11 and from each answer's `per_page`.
pub(crate) const PER_PAGE: usize = 25;

/// Most kind-42 rows of the channel that may name one root key (replies and
/// edits, and whatever else in the channel names it). A topic past it is
/// refused `too-large` from the probe, before any row's tags are fetched.
pub(crate) const WALK_CAP: u64 = 30_000;

/// Most `e`-tag index rows naming one root key that a probe or a walk
/// visits, whatever their kind or channel (reactions, other channels'
/// references). Those rows cost two index reads each and never a post row;
/// this only stops the visit itself from being unbounded. Past it the
/// topic is `too-large`.
pub(crate) const WALK_VISIT_CAP: u64 = 4 * WALK_CAP;

/// Longest `tags` column, in characters, the relay will fetch for one row:
/// the most ingest accepts ([`crate::nip11::MAX_TAGS_SIZE`], in bytes,
/// which is never fewer than the characters), so no post the relay stores
/// today is left out. A row stored before that limit with longer tags is
/// not fetched, not counted and not listed, and the walk logs that it
/// skipped it.
pub(crate) const MAX_TAGS_CHARS: u64 = crate::nip11::MAX_TAGS_SIZE as u64;

/// Most characters of tags one topic's walk may fetch across its root
/// keys, known from the probes before the walk runs. Past it the topic is
/// `too-large`. [`WALK_CAP`] rows of ordinary replies (about 300
/// characters of tags each) are 9 MB; 768 rows at [`MAX_TAGS_CHARS`] fill
/// it.
pub(crate) const WALK_TAGS_CHARS: u64 = 12 * 1024 * 1024;

/// Most root keys one topic is walked under: the root, a sealed root's
/// original, and one more envelope.
pub(crate) const MAX_KEYS: usize = 3;

/// Rows one root lookup returns: the id itself and [`MAX_KEYS`] envelopes.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "bound through D1 only")
)]
pub(crate) const RESOLVE_LIMIT: i64 = 1 + MAX_KEYS as i64;

/// How long a topic's index is reused, in seconds. It bounds how long a
/// deletion made outside the relay's kind-5 path can go unnoticed (see
/// [`TopicIndexMemo`]).
pub(crate) const MEMO_TTL_SECS: u64 = 30;

/// Most rows (posts and edits) the memo holds across topics; past it the
/// least recently read topics are dropped. A row is about 64 bytes.
pub(crate) const MEMO_MAX_ROWS: usize = 100_000;

/// Most topic walks running at once in this isolate, across topics (one
/// per topic by single flight).
pub(crate) const MAX_CONCURRENT: u32 = 2;

/// Most edits listed for one post: hops of its author's chain, or, for a
/// sealed post, signers with one edit each (see the module docs). A page
/// lists the edits of its [`PER_PAGE`] posts and of the root, so at most
/// `26 * 3 = 78`, within the wire contract's 100; four per post would be
/// 104.
pub(crate) const MAX_EDITS_PER_POST: usize = 3;

// The wire contract promises at most 100 edits in one answer.
const _: () = assert!(
    MAX_EDITS_PER_POST * (PER_PAGE + 1) <= 100,
    "a page's posts and the root, at MAX_EDITS_PER_POST each, must fit the contract's 100"
);

/// How far an edit-of-an-edit chain is followed to the post it replaces
/// (the clients' own bound, `topics::latest_version`).
const EDIT_CHAIN_HOPS: usize = 64;

/// How many times a request re-reads the memo after waiting for another
/// request's walk, before it answers "try again".
const SERVE_ROUNDS: usize = 3;

/// The answer's per-post field order.
pub(crate) const FIELDS: [&str; 4] = ["id", "created_at", "original", "quote"];

/// Refusal for a request that is not authenticated (pre-AUTH, ADR-2034):
/// the client asks again after AUTH, and never reads this as "no posts".
pub(crate) const REFUSE_AUTH: &str = "auth-required: topic pages need an authenticated reader";
/// Refusal for an authenticated reader who may not read the channel, for a
/// channel that does not exist and for a root that is not a root of that
/// channel: deliberately the same text.
pub(crate) const REFUSE_RESTRICTED: &str = "restricted: topic not readable";
/// The request itself is malformed.
pub(crate) const REFUSE_INVALID: &str =
    "invalid: expected {channel, root, and one of page, at, focus, after}";
/// The topic is past [`WALK_CAP`], [`WALK_VISIT_CAP`] or [`WALK_TAGS_CHARS`].
pub(crate) const REFUSE_TOO_LARGE: &str = "too-large: topic exceeds the paging cap";
/// D1 could not answer, or too many requests already wait for a walk slot:
/// try again later; not an absence.
pub(crate) const REFUSE_BUSY: &str = "error: topic pages unavailable, try again";
/// The per-IP frame budget is spent.
pub(crate) const REFUSE_RATE: &str = "rate-limited: slow down";

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// The 32 bytes a 64-character hex string spells: an event id, or an
/// author's public key. Ordered as its lowercase hex is, so sorting by
/// `(created_at, Id)` is the relay's `(created_at ASC, id ASC)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Id([u8; 32]);

impl Id {
    /// The value `s` spells: 64 hex characters, either case.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(s, &mut bytes).ok()?;
        Some(Self(bytes))
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Id({self})")
    }
}

/// Which page a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selector {
    /// That page number, clamped to `1..=pages`.
    Page(u64),
    /// The last page.
    Last,
    /// The page holding this post: a stored id, a sealed inner id, or the
    /// id of an edit of the post. `None` when the request's `focus` is not
    /// an event id at all (a `note1…` string, a truncated id): like an id
    /// that is not found, it answers the last page with `focus` null.
    Focus(Option<Id>),
    /// The page holding the first post with `created_at` above this.
    /// Nothing newer: the last page, `first_unread` null.
    After(u64),
}

/// A well-formed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    /// The channel the topic is filed in, lowercase.
    pub(crate) channel: String,
    /// The topic root as the client knows it, lowercase: its stored id or,
    /// for a sealed root, its original's id.
    pub(crate) root: String,
    /// The page wanted.
    pub(crate) selector: Selector,
}

/// The event id `value` spells, lowercased: a string of 64 hex characters
/// in either case.
fn event_id(value: &serde_json::Value) -> Option<String> {
    let id = value.as_str()?;
    Id::parse(id).map(|_| id.to_ascii_lowercase())
}

/// The request a frame body spells: a channel and a root (event ids, either
/// case) and exactly one selector. Fields this version does not know are
/// ignored. A `focus` that is not an event id is a request for a post that
/// is not there, not a malformed request.
pub(crate) fn requested(body: &serde_json::Value) -> Option<Request> {
    let body = body.as_object()?;
    let channel = event_id(body.get("channel")?)?;
    let root = event_id(body.get("root")?)?;
    let mut given = ["page", "at", "focus", "after"]
        .into_iter()
        .filter_map(|name| Some((name, body.get(name)?)));
    let (name, value) = given.next()?;
    if given.next().is_some() {
        return None;
    }
    let selector = match name {
        "page" => Selector::Page(value.as_u64()?),
        "at" => (value.as_str()? == "last").then_some(Selector::Last)?,
        "focus" => Selector::Focus(value.as_str().and_then(Id::parse)),
        _ => Selector::After(value.as_u64()?),
    };
    Some(Request {
        channel,
        root,
        selector,
    })
}

/// Map [`channel_read_decision_for`]`(42, …)` to an admission: the
/// REQ/COUNT rule itself, as `section_stats::admission`; only the refusal
/// text differs.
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

/// The refusal for `ctx`: for a channel it may not read, and equally for a
/// channel or a topic that is not there.
pub(crate) fn refusal_for(ctx: &ViewerContext) -> &'static str {
    if ctx.session_pubkey.is_some() {
        REFUSE_RESTRICTED
    } else {
        REFUSE_AUTH
    }
}

/// Why an admitted request got no page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No such channel, or the id is not a topic root of that channel.
    Missing,
    /// The topic is past one of the walk's caps.
    TooLarge,
    /// D1 failed or every computation slot is taken; the text is for the
    /// relay's log, never the client.
    Unavailable(String),
}

impl Refusal {
    /// The `CLOSED` reason for `ctx`. A missing topic reads exactly as a
    /// channel the reader is not admitted to.
    pub(crate) fn reason(&self, ctx: &ViewerContext) -> &'static str {
        match self {
            Refusal::Missing => refusal_for(ctx),
            Refusal::TooLarge => REFUSE_TOO_LARGE,
            Refusal::Unavailable(_) => REFUSE_BUSY,
        }
    }
}

/// The answer to an admitted request: the frame payload, or why not.
pub(crate) type Reply = Result<serde_json::Value, Refusal>;

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

// The statements return a row's `tags` whole and read none of it: what a
// row is to the topic is decided in Rust ([`Tagged::from_event`]). Reading
// the tags in SQL (`json_each`, as SECTION-STATS does for its bounded walks)
// costs D1 several rows read per tag per event: measured on a local D1, a
// 5,000-post topic walked that way read 108,000 rows.
//
// What SQL does decide is which rows are fetched at all. A row is fetched
// only when it also names the requested channel in an `e` tag (a lookup of
// the covering `idx_event_tags_lookup`, before the post row is touched) and
// is a kind 42, and its tags only when they are at most `MAX_TAGS_CHARS`
// long. Naming the channel is not being filed in it (a post filed elsewhere
// can name both in unmarked `e` tags), so Rust still checks the channel;
// the lookup keeps every row that names only the root, which is what
// another channel's posts and every reaction do, out of the walk.

/// The stored kind-42 with id `?1`, and the kind-42 rows carrying a `sealed`
/// tag whose value is `?1` (the envelopes of that original): `?2` row limit
/// ([`RESOLVE_LIMIT`]), `?3` longest tags fetched ([`MAX_TAGS_CHARS`];
/// longer tags come back NULL). A primary-key read and a lookup of a
/// covering tag index, fixed as in `SEALED_TARGET_SQL`.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const RESOLVE_ROOT_SQL: &str =
    "SELECT r.id AS id, r.created_at AS created_at, r.pubkey AS pubkey, \
            CASE WHEN length(r.tags) <= ?3 THEN r.tags END AS tags \
     FROM events r WHERE r.id = ?1 AND r.kind = 42 \
     UNION ALL \
     SELECT r.id AS id, r.created_at AS created_at, r.pubkey AS pubkey, \
            CASE WHEN length(r.tags) <= ?3 THEN r.tags END AS tags \
     FROM (SELECT ?1 AS value) w \
       CROSS JOIN event_tags s INDEXED BY idx_event_tags_lookup \
       CROSS JOIN events r INDEXED BY sqlite_autoindex_events_1 \
     WHERE s.name = 'sealed' AND s.value = w.value AND r.id = s.event_id AND r.kind = 42 \
     LIMIT ?2";

/// What a walk of key `?1` in channel `?2` would visit and fetch, without
/// fetching it: `visited`, the `e`-tag index rows naming the key, counted
/// to at most `?3` ([`WALK_VISIT_CAP`] + 1); `n`, how many of those are
/// kind-42 rows that also name the channel; `bytes`, the characters of
/// their tags, leaving out any longer than `?4` ([`MAX_TAGS_CHARS`]).
///
/// The `CASE` decides the order of work: the channel lookup (covering
/// index) first, and the post row only for an index row that passes it.
/// It sits in the subquery that carries the `LIMIT`, which SQLite does not
/// flatten into the aggregate, so each index row is looked up once.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const WALK_PROBE_SQL: &str = "SELECT COUNT(*) AS visited, COUNT(x.len) AS n, \
            COALESCE(SUM(CASE WHEN x.len <= ?4 THEN x.len ELSE 0 END), 0) AS bytes \
     FROM (SELECT CASE WHEN EXISTS (SELECT 1 FROM event_tags c \
                                    WHERE c.name = 'e' AND c.value = ?2 AND c.event_id = t.event_id) \
                  THEN (SELECT length(r.tags) FROM events r WHERE r.id = t.event_id AND r.kind = 42) \
                  END AS len \
           FROM event_tags t WHERE t.name = 'e' AND t.value = ?1 LIMIT ?3) x";

/// The stored kind-42 rows that name key `?1` and channel `?2` in `e` tags,
/// oldest first on `idx_event_tags_time`: at most `?3` index rows visited
/// ([`WALK_VISIT_CAP`]), at most `?5` rows returned ([`WALK_CAP`]), tags
/// longer than `?4` ([`MAX_TAGS_CHARS`]) returned as NULL. An index row
/// that does not name the channel never reaches its post row.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const WALK_SQL: &str =
    "SELECT r.id AS id, r.created_at AS created_at, r.pubkey AS pubkey, \
            CASE WHEN length(r.tags) <= ?4 THEN r.tags END AS tags \
     FROM (SELECT w.eid AS eid \
           FROM (SELECT t.event_id AS eid FROM event_tags t \
                 WHERE t.name = 'e' AND t.value = ?1 \
                 ORDER BY t.created_at ASC, t.event_id ASC LIMIT ?3) w \
           WHERE EXISTS (SELECT 1 FROM event_tags c \
                         WHERE c.name = 'e' AND c.value = ?2 AND c.event_id = w.eid)) k \
     CROSS JOIN events r ON r.id = k.eid \
     WHERE r.kind = 42 \
     LIMIT ?5";

/// One stored kind-42, as [`RESOLVE_ROOT_SQL`] and [`WALK_SQL`] return it.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct StoredRow {
    pub(crate) id: String,
    pub(crate) created_at: f64,
    pub(crate) pubkey: String,
    /// The row's `tags` column, a JSON array of string arrays; `None` when
    /// it is longer than [`MAX_TAGS_CHARS`] and was not fetched.
    pub(crate) tags: Option<String>,
}

/// One row of [`WALK_PROBE_SQL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Probe {
    /// Index rows naming the key, counted to [`WALK_VISIT_CAP`] + 1.
    pub(crate) visited: u64,
    /// The channel's kind-42 rows among them: what the walk returns.
    pub(crate) rows: u64,
    /// The characters of tags the walk would fetch for them.
    pub(crate) bytes: u64,
}

/// The statements [`compute`] runs, so the pipeline is the same against D1
/// and against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait TopicDb {
    /// [`RESOLVE_ROOT_SQL`].
    async fn resolve_root(&self, id: &str) -> Result<Vec<StoredRow>, String>;
    /// [`WALK_PROBE_SQL`].
    async fn walk_probe(&self, channel: &str, key: &str) -> Result<Probe, String>;
    /// [`WALK_SQL`].
    async fn walk(&self, channel: &str, key: &str) -> Result<Vec<StoredRow>, String>;
    /// Write `message` to the relay's log.
    fn warn(&self, message: &str);
}

// ---------------------------------------------------------------------------
// The counting rule
// ---------------------------------------------------------------------------

/// What the rule reads of an unexpired kind-42 filed in the topic's
/// channel, whether it came from a [`StoredRow`] or from an event just saved.
#[derive(Debug, Clone)]
pub(crate) struct Tagged {
    id: Id,
    created_at: u64,
    /// Who wrote it, when the relay can tell: `None` for a sealed
    /// envelope, whose stored author is the sealer.
    author: Option<Id>,
    /// The first `reply`-marked `e` tag's value, as tagged.
    reply_to: Option<String>,
    /// The first `edit`-marked `e` tag's value, as tagged.
    edit_of: Option<String>,
    /// The first `quote`-marked `e` tag's value, when it is an event id.
    quote: Option<Id>,
    /// The original a sealed envelope wraps.
    original: Option<Id>,
}

impl Tagged {
    /// [`Self::from_event`] of a stored kind-42 row and its fetched tags.
    /// A row whose tags are not the JSON the relay writes names nothing.
    fn from_stored(row: StoredRow, tags: &str, channel: &str, now: u64) -> Option<Self> {
        let stored = NostrEvent {
            id: row.id,
            pubkey: row.pubkey,
            created_at: row.created_at.max(0.0) as u64,
            kind: 42,
            tags: serde_json::from_str(tags).ok()?,
            content: String::new(),
            sig: String::new(),
        };
        Self::from_event(&stored, channel, now)
    }

    /// The one reading of a post's tags, for a stored row and for an event
    /// just saved alike: `None` unless `ev` is a kind-42 filed in `channel`
    /// (`sealed::channel_of`: its `root`-marked `e` tag, else its first
    /// `e` tag) that has not expired at `now` (as the REQ path decides,
    /// `storage::query_events_checked`).
    fn from_event(ev: &NostrEvent, channel: &str, now: u64) -> Option<Self> {
        if ev.kind != 42 || nostr_bbs_sealed_original::channel_of(ev) != Some(channel) {
            return None;
        }
        let expired = super::filter::tag_value(ev, "expiration")
            .and_then(|x| x.parse::<u64>().ok())
            .is_some_and(|x| x < now);
        if expired {
            return None;
        }
        let marked = |marker: &str| {
            ev.tags
                .iter()
                .find(|t| t.len() >= 4 && t[0] == "e" && t[3] == marker)
                .map(|t| t[1].clone())
        };
        let original =
            nostr_bbs_sealed_original::parse_sealed(&ev.tags).and_then(|s| Id::parse(&s.inner_id));
        Some(Self {
            id: Id::parse(&ev.id)?,
            created_at: ev.created_at,
            author: match original {
                Some(_) => None,
                None => Id::parse(&ev.pubkey),
            },
            reply_to: marked("reply"),
            edit_of: marked("edit"),
            quote: marked("quote").as_deref().and_then(Id::parse),
            original,
        })
    }

    /// Whether the row is shaped as a topic root: it replies to nothing
    /// and edits nothing.
    fn is_root_shaped(&self) -> bool {
        self.reply_to.is_none() && self.edit_of.is_none()
    }

    fn key(&self) -> (u64, Id) {
        (self.created_at, self.id)
    }
}

/// Whether `ev`'s tags, as the relay stores them, are longer than
/// [`MAX_TAGS_CHARS`]: the test the statements make of a stored row, for
/// an event just saved.
fn tags_too_long(ev: &NostrEvent) -> bool {
    match serde_json::to_string(&ev.tags) {
        // Bytes bound characters from above: count only when it is close.
        Ok(json) => {
            json.len() as u64 > MAX_TAGS_CHARS && json.chars().count() as u64 > MAX_TAGS_CHARS
        }
        Err(_) => true,
    }
}

/// What a row is to a topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowClass {
    /// A post: it counts toward the pages.
    Post,
    /// An edit replacing `target`; never counted.
    Edit {
        /// The post, or the earlier edit, this one replaces.
        target: Id,
    },
    /// Neither: a quote of the root from another topic, a reply to
    /// something else, an edit naming no event.
    Other,
}

/// The counting rule, for a row already known to be an unexpired kind-42
/// filed in the topic's channel: an `edit` marker makes it an edit whatever
/// else it carries; otherwise it is a post when its `reply` marker names
/// one of the topic's root `keys`.
pub(crate) fn classify_row(row: &Tagged, keys: &[String]) -> RowClass {
    if let Some(target) = &row.edit_of {
        return Id::parse(target).map_or(RowClass::Other, |target| RowClass::Edit { target });
    }
    match &row.reply_to {
        Some(reply_to) if keys.iter().any(|k| k == reply_to) => RowClass::Post,
        _ => RowClass::Other,
    }
}

// ---------------------------------------------------------------------------
// The index of one topic
// ---------------------------------------------------------------------------

/// One post of a topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The stored id (a sealed post's envelope id).
    pub(crate) id: Id,
    pub(crate) created_at: u64,
    /// A sealed post's original id.
    pub(crate) original: Option<Box<Id>>,
    /// The post it quotes, when that is readable outside the ciphertext.
    pub(crate) quote: Option<Box<Id>>,
    /// Its author, as an index into the topic's author table; `None` for a
    /// sealed post, whose author the relay cannot read.
    author: Option<u32>,
}

impl Entry {
    fn key(&self) -> (u64, Id) {
        (self.created_at, self.id)
    }

    /// Whether `id` names this post: its stored id or its original's.
    fn is(&self, id: Id) -> bool {
        self.id == id || self.original.as_deref() == Some(&id)
    }
}

/// One edit a page lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Edit {
    id: Id,
    /// The post or the earlier edit it replaces.
    target: Id,
    created_at: u64,
    /// Who signed it.
    signer: Id,
}

impl Edit {
    fn key(&self) -> (u64, Id) {
        (self.created_at, self.id)
    }
}

/// What a saved event did to a memoised index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Absorbed {
    /// Nothing: not of this topic, or already held.
    Unchanged,
    /// The index took it in place.
    Changed,
    /// The index can no longer be trusted and must be walked again.
    Stale,
}

/// The ordered posts of one topic, with its edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TopicIndex {
    channel: String,
    /// Every id replies may name for the topic; the stored root id first.
    keys: Vec<String>,
    /// The root, then the replies in `(created_at, id)` order. Never empty.
    posts: Vec<Entry>,
    /// The authors [`Entry::author`] indexes.
    authors: Vec<Id>,
    /// The edits listed for each post, by the post's stored id, in the
    /// order described in the module docs: at most [`MAX_EDITS_PER_POST`].
    listed: HashMap<Id, Vec<Edit>>,
    /// Every edit that belongs to a post of the topic, with that post's
    /// stored id, sorted by edit id: where a `focus` naming an edit lands,
    /// listed or not. A plaintext post's edits by anyone but its author
    /// are not here.
    edit_posts: Vec<(Id, Id)>,
    /// When the index was walked, or last brought up to date in place.
    as_of: u64,
}

impl TopicIndex {
    /// The index of a topic with these `posts` (the root first) and the
    /// edits walked with them.
    fn build(
        channel: &str,
        keys: Vec<String>,
        posts: Vec<(Entry, Option<Id>)>,
        edits: Vec<Edit>,
        as_of: u64,
    ) -> Self {
        let mut author_ids: HashMap<Id, u32> = HashMap::new();
        let mut authors: Vec<Id> = Vec::new();
        let posts: Vec<Entry> = posts
            .into_iter()
            .map(|(mut entry, author)| {
                entry.author = author.map(|a| {
                    *author_ids.entry(a).or_insert_with(|| {
                        authors.push(a);
                        (authors.len() - 1) as u32
                    })
                });
                entry
            })
            .collect();
        let mut index = Self {
            channel: channel.to_string(),
            keys,
            posts,
            authors,
            listed: HashMap::new(),
            edit_posts: Vec::new(),
            as_of,
        };
        index.place_edits(edits);
        index
    }

    /// File the walked `edits` under their posts (see the module docs).
    fn place_edits(&mut self, edits: Vec<Edit>) {
        if edits.is_empty() {
            return;
        }
        // Every name a post answers to, to its ordinal.
        let mut post_of: HashMap<Id, usize> = HashMap::with_capacity(self.posts.len());
        for (at, p) in self.posts.iter().enumerate() {
            post_of.insert(p.id, at);
            if let Some(original) = p.original.as_deref() {
                post_of.entry(*original).or_insert(at);
            }
        }
        for key in self.key_ids() {
            post_of.entry(key).or_insert(0);
        }
        // Each edit's post: where its chain of targets ends.
        let target_of: HashMap<Id, Id> = edits.iter().map(|e| (e.id, e.target)).collect();
        let mut by_post: HashMap<usize, Vec<Edit>> = HashMap::new();
        for e in &edits {
            let mut target = e.target;
            let mut found = post_of.get(&target).copied();
            for _ in 0..EDIT_CHAIN_HOPS {
                if found.is_some() {
                    break;
                }
                match target_of.get(&target) {
                    Some(next) => target = *next,
                    None => break,
                }
                found = post_of.get(&target).copied();
            }
            if let Some(at) = found {
                by_post.entry(at).or_default().push(*e);
            }
        }
        for (at, mut group) in by_post {
            let post = &self.posts[at];
            let author = post.author.map(|a| self.authors[a as usize]);
            if let Some(author) = author {
                group.retain(|e| e.signer == author);
            }
            if group.is_empty() {
                continue;
            }
            self.edit_posts
                .extend(group.iter().map(|e| (e.id, post.id)));
            let names_post = |e: &Edit| post_of.get(&e.target) == Some(&at);
            let listed: Vec<Edit> = match author {
                // The chain the clients follow: the newest edit of the
                // post, then the newest edit of that edit.
                Some(_) => {
                    let mut chain: Vec<Edit> = Vec::new();
                    while chain.len() < MAX_EDITS_PER_POST {
                        let next = group
                            .iter()
                            .filter(|e| match chain.last() {
                                Some(prev) => e.target == prev.id,
                                None => names_post(e),
                            })
                            .filter(|e| chain.iter().all(|c| c.id != e.id))
                            .copied()
                            .max_by_key(Edit::key);
                        match next {
                            Some(edit) => chain.push(edit),
                            None => break,
                        }
                    }
                    chain
                }
                // Author unknown: each signer's newest edit of the post
                // itself, for the signers who edited it most recently.
                None => {
                    let mut newest: HashMap<Id, Edit> = HashMap::new();
                    for e in group.iter().filter(|e| names_post(e)) {
                        let held = newest.entry(e.signer).or_insert(*e);
                        if held.key() < e.key() {
                            *held = *e;
                        }
                    }
                    let mut newest: Vec<Edit> = newest.into_values().collect();
                    newest.sort_by_key(Edit::key);
                    let surplus = newest.len().saturating_sub(MAX_EDITS_PER_POST);
                    newest.split_off(surplus)
                }
            };
            if !listed.is_empty() {
                self.listed.insert(post.id, listed);
            }
        }
        self.edit_posts.sort_unstable();
        self.edit_posts.dedup_by_key(|(edit, _)| *edit);
    }

    /// The posts in page order; the root first.
    #[cfg(test)]
    pub(crate) fn posts(&self) -> &[Entry] {
        &self.posts
    }

    /// An index of `posts` posts under `root`, for memo tests.
    #[cfg(test)]
    pub(crate) fn synthetic(channel: &str, root: &str, posts: usize, as_of: u64) -> Self {
        let entry = |id: Id, created_at: u64| Entry {
            id,
            created_at,
            original: None,
            quote: None,
            author: None,
        };
        let root_id = Id::parse(root).expect("a canonical root id");
        let mut all = vec![entry(root_id, 0)];
        for n in 1..posts {
            let mut bytes = root_id.0;
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            bytes[8] = 0xff;
            all.push(entry(Id(bytes), n as u64));
        }
        Self {
            channel: channel.to_string(),
            keys: vec![root.to_string()],
            posts: all,
            authors: Vec::new(),
            listed: HashMap::new(),
            edit_posts: Vec::new(),
            as_of,
        }
    }

    /// Rows held against the memo's budget.
    fn rows(&self) -> usize {
        self.posts.len() + self.edit_posts.len()
    }

    fn key_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.keys.iter().filter_map(|k| Id::parse(k))
    }

    /// The ordinal of the post `id` names directly: a stored id, a sealed
    /// inner id, or any root key.
    fn post_named(&self, id: Id) -> Option<usize> {
        self.posts
            .iter()
            .position(|p| p.is(id))
            .or_else(|| self.key_ids().any(|k| k == id).then_some(0))
    }

    /// The stored id of the post the edit `id` belongs to.
    fn post_of_edit(&self, id: Id) -> Option<Id> {
        self.edit_posts
            .binary_search_by_key(&id, |(edit, _)| *edit)
            .ok()
            .map(|at| self.edit_posts[at].1)
    }

    /// The ordinal of the post `id` names: directly, or as one of its edits.
    fn position(&self, id: Id) -> Option<usize> {
        self.post_named(id)
            .or_else(|| self.post_named(self.post_of_edit(id)?))
    }

    /// The ordinal of the first post dated after `mark`. The replies are in
    /// time order; the root is post #1 whatever its date.
    fn first_after(&self, mark: u64) -> Option<usize> {
        let (root, replies) = self.posts.split_first()?;
        if root.created_at > mark {
            return Some(0);
        }
        let at = replies.partition_point(|p| p.created_at <= mark);
        (at < replies.len()).then_some(at + 1)
    }

    /// The edits a page needs: its posts' and the root's (the title shows
    /// on every page), oldest first.
    fn edits_for(&self, page: &[Entry]) -> Vec<Edit> {
        if self.listed.is_empty() {
            return Vec::new();
        }
        // A merged opening post can occur on any page. Its stored ID
        // is among the primary keys even when the request used a sealed alias.
        let root = self.key_ids().find(|id| self.listed.contains_key(id));
        let mut edits: Vec<Edit> = root
            .into_iter()
            .chain(page.iter().map(|p| p.id).filter(|id| Some(*id) != root))
            .filter_map(|id| self.listed.get(&id))
            .flatten()
            .copied()
            .collect();
        edits.sort_by_key(Edit::key);
        edits
    }

    /// The frame payload for `selector`. `root` is the id the request
    /// named, echoed so the client can match the answer to its question.
    pub(crate) fn answer(&self, root: &str, selector: &Selector) -> serde_json::Value {
        let total = self.posts.len();
        let pages = total.div_ceil(PER_PAGE).max(1);
        let page_of = |ordinal: usize| ordinal / PER_PAGE + 1;
        let (page, focus, first_unread) = match *selector {
            Selector::Page(n) => (
                usize::try_from(n).unwrap_or(usize::MAX).clamp(1, pages),
                None,
                None,
            ),
            Selector::Last => (pages, None, None),
            Selector::Focus(id) => match id.and_then(|id| self.position(id)) {
                Some(at) => (page_of(at), Some(self.posts[at].id), None),
                None => (pages, None, None),
            },
            Selector::After(mark) => match self.first_after(mark) {
                Some(at) => (page_of(at), None, Some(at)),
                None => (pages, None, None),
            },
        };
        let start = ((page - 1) * PER_PAGE).min(total);
        let shown = &self.posts[start..(start + PER_PAGE).min(total)];
        let text = |id: &Option<Box<Id>>| id.as_ref().map(|id| id.to_string());
        let posts: Vec<serde_json::Value> = shown
            .iter()
            .map(|p| {
                serde_json::json!([
                    p.id.to_string(),
                    p.created_at,
                    text(&p.original),
                    text(&p.quote)
                ])
            })
            .collect();
        let edits: Vec<serde_json::Value> = self
            .edits_for(shown)
            .into_iter()
            .map(|e| serde_json::json!([e.id.to_string(), e.target.to_string()]))
            .collect();
        let last = self
            .posts
            .last()
            .map(|p| serde_json::json!([p.created_at, p.id.to_string()]));
        serde_json::json!({
            "channel": self.channel,
            "root": root,
            "keys": self.keys,
            "as_of": self.as_of,
            "per_page": PER_PAGE,
            "total": total,
            "pages": pages,
            "page": page,
            "fields": FIELDS,
            "posts": posts,
            "edits": edits,
            "focus": focus.map(|id| id.to_string()),
            "first_unread": first_unread,
            "last": last,
        })
    }

    /// Bring the index up to date with `ev`, a kind-42 just saved in this
    /// topic's channel (`sealed_original`: the original it wraps, if it is
    /// an envelope). A reply or an edit whose place the index can decide
    /// alone is put there; anything only a walk can place, or that changes
    /// what the root is, makes the index stale. The result is what a fresh
    /// walk would hold.
    fn absorb(&mut self, ev: &NostrEvent, sealed_original: Option<&str>, now: u64) -> Absorbed {
        let is_key = |id: &str| self.keys.iter().any(|k| k == id);
        // The root itself, or an envelope of it, saved again or for the
        // first time: a repeat changes nothing, a new one changes the keys.
        if is_key(&ev.id) {
            let root = &self.posts[0];
            let original_arrived = Id::parse(&ev.id)
                .is_some_and(|id| root.id != id && root.original.as_deref() == Some(&id));
            return if original_arrived {
                Absorbed::Stale
            } else {
                Absorbed::Unchanged
            };
        }
        if sealed_original.is_some_and(is_key) {
            return Absorbed::Stale;
        }
        // A walk would not fetch it, so it is not counted here either.
        if tags_too_long(ev) {
            return Absorbed::Unchanged;
        }
        let Some(row) = Tagged::from_event(ev, &self.channel, now) else {
            return Absorbed::Unchanged;
        };
        let absorbed = match classify_row(&row, &self.keys) {
            RowClass::Other => Absorbed::Unchanged,
            RowClass::Edit { target } => self.absorb_edit(&row, target),
            RowClass::Post => self.absorb_post(&row),
        };
        if absorbed == Absorbed::Changed {
            self.as_of = now;
        }
        absorbed
    }

    fn absorb_post(&mut self, row: &Tagged) -> Absorbed {
        let replies = &self.posts[1..];
        let key = row.key();
        let at = match replies.binary_search_by_key(&key, Entry::key) {
            Ok(_) => return Absorbed::Unchanged,
            Err(at) => at,
        };
        // An envelope is a migrated post: whether it shadows, or is
        // shadowed by, a stored original is the walk's to decide.
        if row.original.is_some() {
            return Absorbed::Stale;
        }
        // Dated before the root: the root stays post #1, and the clients
        // treat such a reply as one to fetch afresh.
        if key < self.posts[0].key() {
            return Absorbed::Stale;
        }
        // Its own envelope is already listed (in the same second, by the
        // ADR-2017 format): the original shadows it.
        let first = replies.partition_point(|p| p.created_at < row.created_at);
        let enveloped = replies[first..]
            .iter()
            .take_while(|p| p.created_at == row.created_at)
            .any(|p| p.original.as_deref() == Some(&row.id));
        // Or it is the plaintext of something held as an edit.
        if enveloped || self.post_of_edit(row.id).is_some() {
            return Absorbed::Stale;
        }
        let author = row.author.map(|a| self.intern(a));
        self.posts.insert(
            at + 1,
            Entry {
                id: row.id,
                created_at: row.created_at,
                original: None,
                quote: row.quote.map(Box::new),
                author,
            },
        );
        Absorbed::Changed
    }

    fn absorb_edit(&mut self, row: &Tagged, target: Id) -> Absorbed {
        if self.post_of_edit(row.id).is_some() {
            return Absorbed::Unchanged;
        }
        // The plaintext of an edit whose envelope is listed as a post (the
        // module's known exception): walk again.
        if self.posts.iter().any(|p| p.is(row.id)) {
            return Absorbed::Stale;
        }
        // An edit is a plaintext row, so its signer is known.
        let Some(signer) = row.author else {
            return Absorbed::Unchanged;
        };
        // The post it belongs to: the one it names, or the one the edit it
        // names belongs to. An edit of nothing held is not of this topic.
        let named = self.post_named(target);
        let Some(at) = named.or_else(|| self.post_named(self.post_of_edit(target)?)) else {
            return Absorbed::Unchanged;
        };
        let post = &self.posts[at];
        let post_id = post.id;
        let author = post.author.map(|a| self.authors[a as usize]);
        if author.is_some_and(|author| author != signer) {
            return Absorbed::Unchanged;
        }
        let edit = Edit {
            id: row.id,
            target,
            created_at: row.created_at,
            signer,
        };
        let slot = self
            .edit_posts
            .binary_search_by_key(&edit.id, |(e, _)| *e)
            .unwrap_or_else(|at| at);
        self.edit_posts.insert(slot, (edit.id, post_id));
        let listed = self.listed.entry(post_id).or_default();
        match author {
            // The clients' chain: the edit joins it where its target sits,
            // if it is newer than what follows that target now.
            Some(_) => {
                let hop = match named {
                    Some(_) => Some(0),
                    None => listed.iter().position(|e| e.id == target).map(|p| p + 1),
                };
                if let Some(hop) = hop.filter(|hop| *hop < MAX_EDITS_PER_POST) {
                    if listed.get(hop).is_none_or(|held| held.key() < edit.key()) {
                        listed.truncate(hop);
                        listed.push(edit);
                    }
                }
            }
            // Author unknown: this signer's newest edit of the post itself,
            // among the signers who edited it most recently.
            None if named.is_some() => {
                match listed.iter_mut().find(|e| e.signer == signer) {
                    Some(held) if held.key() < edit.key() => *held = edit,
                    Some(_) => {}
                    None => listed.push(edit),
                }
                listed.sort_by_key(Edit::key);
                if listed.len() > MAX_EDITS_PER_POST {
                    listed.remove(0);
                }
            }
            None => {}
        }
        if listed.is_empty() {
            self.listed.remove(&post_id);
        }
        Absorbed::Changed
    }

    fn intern(&mut self, author: Id) -> u32 {
        match self.authors.iter().position(|a| *a == author) {
            Some(at) => at as u32,
            None => {
                self.authors.push(author);
                (self.authors.len() - 1) as u32
            }
        }
    }

    /// Whether the index holds any of `ids`: as a root key, a post, a
    /// sealed post's original, or an edit.
    fn holds_any(&self, ids: &HashSet<Id>) -> bool {
        self.key_ids().any(|k| ids.contains(&k))
            || self.posts.iter().any(|p| {
                ids.contains(&p.id) || p.original.as_deref().is_some_and(|o| ids.contains(o))
            })
            || self.edit_posts.iter().any(|(edit, _)| ids.contains(edit))
    }
}

/// What walking a topic found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Walked {
    /// The topic's index.
    Index(TopicIndex),
    /// The topic is past one of the walk's caps.
    TooLarge {
        /// The topic's root keys, so either id finds this verdict.
        keys: Vec<String>,
    },
}

impl Walked {
    fn keys(&self) -> &[String] {
        match self {
            Walked::Index(ix) => &ix.keys,
            Walked::TooLarge { keys } => keys,
        }
    }

    /// Rows this holds against the memo's budget.
    fn rows(&self) -> usize {
        match self {
            Walked::Index(ix) => ix.rows(),
            Walked::TooLarge { .. } => 1,
        }
    }

    fn holds_any(&self, ids: &HashSet<Id>) -> bool {
        match self {
            Walked::Index(ix) => ix.holds_any(ids),
            Walked::TooLarge { keys } => keys
                .iter()
                .filter_map(|k| Id::parse(k))
                .any(|k| ids.contains(&k)),
        }
    }

    fn reply(&self, request: &Request) -> Reply {
        match self {
            Walked::Index(ix) => Ok(ix.answer(&request.root, &request.selector)),
            Walked::TooLarge { .. } => Err(Refusal::TooLarge),
        }
    }
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// A topic's root and the ids replies may name for it.
struct Resolved {
    root: Tagged,
    keys: Vec<String>,
}

/// The topic `requested` names in `channel`, when it is one: the id of a
/// stored root, of a sealed root's envelope, or of a sealed root's
/// original. One statement; a second when `requested` is an envelope, to
/// find its original stored beside it.
async fn resolve<D: TopicDb>(
    db: &D,
    channel: &str,
    requested: &str,
    now: u64,
) -> Result<Option<Resolved>, String> {
    let Some(requested_id) = Id::parse(requested) else {
        return Ok(None);
    };
    let read = |rows: Vec<StoredRow>| {
        rows.into_iter()
            .filter_map(|mut r| {
                let Some(tags) = r.tags.take() else {
                    db.warn(&format!(
                        "TOPIC-PAGE: root lookup of {requested}: row {} has tags over \
                         {MAX_TAGS_CHARS} characters, not fetched; it cannot be a topic root",
                        r.id
                    ));
                    return None;
                };
                Tagged::from_stored(r, &tags, channel, now)
            })
            .filter(Tagged::is_root_shaped)
            .collect::<Vec<Tagged>>()
    };
    let mut rows = read(db.resolve_root(requested).await?);
    let wrapped = rows
        .iter()
        .find(|t| t.id == requested_id)
        .and_then(|t| t.original)
        .filter(|original| *original != requested_id);
    if let Some(original) = wrapped {
        rows.extend(read(db.resolve_root(&original.to_string()).await?));
    }
    // The ids this topic may be known by: the one asked for and, when that
    // is an envelope, its original.
    let named = |id: Id| id == requested_id || wrapped == Some(id);

    // The plaintext root (at most one) and the envelopes wrapping it.
    let mut plain: Option<Tagged> = None;
    let mut envelopes: Vec<Tagged> = Vec::new();
    for row in rows {
        match row.original {
            Some(original) if named(original) => {
                if envelopes.iter().all(|e| e.id != row.id) {
                    envelopes.push(row);
                }
            }
            // An envelope of something else that happens to carry the id.
            Some(_) => {}
            None if named(row.id) => plain = Some(row),
            None => {}
        }
    }
    envelopes.sort_by_key(Tagged::key);
    // The original, when stored, is the topic (the clients' shadowing);
    // otherwise its first envelope.
    let root = match plain {
        Some(root) => root,
        None if envelopes.is_empty() => return Ok(None),
        None => envelopes.remove(0),
    };
    let mut keys = vec![root.id.to_string()];
    let more = root
        .original
        .iter()
        .map(|o| o.to_string())
        .chain(std::iter::once(requested.to_string()))
        .chain(envelopes.iter().map(|e| e.id.to_string()));
    for key in more {
        if keys.len() < MAX_KEYS && !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(Some(Resolved { root, keys }))
}

fn entry_of(row: &Tagged) -> (Entry, Option<Id>) {
    (
        Entry {
            id: row.id,
            created_at: row.created_at,
            original: row.original.map(Box::new),
            quote: row.quote.map(Box::new),
            author: None,
        },
        row.author,
    )
}

/// [`compute_noting`] for a caller with nothing to tell about the keys.
#[cfg(test)]
pub(crate) async fn compute<D: TopicDb>(
    db: &D,
    channel: &str,
    root: &str,
    now: u64,
) -> Result<Option<Walked>, String> {
    compute_noting(db, channel, root, now, |_| {}).await
}

/// Walk the topic `root` names in `channel` at `now`; `None` when it is not
/// a topic root of that channel (or nothing is stored under the id).
/// `keys_known` is told the topic's root keys as soon as they are resolved,
/// before any walk statement runs.
///
/// Statements per uncached answer: one root lookup (two for an envelope
/// id), then per root key (one, or two to three for a sealed root) one
/// probe and one walk. Rows read per key, by each of the two: the index
/// rows naming it, a covering-index lookup of the channel for each, and
/// the post row of those that name the channel. A topic past [`WALK_CAP`],
/// [`WALK_VISIT_CAP`] or [`WALK_TAGS_CHARS`] stops at its probes.
pub(crate) async fn compute_noting<D: TopicDb>(
    db: &D,
    channel: &str,
    root: &str,
    now: u64,
    keys_known: impl FnOnce(&[String]),
) -> Result<Option<Walked>, String> {
    let Some(Resolved { root, keys }) = resolve(db, channel, root, now).await? else {
        return Ok(None);
    };
    keys_known(&keys);
    let mut bytes = 0u64;
    for key in &keys {
        let probe = db.walk_probe(channel, key).await?;
        bytes += probe.bytes;
        if probe.visited > WALK_VISIT_CAP || probe.rows > WALK_CAP || bytes > WALK_TAGS_CHARS {
            return Ok(Some(Walked::TooLarge { keys }));
        }
    }
    let mut rows: Vec<Tagged> = Vec::new();
    let mut fetched = 0u64;
    let mut skipped: Vec<String> = Vec::new();
    for key in &keys {
        for mut row in db.walk(channel, key).await? {
            let Some(tags) = row.tags.take() else {
                skipped.push(row.id);
                continue;
            };
            // Rows that arrived since the probes must not take the walk
            // past the budget they cleared.
            fetched += tags.chars().count() as u64;
            if fetched > WALK_TAGS_CHARS {
                return Ok(Some(Walked::TooLarge { keys }));
            }
            rows.extend(Tagged::from_stored(row, &tags, channel, now));
        }
    }
    if let Some(first) = skipped.first() {
        db.warn(&format!(
            "TOPIC-PAGE: topic {} in channel {channel}: {} row(s) with tags over {MAX_TAGS_CHARS} characters \
             not fetched, not counted (first {first})",
            root.id,
            skipped.len(),
        ));
    }
    // One list in page order; a row naming two keys is one row.
    rows.sort_by_key(Tagged::key);
    rows.dedup_by_key(|t| t.id);
    let listed: HashSet<Id> = rows.iter().map(|t| t.id).collect();
    let key_ids: Vec<Id> = keys.iter().filter_map(|k| Id::parse(k)).collect();

    let mut posts = vec![entry_of(&root)];
    let mut edits: Vec<Edit> = Vec::new();
    for row in &rows {
        // The root never replies to itself; an envelope whose original is
        // itself listed is that original, not a second row.
        if key_ids.contains(&row.id) || row.original.is_some_and(|o| listed.contains(&o)) {
            continue;
        }
        match classify_row(row, &keys) {
            RowClass::Post => posts.push(entry_of(row)),
            // An edit is a plaintext row, so its signer is known.
            RowClass::Edit { target } => edits.extend(row.author.map(|signer| Edit {
                id: row.id,
                target,
                created_at: row.created_at,
                signer,
            })),
            RowClass::Other => {}
        }
    }
    Ok(Some(Walked::Index(TopicIndex::build(
        channel, keys, posts, edits, now,
    ))))
}

// ---------------------------------------------------------------------------
// Memo
// ---------------------------------------------------------------------------

/// The memo key of root key `key` in `channel`.
fn memo_key(channel: &str, key: &str) -> String {
    format!("{channel}:{key}")
}

/// One memoised topic.
struct Memoised {
    channel: String,
    walked: Walked,
    stored_at: u64,
    /// The memo's clock at the last read, for dropping the least recent.
    read: u64,
}

/// A walk that has started and not yet been remembered.
struct InFlight {
    channel: String,
    /// The root keys of the topic being walked: the id asked for, then all
    /// of them once resolved.
    keys: Vec<String>,
    /// A post, an edit or an envelope naming one of `keys` was saved since
    /// the walk began: its statements may have run before it.
    overtaken: bool,
    /// Ids deleted since the walk began: the walk may still list them.
    deleted: HashSet<Id>,
}

#[derive(Default)]
struct MemoInner {
    /// By the memo key of the topic's first root key.
    topics: HashMap<String, Memoised>,
    /// The memo key of every root key, to its topic's entry in `topics`.
    by_key: HashMap<String, String>,
    rows: usize,
    clock: u64,
    walks: HashMap<u64, InFlight>,
    next_walk: u64,
}

impl MemoInner {
    fn remove(&mut self, canonical: &str) {
        if let Some(gone) = self.topics.remove(canonical) {
            self.rows = self.rows.saturating_sub(gone.walked.rows());
            for key in gone.walked.keys() {
                let alias = memo_key(&gone.channel, key);
                if self.by_key.get(&alias).is_some_and(|c| c == canonical) {
                    self.by_key.remove(&alias);
                }
            }
        }
    }
}

/// A walk's registration with the memo, from before its first statement
/// until it is remembered or dropped: what lets [`TopicIndexMemo::insert`]
/// tell whether a write to *this* topic overtook the walk.
pub(crate) struct WalkTicket<'a> {
    memo: &'a TopicIndexMemo,
    id: u64,
}

impl WalkTicket<'_> {
    /// Tell the memo every root key of the topic being walked.
    pub(crate) fn keys_known(&self, keys: &[String]) {
        if let Some(walk) = self.memo.inner.borrow_mut().walks.get_mut(&self.id) {
            walk.keys = keys.to_vec();
        }
    }
}

impl Drop for WalkTicket<'_> {
    fn drop(&mut self) {
        self.memo.inner.borrow_mut().walks.remove(&self.id);
    }
}

/// The walked topics, per `(channel, root key)`, each reused for
/// [`MEMO_TTL_SECS`] and kept current in between: read only after
/// admission.
///
/// There is one relay Durable Object, and every event it stores passes
/// [`Self::note_saved`], every kind-5 it honours [`Self::note_deleted`], so
/// every reader sees those at once. Rows removed outside the Durable
/// Object do not: report resolution (`moderation.rs`), the sealed-original
/// purge (`admin_events.rs`), a user purge (`user_admin.rs`) and the
/// retention and expiry sweep (`cron.rs`) run in the Worker, with no memo
/// in reach, and a NIP-40 expiry simply passes. A memoised page can list
/// such a post for up to [`MEMO_TTL_SECS`] after it is gone; the REQ that
/// fetches the page's events does not return it.
///
/// A walk in flight while a write to its own topic lands may have read
/// the rows from before it. Each walk therefore registers
/// ([`Self::begin_walk`]), and [`Self::insert`] refuses one that a save
/// naming its root keys, or a deletion of an id it holds, has overtaken.
/// Writes to other topics do not touch it.
#[derive(Default)]
pub(crate) struct TopicIndexMemo {
    inner: RefCell<MemoInner>,
}

impl TopicIndexMemo {
    /// Register a walk of the topic `root` names in `channel`, about to
    /// start.
    pub(crate) fn begin_walk(&self, channel: &str, root: &str) -> WalkTicket<'_> {
        let mut inner = self.inner.borrow_mut();
        inner.next_walk += 1;
        let id = inner.next_walk;
        inner.walks.insert(
            id,
            InFlight {
                channel: channel.to_string(),
                keys: vec![root.to_string()],
                overtaken: false,
                deleted: HashSet::new(),
            },
        );
        WalkTicket { memo: self, id }
    }

    /// Rows held, across topics.
    #[cfg(test)]
    pub(crate) fn rows(&self) -> usize {
        self.inner.borrow().rows
    }

    /// `read` applied to the memoised topic `root` names in `channel`, when
    /// one is held and has not expired at `now`.
    pub(crate) fn get<R>(
        &self,
        channel: &str,
        root: &str,
        now: u64,
        read: impl FnOnce(&Walked) -> R,
    ) -> Option<R> {
        let mut inner = self.inner.borrow_mut();
        let canonical = inner.by_key.get(&memo_key(channel, root))?.clone();
        let fresh = inner
            .topics
            .get(&canonical)
            .is_some_and(|m| now.saturating_sub(m.stored_at) < MEMO_TTL_SECS);
        if !fresh {
            inner.remove(&canonical);
            return None;
        }
        inner.clock += 1;
        let clock = inner.clock;
        let held = inner.topics.get_mut(&canonical)?;
        held.read = clock;
        Some(read(&held.walked))
    }

    /// Remember what the walk registered as `ticket` found, from `now`,
    /// unless a write to its topic overtook it. Returns whether it was
    /// kept. Past [`MEMO_MAX_ROWS`] the expired topics go first, then the
    /// least recently read.
    pub(crate) fn insert(&self, ticket: &WalkTicket<'_>, walked: Walked, now: u64) -> bool {
        let mut inner = self.inner.borrow_mut();
        let Some(walk) = inner.walks.get(&ticket.id) else {
            return false;
        };
        if walk.overtaken || walked.holds_any(&walk.deleted) {
            return false;
        }
        let channel = walk.channel.clone();
        let Some(first) = walked.keys().first() else {
            return false;
        };
        let canonical = memo_key(&channel, first);
        // Whatever was held under any of these keys is superseded.
        let aliases: Vec<String> = walked
            .keys()
            .iter()
            .map(|k| memo_key(&channel, k))
            .collect();
        for alias in &aliases {
            if let Some(old) = inner.by_key.get(alias).cloned() {
                inner.remove(&old);
            }
        }
        inner.remove(&canonical);
        inner.clock += 1;
        inner.rows += walked.rows();
        for alias in aliases {
            inner.by_key.insert(alias, canonical.clone());
        }
        let read = inner.clock;
        inner.topics.insert(
            canonical.clone(),
            Memoised {
                channel,
                walked,
                stored_at: now,
                read,
            },
        );
        if inner.rows > MEMO_MAX_ROWS {
            let expired: Vec<String> = inner
                .topics
                .iter()
                .filter(|(_, m)| now.saturating_sub(m.stored_at) >= MEMO_TTL_SECS)
                .map(|(k, _)| k.clone())
                .collect();
            for key in expired {
                inner.remove(&key);
            }
        }
        while inner.rows > MEMO_MAX_ROWS {
            let oldest = inner
                .topics
                .iter()
                .filter(|(k, _)| **k != canonical)
                .min_by_key(|(_, m)| m.read)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(key) => inner.remove(&key),
                None => break,
            }
        }
        true
    }

    /// Bring the memo up to date with `ev`, just stored. Only a kind-42
    /// can be a post or an edit; anything else changes no page. Only the
    /// topics one of whose root keys `ev` names, wraps or is are touched,
    /// memoised or being walked.
    pub(crate) fn note_saved(&self, ev: &NostrEvent, now: u64) {
        if ev.kind != 42 {
            return;
        }
        let Some(channel) = nostr_bbs_sealed_original::channel_of(ev) else {
            return;
        };
        let mut inner = self.inner.borrow_mut();
        let sealed_original = nostr_bbs_sealed_original::parse_sealed(&ev.tags).map(|s| s.inner_id);
        let names: Vec<&str> = ev
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "e")
            .map(|t| t[1].as_str())
            .chain(std::iter::once(ev.id.as_str()))
            .chain(sealed_original.as_deref())
            .collect();
        for walk in inner.walks.values_mut() {
            if walk.channel == channel && walk.keys.iter().any(|k| names.contains(&k.as_str())) {
                walk.overtaken = true;
            }
        }
        let mut topics: Vec<String> = names
            .iter()
            .filter_map(|name| inner.by_key.get(&memo_key(channel, name)).cloned())
            .collect();
        topics.sort_unstable();
        topics.dedup();
        for canonical in topics {
            let Some(Walked::Index(ix)) = inner.topics.get_mut(&canonical).map(|m| &mut m.walked)
            else {
                continue;
            };
            let before = ix.rows();
            let absorbed = ix.absorb(ev, sealed_original.as_deref(), now);
            let after = ix.rows();
            match absorbed {
                Absorbed::Unchanged => {}
                Absorbed::Changed => inner.rows = (inner.rows + after).saturating_sub(before),
                Absorbed::Stale => inner.remove(&canonical),
            }
        }
    }

    /// Drop every memoised topic holding one of `ids` (as its root, a
    /// post, a sealed post's original, or an edit), and keep any walk in
    /// flight that turns out to hold one from being remembered: the
    /// targets of a deletion. Ids that are not event ids name nothing held.
    pub(crate) fn note_deleted<'a>(&self, ids: impl IntoIterator<Item = &'a str>) {
        let ids: HashSet<Id> = ids.into_iter().filter_map(Id::parse).collect();
        if ids.is_empty() {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        for walk in inner.walks.values_mut() {
            walk.deleted.extend(&ids);
        }
        let stale: Vec<String> = inner
            .topics
            .iter()
            .filter(|(_, m)| m.walked.holds_any(&ids))
            .map(|(k, _)| k.clone())
            .collect();
        for canonical in stale {
            inner.remove(&canonical);
        }
    }
}

// ---------------------------------------------------------------------------
// Serving
// ---------------------------------------------------------------------------

/// What a walk's leader tells the requests waiting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The topic was walked; read the memo.
    Walked,
    /// There is no such topic.
    Missing,
}

/// The relay's topic-page state: the memo, and the single flight that
/// keeps one walk per topic and [`MAX_CONCURRENT`] at once.
#[derive(Default)]
pub(crate) struct TopicPages {
    memo: TopicIndexMemo,
    flight: SingleFlight<Outcome, MAX_CONCURRENT>,
}

impl TopicPages {
    /// Answer an **admitted** request at `now`: from the memo, from the
    /// walk another request is running, or by walking.
    ///
    /// Refused a computation slot, a request for a topic that is not there
    /// still gets [`Refusal::Missing`] (from the root lookup alone), so
    /// filling the slots cannot turn the refusal into an existence oracle.
    pub(crate) async fn serve<D: TopicDb>(&self, db: &D, request: &Request, now: u64) -> Reply {
        let (channel, root) = (request.channel.as_str(), request.root.as_str());
        let flight_key = memo_key(channel, root);
        let mut rounds = 0;
        while rounds < SERVE_ROUNDS {
            if let Some(reply) = self.memo.get(channel, root, now, |w| w.reply(request)) {
                return reply;
            }
            match self.flight.begin(&flight_key) {
                Role::Busy => {
                    // Every slot is walking another topic: wait for one, as
                    // two readers opening topics must not turn a third away.
                    // Not a round: this topic has not been read yet.
                    if let Some(slot) = self.flight.queue() {
                        let _ = slot.wait().await;
                        continue;
                    }
                    return Err(match resolve(db, channel, root, now).await {
                        Ok(None) => Refusal::Missing,
                        Ok(Some(_)) => Refusal::Unavailable("every walk slot is in use".into()),
                        Err(e) => Refusal::Unavailable(e),
                    });
                }
                Role::Wait(slot) => match slot.wait().await {
                    // Walked: the memo has it, unless a write to this topic
                    // overtook the walk, in which case this request walks
                    // in its turn.
                    Ok(Outcome::Walked) => rounds += 1,
                    Ok(Outcome::Missing) => return Err(Refusal::Missing),
                    Err(e) => return Err(Refusal::Unavailable(e)),
                },
                Role::Lead(guard) => {
                    let ticket = self.memo.begin_walk(channel, root);
                    let walked =
                        compute_noting(db, channel, root, now, |keys| ticket.keys_known(keys))
                            .await;
                    return match walked {
                        Ok(Some(walked)) => {
                            let reply = walked.reply(request);
                            self.memo.insert(&ticket, walked, now);
                            guard.finish(Ok(Outcome::Walked));
                            reply
                        }
                        Ok(None) => {
                            guard.finish(Ok(Outcome::Missing));
                            Err(Refusal::Missing)
                        }
                        Err(e) => {
                            guard.finish(Err(e.clone()));
                            Err(Refusal::Unavailable(e))
                        }
                    };
                }
            }
        }
        Err(Refusal::Unavailable(
            "the topic kept changing while it was read".into(),
        ))
    }

    /// Tell the memo what the save of `ev` did. Called after the save and
    /// **before** the writer's `OK`, so a writer who then asks for the page
    /// holding their own post always finds it.
    ///
    /// Only a row the save inserted reaches the memo. A repeat of an event
    /// already stored ([`Stored::Known`]) changed nothing, so it neither
    /// touches a memoised topic nor overtakes a walk in flight: otherwise
    /// resubmitting one stored reply would keep its topic from ever being
    /// memoised.
    pub(crate) fn note_saved(&self, ev: &NostrEvent, stored: Stored, now: u64) {
        if stored == Stored::New {
            self.memo.note_saved(ev, now);
        }
    }

    /// Tell the memo these ids are the targets of a deletion. Called for a
    /// stored kind-5 before its `OK`, and again once its deletes have run,
    /// so no memo from before the deletion is served after it.
    pub(crate) fn note_deleted<'a>(&self, ids: impl IntoIterator<Item = &'a str>) {
        self.memo.note_deleted(ids);
    }

    /// Take one computation slot under `key`, as a walk would.
    #[cfg(test)]
    pub(crate) fn hold_slot(
        &self,
        key: &str,
    ) -> super::single_flight::LeadGuard<'_, Outcome, MAX_CONCURRENT> {
        match self.flight.begin(key) {
            Role::Lead(guard) => guard,
            _ => panic!("no free slot for {key}"),
        }
    }

    /// Fill the queue for a slot, every slot being held.
    #[cfg(test)]
    pub(crate) fn fill_queue(&self) {
        while self.flight.queue().is_some() {}
    }

    /// Rows the memo holds.
    #[cfg(test)]
    pub(crate) fn memo_rows(&self) -> usize {
        self.memo.rows()
    }
}

/// The ids a kind-5 names in its `e` tags: what [`TopicPages::note_deleted`]
/// is told. Whether each deletion is honoured is `process_deletion`'s to
/// decide; dropping a memo for one that is not costs one walk.
pub(crate) fn deletion_targets(kind5: &NostrEvent) -> impl Iterator<Item = &str> {
    kind5
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "e")
        .map(|t| t[1].as_str())
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod d1 {
    use super::*;
    use wasm_bindgen::JsValue;

    /// [`TopicDb`] over the relay's D1 binding.
    pub(crate) struct D1Topics<'a>(pub(crate) &'a worker::D1Database);

    impl D1Topics<'_> {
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

    impl TopicDb for D1Topics<'_> {
        async fn resolve_root(&self, id: &str) -> Result<Vec<StoredRow>, String> {
            self.all(
                RESOLVE_ROOT_SQL,
                &[
                    JsValue::from_str(id),
                    JsValue::from_f64(RESOLVE_LIMIT as f64),
                    JsValue::from_f64(MAX_TAGS_CHARS as f64),
                ],
            )
            .await
        }

        async fn walk_probe(&self, channel: &str, key: &str) -> Result<Probe, String> {
            #[derive(Deserialize)]
            struct Row {
                visited: f64,
                n: f64,
                bytes: f64,
            }
            let rows: Vec<Row> = self
                .all(
                    WALK_PROBE_SQL,
                    &[
                        JsValue::from_str(key),
                        JsValue::from_str(channel),
                        JsValue::from_f64((WALK_VISIT_CAP + 1) as f64),
                        JsValue::from_f64(MAX_TAGS_CHARS as f64),
                    ],
                )
                .await?;
            let row = rows.first().ok_or("the probe returned no row")?;
            Ok(Probe {
                visited: row.visited.max(0.0) as u64,
                rows: row.n.max(0.0) as u64,
                bytes: row.bytes.max(0.0) as u64,
            })
        }

        async fn walk(&self, channel: &str, key: &str) -> Result<Vec<StoredRow>, String> {
            self.all(
                WALK_SQL,
                &[
                    JsValue::from_str(key),
                    JsValue::from_str(channel),
                    JsValue::from_f64(WALK_VISIT_CAP as f64),
                    JsValue::from_f64(MAX_TAGS_CHARS as f64),
                    JsValue::from_f64(WALK_CAP as f64),
                ],
            )
            .await
        }

        fn warn(&self, message: &str) {
            worker::console_warn!("{message}");
        }
    }
}

/// A native build's stand-in for D1: every statement fails.
#[cfg(not(target_arch = "wasm32"))]
struct NoD1;

#[cfg(not(target_arch = "wasm32"))]
impl TopicDb for NoD1 {
    async fn resolve_root(&self, _: &str) -> Result<Vec<StoredRow>, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn walk_probe(&self, _: &str, _: &str) -> Result<Probe, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn walk(&self, _: &str, _: &str) -> Result<Vec<StoredRow>, String> {
        Err("no D1 binding in a native build".into())
    }
    fn warn(&self, _: &str) {}
}

impl super::NostrRelayDO {
    /// Answer one `TOPIC-PAGE` frame (see the module docs). Never holds a
    /// subscription, so it does not count against the 20-subscription cap.
    pub(crate) async fn handle_topic_page(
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
        let Some(request) = requested(body) else {
            Self::send_closed(ws, id, REFUSE_INVALID);
            return;
        };
        let session_pubkey = self
            .sessions
            .borrow()
            .get(&session_id)
            .and_then(|s| s.authed_pubkey.clone());

        // Admission first, through the REQ/COUNT rule, before the memo or
        // any shared walk.
        let zones = ZoneConfig::load(&self.env);
        let ctx = self.resolve_viewer_context(session_pubkey).await;
        let lookup = self.cached_channel_zone(&request.channel, &zones).await;
        if let Admission::Refuse(reason) = admission(&lookup, &zones, &ctx) {
            Self::send_closed(ws, id, reason);
            return;
        }

        let now = crate::auth::js_now_secs();
        let result = if body["groups"] == true {
            self.grouped_page(&request, now, body["chronological"] == true)
                .await
        } else {
            self.serve_topic_page(&request, now).await
        };
        match result {
            Ok(payload) => Self::send(ws, &serde_json::json!([VERB, id, payload])),
            Err(refusal) => {
                if let Refusal::Unavailable(e) = &refusal {
                    worker::console_error!("TOPIC-PAGE {id}: {e}");
                }
                Self::send_closed(ws, id, refusal.reason(&ctx));
            }
        }
    }

    /// The reply to an admitted request, through D1.
    #[cfg(target_arch = "wasm32")]
    async fn serve_topic_page(&self, request: &Request, now: u64) -> Reply {
        match self.env.d1("DB") {
            Ok(db) => {
                self.topic_pages
                    .serve(&d1::D1Topics(&db), request, now)
                    .await
            }
            Err(e) => Err(Refusal::Unavailable(e.to_string())),
        }
    }

    /// Native builds have no D1: the pipeline runs against [`NoD1`], so
    /// every request is answered "try again".
    #[cfg(not(target_arch = "wasm32"))]
    async fn serve_topic_page(&self, request: &Request, now: u64) -> Reply {
        self.topic_pages.serve(&NoD1, request, now).await
    }
}

/// Combine already authorised indices for one response. Never put the
/// combination in the per-topic memo. Each member keeps its own edit chains.
fn combined(mut indices: Vec<TopicIndex>, request: &Request, chronological: bool) -> Reply {
    let mut all = indices.remove(0);
    let mut owner: HashMap<Id, usize> = all.posts.iter().map(|p| (p.id, 0)).collect();
    let mut marks = vec![(all.keys.clone(), None::<u64>)];
    for mut index in indices {
        if all.channel != index.channel {
            return Err(Refusal::Missing);
        }
        let offset = all.authors.len() as u32;
        all.authors.append(&mut index.authors);
        for mut post in index.posts {
            if owner.insert(post.id, marks.len()).is_none() {
                post.author = post.author.map(|id| id + offset);
                all.posts.push(post);
            }
        }
        marks.push((index.keys, None));
        all.as_of = all.as_of.min(index.as_of);
        all.listed.extend(index.listed);
        all.edit_posts.extend(index.edit_posts);
    }
    // Older clients render the primary separately at the top of page one.
    let start = usize::from(!chronological);
    all.posts[start..].sort_by_key(Entry::key);
    all.edit_posts.sort_unstable();
    let mut payload = all.answer(&request.root, &request.selector);
    let page = payload["page"].as_u64().unwrap_or(1) as usize;
    for post in all.posts.iter().skip((page - 1) * PER_PAGE).take(PER_PAGE) {
        let mark = &mut marks[owner[&post.id]].1;
        *mark = Some(mark.unwrap_or_default().max(post.created_at));
    }
    payload["merged"] = serde_json::json!(marks);
    Ok(payload)
}

impl super::NostrRelayDO {
    /// Resolve through the same section and root checks as TOPIC-PAGE.
    pub(super) async fn merge_root(
        &self,
        channel: &str,
        id: &str,
    ) -> Result<Vec<String>, &'static str> {
        let req = Request {
            channel: channel.into(),
            root: id.into(),
            selector: Selector::Page(1),
        };
        let answer = self
            .serve_topic_page(&req, crate::auth::js_now_secs())
            .await
            .map_err(|e| match e {
                Refusal::Missing => "invalid: topic missing or outside this section",
                Refusal::TooLarge => REFUSE_TOO_LARGE,
                Refusal::Unavailable(_) => REFUSE_BUSY,
            })?;
        serde_json::from_value(answer["keys"].clone()).map_err(|_| REFUSE_BUSY)
    }

    async fn grouped_page(&self, request: &Request, now: u64, chronological: bool) -> Reply {
        let groups = self
            .groups_for(&request.channel)
            .await
            .map_err(|e| Refusal::Unavailable(e.into()))?;
        let Some(group) = groups.primary(&request.root) else {
            return self.serve_topic_page(request, now).await;
        };
        let mut indices = Vec::new();
        let mut rows = 0;
        for keys in &group.roots {
            let root = &keys[0];
            let req = Request {
                channel: request.channel.clone(),
                root: root.clone(),
                selector: Selector::Page(1),
            };
            match self.serve_topic_page(&req, now).await {
                Ok(_) => {}
                Err(Refusal::Missing) if !indices.is_empty() => continue,
                Err(e) => return Err(e),
            }
            let Some(Walked::Index(index)) =
                self.topic_pages
                    .memo
                    .get(&request.channel, root, now, Clone::clone)
            else {
                return Err(Refusal::Unavailable(REFUSE_BUSY.into()));
            };
            rows += index.rows();
            if rows > MEMO_MAX_ROWS {
                return Err(Refusal::TooLarge);
            }
            indices.push(index);
        }
        combined(indices, request, chronological)
    }
}

#[cfg(test)]
#[path = "topic_page_tests.rs"]
mod tests;
