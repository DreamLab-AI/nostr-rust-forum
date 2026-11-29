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
//! kind-42 rows naming a root key. Edits never count. An honoured deletion
//! removes the row (its `deleted_events` tombstone keeps the id, the signer
//! and the time, not the topic), so the posts after it move up by one.
//!
//! A root key is any id replies may name for the topic: the stored root id,
//! a sealed root's original id (ADR-2017), and the envelope of an original
//! still stored beside it. An envelope whose original is itself listed is
//! not a second post.
//!
//! One exception is known: a migrated *edit* hides its `edit` marker inside
//! the ciphertext, so the relay counts its envelope as a post.
//!
//! # Admission
//!
//! Exactly [`super::section_stats`]'s: the REQ/COUNT rule for the channel's
//! kind-42 messages, decided before the memo is read. Only rows filed in
//! the requested channel are counted, so a reader of one channel learns
//! nothing about posts filed elsewhere that name its root. Not admitted, no
//! such channel and a root that is not a root of that channel get the same
//! refusal. The `too-large` refusal is given only to an admitted reader of
//! an existing topic and says only that the cap was exceeded.
//!
//! # Cost
//!
//! See [`compute`]: one or two root lookups, then per root key one probe of
//! the covering tag index and one walk of at most [`WALK_CAP`] index rows
//! with a primary-key read each: about three rows read per index row
//! naming the root. No migration and no new index. The index
//! of a topic is memoised for [`MEMO_TTL_SECS`] ([`TopicIndexMemo`]); a new
//! reply is appended to it in place, and a deletion or an out-of-order
//! insert drops it.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use nostr_bbs_core::event::NostrEvent;
use serde::Deserialize;

use super::nip_handlers::{channel_read_decision_for, ReadDecision, ViewerContext};
use super::section_stats::Admission;
use super::single_flight::{Role, SingleFlight};
use crate::trust::ZoneLookupError;
use crate::zone_config::ZoneConfig;

/// The frame verb, in both directions.
pub(crate) const VERB: &str = "TOPIC-PAGE";

/// Wire contract version, advertised in NIP-11 (`nostr_bbs.topic_page`).
pub(crate) const VERSION: u32 = 1;

/// Posts on one page; the topic root is the first post of page 1. Clients
/// read it from NIP-11 and from each answer's `per_page`.
pub(crate) const PER_PAGE: usize = 25;

/// Most `e`-tag index rows that may name one root key (replies, but also
/// edits, reactions and quotes). A topic past it is refused `too-large`
/// from the index alone, before any post row is read.
pub(crate) const WALK_CAP: u64 = 30_000;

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
/// deletion made outside the relay's kind-5 path (an admin route, the
/// retention sweep, an expiry) can go unnoticed.
pub(crate) const MEMO_TTL_SECS: u64 = 30;

/// Most rows (posts and edits) the memo holds across topics; past it the
/// least recently read topics are dropped. A row is about 60 bytes.
pub(crate) const MEMO_MAX_ROWS: usize = 100_000;

/// Most topic walks running at once in this isolate, across topics (one
/// per topic by single flight).
pub(crate) const MAX_CONCURRENT: u32 = 2;

/// Most edits one answer lists (the newest are kept).
pub(crate) const MAX_EDITS: usize = 100;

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
/// More than [`WALK_CAP`] index rows name a root key.
pub(crate) const REFUSE_TOO_LARGE: &str = "too-large: topic exceeds the paging cap";
/// D1 could not answer, or the relay is busy: try again later; not an absence.
pub(crate) const REFUSE_BUSY: &str = "error: topic pages unavailable, try again";
/// The per-IP frame budget is spent.
pub(crate) const REFUSE_RATE: &str = "rate-limited: slow down";

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// An event id as its 32 bytes. Ordered as its lowercase hex is, so sorting
/// by `(created_at, Id)` is the relay's `(created_at ASC, id ASC)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Id([u8; 32]);

impl Id {
    /// The id `s` spells: 64 hex characters, either case.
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
    /// id of an edit of the post. Not found: the last page, `focus` null.
    Focus(Id),
    /// The page holding the first post with `created_at` above this.
    /// Nothing newer: the last page, `first_unread` null.
    After(u64),
}

/// A well-formed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    /// The channel the topic is filed in.
    pub(crate) channel: String,
    /// The topic root as the client knows it: its stored id or, for a
    /// sealed root, its original's id.
    pub(crate) root: String,
    /// The page wanted.
    pub(crate) selector: Selector,
}

/// `s` when it is a canonical event id (64 lowercase hex characters).
fn canonical_id(s: &str) -> Option<&str> {
    (s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(s)
}

/// The request a frame body spells: a canonical channel and root and
/// exactly one selector. Fields this version does not know are ignored.
pub(crate) fn requested(body: &serde_json::Value) -> Option<Request> {
    let body = body.as_object()?;
    let channel = canonical_id(body.get("channel")?.as_str()?)?;
    let root = canonical_id(body.get("root")?.as_str()?)?;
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
        "focus" => Selector::Focus(Id::parse(canonical_id(value.as_str()?)?)?),
        _ => Selector::After(value.as_u64()?),
    };
    Some(Request {
        channel: channel.to_string(),
        root: root.to_string(),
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
    /// The topic is past [`WALK_CAP`].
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

// The statements return each row's `tags` whole and read none of it: what a
// row is to the topic is decided in Rust ([`Tagged::from_event`]). Reading
// the tags in SQL (`json_each`, as SECTION-STATS does for its bounded walks)
// costs D1 several rows read per tag per event; measured on a local D1, a
// 5,000-post topic walked that way read 108,000 rows, and 11,500 this way.

/// The stored kind-42 with id `?1`, and the kind-42 rows carrying a `sealed`
/// tag whose value is `?1` (the envelopes of that original): `?2` row limit
/// ([`RESOLVE_LIMIT`]). A primary-key read and a lookup of a covering tag
/// index.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const RESOLVE_ROOT_SQL: &str =
    "SELECT r.id AS id, r.created_at AS created_at, r.tags AS tags \
     FROM events r WHERE r.id = ?1 AND r.kind = 42 \
     UNION ALL \
     SELECT r.id AS id, r.created_at AS created_at, r.tags AS tags \
     FROM event_tags s CROSS JOIN events r ON r.id = s.event_id \
     WHERE s.name = 'sealed' AND s.value = ?1 AND r.kind = 42 \
     LIMIT ?2";

/// How many `e`-tag index rows name `?1`, counted to at most `?2`
/// ([`WALK_CAP`] + 1). A covering index only: no post row is read.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const WALK_PROBE_SQL: &str = "SELECT COUNT(*) AS n FROM \
     (SELECT 1 FROM event_tags WHERE name = 'e' AND value = ?1 LIMIT ?2)";

/// The stored kind-42 rows that name `?1` in an `e` tag, oldest first on
/// `idx_event_tags_time`, at most `?2` index rows ([`WALK_CAP`]). Reactions
/// and other kinds are dropped after their primary-key read; rows filed in
/// another channel, expired rows and rows that are neither posts nor edits
/// are dropped by [`Tagged::from_event`] and [`classify_row`].
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(crate) const WALK_SQL: &str = "SELECT r.id AS id, r.created_at AS created_at, r.tags AS tags \
     FROM (SELECT t.event_id AS eid FROM event_tags t \
           WHERE t.name = 'e' AND t.value = ?1 \
           ORDER BY t.created_at ASC, t.event_id ASC LIMIT ?2) w \
     CROSS JOIN events r ON r.id = w.eid \
     WHERE r.kind = 42";

/// One stored kind-42, as [`RESOLVE_ROOT_SQL`] and [`WALK_SQL`] return it.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct StoredRow {
    pub(crate) id: String,
    pub(crate) created_at: f64,
    /// The row's `tags` column: a JSON array of string arrays.
    pub(crate) tags: String,
}

/// The statements [`compute`] runs, so the pipeline is the same against D1
/// and against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait TopicDb {
    /// [`RESOLVE_ROOT_SQL`].
    async fn resolve_root(&self, id: &str) -> Result<Vec<StoredRow>, String>;
    /// [`WALK_PROBE_SQL`]: index rows naming `key`, counted to at most
    /// [`WALK_CAP`] + 1.
    async fn walk_probe(&self, key: &str) -> Result<u64, String>;
    /// [`WALK_SQL`].
    async fn walk(&self, key: &str) -> Result<Vec<StoredRow>, String>;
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
    /// [`Self::from_event`] of a stored kind-42 row. A row whose tags are
    /// not the JSON the relay writes names nothing.
    fn from_stored(row: StoredRow, channel: &str, now: u64) -> Option<Self> {
        let stored = NostrEvent {
            id: row.id,
            pubkey: String::new(),
            created_at: row.created_at.max(0.0) as u64,
            kind: 42,
            tags: serde_json::from_str(&row.tags).ok()?,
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
        if ev.kind != 42 || nostr_bbs_core::sealed::channel_of(ev) != Some(channel) {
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
        Some(Self {
            id: Id::parse(&ev.id)?,
            created_at: ev.created_at,
            reply_to: marked("reply"),
            edit_of: marked("edit"),
            quote: marked("quote").as_deref().and_then(Id::parse),
            original: nostr_bbs_core::sealed::parse_sealed(&ev.tags)
                .and_then(|s| Id::parse(&s.inner_id)),
        })
    }

    /// Whether the row is shaped as a topic root: it replies to nothing
    /// and edits nothing.
    fn is_root_shaped(&self) -> bool {
        self.reply_to.is_none() && self.edit_of.is_none()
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
}

impl Entry {
    fn from_tagged(t: &Tagged) -> Self {
        Self {
            id: t.id,
            created_at: t.created_at,
            original: t.original.map(Box::new),
            quote: t.quote.map(Box::new),
        }
    }

    fn key(&self) -> (u64, Id) {
        (self.created_at, self.id)
    }

    /// Whether `id` names this post: its stored id or its original's.
    fn is(&self, id: Id) -> bool {
        self.id == id || self.original.as_deref() == Some(&id)
    }
}

/// One edit in a topic.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Edit {
    id: Id,
    /// The post or the earlier edit it replaces.
    target: Id,
    created_at: u64,
}

/// What a saved event did to a memoised index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Absorbed {
    /// Nothing: not of this topic, or already held.
    Unchanged,
    /// One row was added in place.
    Grew,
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
    edits: Vec<Edit>,
    /// When the index was walked, or last brought up to date in place.
    as_of: u64,
}

impl TopicIndex {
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
            edits: Vec::new(),
            as_of,
        }
    }

    fn rows(&self) -> usize {
        self.posts.len() + self.edits.len()
    }

    fn key_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.keys.iter().filter_map(|k| Id::parse(k))
    }

    /// The post an edit chain starting at `target` ends on.
    fn base_of(&self, target: Id, target_of: &HashMap<Id, Id>) -> Id {
        let mut base = target;
        for _ in 0..EDIT_CHAIN_HOPS {
            match target_of.get(&base) {
                Some(next) => base = *next,
                None => break,
            }
        }
        base
    }

    fn target_of(&self) -> HashMap<Id, Id> {
        self.edits.iter().map(|e| (e.id, e.target)).collect()
    }

    /// The ordinal of the post `id` names: a stored id, a sealed inner id,
    /// any root key, or an edit of one of those.
    fn position(&self, id: Id) -> Option<usize> {
        let direct = |id: Id| {
            self.posts
                .iter()
                .position(|p| p.is(id))
                .or_else(|| self.key_ids().any(|k| k == id).then_some(0))
        };
        direct(id).or_else(|| {
            let target_of = self.target_of();
            let target = *target_of.get(&id)?;
            direct(self.base_of(target, &target_of))
        })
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

    /// The edits a page needs: those whose chain ends on one of its posts
    /// or on the root (the title shows on every page), newest
    /// [`MAX_EDITS`], oldest first.
    fn edits_for(&self, page: &[Entry]) -> Vec<&Edit> {
        if self.edits.is_empty() {
            return Vec::new();
        }
        let mut wanted: HashSet<Id> = self.key_ids().collect();
        for p in page {
            wanted.insert(p.id);
            wanted.extend(p.original.as_deref());
        }
        let target_of = self.target_of();
        let mut edits: Vec<&Edit> = self
            .edits
            .iter()
            .filter(|e| wanted.contains(&self.base_of(e.target, &target_of)))
            .collect();
        edits.sort_by_key(|e| (e.created_at, e.id));
        let surplus = edits.len().saturating_sub(MAX_EDITS);
        edits.split_off(surplus)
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
            Selector::Focus(id) => match self.position(id) {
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
    /// an envelope). A reply newer than every post, and any edit, is added
    /// in place; anything a fresh walk would place elsewhere, or that
    /// changes what the root is, makes the index stale.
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
        let Some(row) = Tagged::from_event(ev, &self.channel, now) else {
            return Absorbed::Unchanged;
        };
        match classify_row(&row, &self.keys) {
            RowClass::Other => Absorbed::Unchanged,
            RowClass::Edit { target } => {
                if self.edits.iter().any(|e| e.id == row.id) {
                    return Absorbed::Unchanged;
                }
                // The plaintext of an edit whose envelope is listed as a
                // post (the module's known exception): walk again.
                if self.posts.iter().any(|p| p.is(row.id)) {
                    return Absorbed::Stale;
                }
                self.edits.push(Edit {
                    id: row.id,
                    target,
                    created_at: row.created_at,
                });
                self.as_of = now;
                Absorbed::Grew
            }
            RowClass::Post => {
                let replies = &self.posts[1..];
                let key = (row.created_at, row.id);
                if replies.binary_search_by_key(&key, Entry::key).is_ok() {
                    return Absorbed::Unchanged;
                }
                // An envelope is a migrated post: whether it shadows, or is
                // shadowed by, a stored original is the walk's to decide.
                if row.original.is_some() {
                    return Absorbed::Stale;
                }
                if replies.last().is_some_and(|last| key < last.key()) {
                    return Absorbed::Stale;
                }
                // Its own envelope is already listed (same second, by the
                // ADR-2017 format): the original shadows it.
                let enveloped = replies
                    .iter()
                    .rev()
                    .take_while(|p| p.created_at == row.created_at)
                    .any(|p| p.original.as_deref() == Some(&row.id));
                if enveloped {
                    return Absorbed::Stale;
                }
                self.posts.push(Entry::from_tagged(&row));
                self.as_of = now;
                Absorbed::Grew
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
            || self.edits.iter().any(|e| ids.contains(&e.id))
    }
}

/// What walking a topic found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Walked {
    /// The topic's index.
    Index(TopicIndex),
    /// More than [`WALK_CAP`] index rows name one of its keys.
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
    root: Entry,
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
            .filter_map(|r| Tagged::from_stored(r, channel, now))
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
    let mut plain: Option<Entry> = None;
    let mut envelopes: Vec<Entry> = Vec::new();
    for row in &rows {
        match row.original {
            Some(original) if named(original) => {
                if envelopes.iter().all(|e| e.id != row.id) {
                    envelopes.push(Entry::from_tagged(row));
                }
            }
            // An envelope of something else that happens to carry the id.
            Some(_) => {}
            None if named(row.id) => plain = Some(Entry::from_tagged(row)),
            None => {}
        }
    }
    envelopes.sort_by_key(Entry::key);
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

/// Walk the topic `root` names in `channel` at `now`; `None` when it is not
/// a topic root of that channel (or nothing is stored under the id).
///
/// Statements per uncached answer: one root lookup (two for an envelope
/// id), then per root key (one, or two to three for a sealed root) one
/// probe and one walk. Rows read per key: the index rows naming it, twice
/// (probe and walk, both on covering indexes), and one primary-key read
/// for each: about three per index row. A key past [`WALK_CAP`] stops at
/// the probe.
pub(crate) async fn compute<D: TopicDb>(
    db: &D,
    channel: &str,
    root: &str,
    now: u64,
) -> Result<Option<Walked>, String> {
    let Some(Resolved { root, keys }) = resolve(db, channel, root, now).await? else {
        return Ok(None);
    };
    for key in &keys {
        if db.walk_probe(key).await? > WALK_CAP {
            return Ok(Some(Walked::TooLarge { keys }));
        }
    }
    let mut rows: Vec<Tagged> = Vec::new();
    for key in &keys {
        rows.extend(
            db.walk(key)
                .await?
                .into_iter()
                .filter_map(|r| Tagged::from_stored(r, channel, now)),
        );
    }
    // One list in page order; a row naming two keys is one row.
    rows.sort_by_key(|t| (t.created_at, t.id));
    rows.dedup_by_key(|t| t.id);
    let listed: HashSet<Id> = rows.iter().map(|t| t.id).collect();
    let key_ids: Vec<Id> = keys.iter().filter_map(|k| Id::parse(k)).collect();

    let mut posts = vec![root];
    let mut edits: Vec<Edit> = Vec::new();
    for row in &rows {
        // The root never replies to itself; an envelope whose original is
        // itself listed is that original, not a second row.
        if key_ids.contains(&row.id) || row.original.is_some_and(|o| listed.contains(&o)) {
            continue;
        }
        match classify_row(row, &keys) {
            RowClass::Post => posts.push(Entry::from_tagged(row)),
            RowClass::Edit { target } => edits.push(Edit {
                id: row.id,
                target,
                created_at: row.created_at,
            }),
            RowClass::Other => {}
        }
    }
    Ok(Some(Walked::Index(TopicIndex {
        channel: channel.to_string(),
        keys,
        posts,
        edits,
        as_of: now,
    })))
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

#[derive(Default)]
struct MemoInner {
    /// By the memo key of the topic's first root key.
    topics: HashMap<String, Memoised>,
    /// The memo key of every root key, to its topic's entry in `topics`.
    by_key: HashMap<String, String>,
    rows: usize,
    clock: u64,
    generation: u64,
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

/// The walked topics, per `(channel, root key)`, each reused for
/// [`MEMO_TTL_SECS`] and kept current in between: read only after
/// admission.
///
/// There is one relay Durable Object, so every write passes
/// [`Self::note_saved`] or [`Self::note_deleted`] and every reader sees the
/// result. A walk that was in flight while either ran may have read the
/// rows from before it, so [`Self::insert`] takes the [`Self::generation`]
/// the walk started under and refuses a walk that was overtaken.
#[derive(Default)]
pub(crate) struct TopicIndexMemo {
    inner: RefCell<MemoInner>,
}

impl TopicIndexMemo {
    /// The count of writes noted so far that could change a topic.
    pub(crate) fn generation(&self) -> u64 {
        self.inner.borrow().generation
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

    /// Remember `walked` for `channel` from `now`, unless a write was noted
    /// since `generation` was read (the walk may predate it). Returns
    /// whether it was kept. Past [`MEMO_MAX_ROWS`] the expired topics go
    /// first, then the least recently read.
    pub(crate) fn insert(&self, channel: &str, walked: Walked, now: u64, generation: u64) -> bool {
        let mut inner = self.inner.borrow_mut();
        let Some(first) = walked.keys().first() else {
            return false;
        };
        if inner.generation != generation {
            return false;
        }
        let canonical = memo_key(channel, first);
        // Whatever was held under any of these keys is superseded.
        let aliases: Vec<String> = walked.keys().iter().map(|k| memo_key(channel, k)).collect();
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
                channel: channel.to_string(),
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
    /// can be a post or an edit; anything else changes no page.
    pub(crate) fn note_saved(&self, ev: &NostrEvent, now: u64) {
        if ev.kind != 42 {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        inner.generation += 1;
        let Some(channel) = nostr_bbs_core::sealed::channel_of(ev) else {
            return;
        };
        let sealed_original = nostr_bbs_core::sealed::parse_sealed(&ev.tags).map(|s| s.inner_id);
        // The topics this event can touch: those one of whose root keys it
        // names in an `e` tag, wraps, or is.
        let mut topics: Vec<String> = ev
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "e")
            .map(|t| t[1].as_str())
            .chain(std::iter::once(ev.id.as_str()))
            .chain(sealed_original.as_deref())
            .filter_map(|name| inner.by_key.get(&memo_key(channel, name)).cloned())
            .collect();
        topics.sort_unstable();
        topics.dedup();
        for canonical in topics {
            let absorbed = match inner.topics.get_mut(&canonical).map(|m| &mut m.walked) {
                Some(Walked::Index(ix)) => ix.absorb(ev, sealed_original.as_deref(), now),
                Some(Walked::TooLarge { .. }) | None => Absorbed::Unchanged,
            };
            match absorbed {
                Absorbed::Unchanged => {}
                Absorbed::Grew => inner.rows += 1,
                Absorbed::Stale => inner.remove(&canonical),
            }
        }
    }

    /// Drop every memoised topic holding one of `ids` (as its root, a
    /// post, a sealed post's original, or an edit): the targets of a
    /// deletion. Ids that are not event ids name nothing held.
    pub(crate) fn note_deleted<'a>(&self, ids: impl IntoIterator<Item = &'a str>) {
        let ids: HashSet<Id> = ids.into_iter().filter_map(Id::parse).collect();
        if ids.is_empty() {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        inner.generation += 1;
        let stale: Vec<String> = inner
            .topics
            .iter()
            .filter(|(_, m)| match &m.walked {
                Walked::Index(ix) => ix.holds_any(&ids),
                Walked::TooLarge { keys } => keys
                    .iter()
                    .filter_map(|k| Id::parse(k))
                    .any(|k| ids.contains(&k)),
            })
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
        for _ in 0..SERVE_ROUNDS {
            if let Some(reply) = self.memo.get(channel, root, now, |w| w.reply(request)) {
                return reply;
            }
            match self.flight.begin(&flight_key) {
                Role::Busy => {
                    return Err(match resolve(db, channel, root, now).await {
                        Ok(None) => Refusal::Missing,
                        Ok(Some(_)) => Refusal::Unavailable("every walk slot is in use".into()),
                        Err(e) => Refusal::Unavailable(e),
                    });
                }
                Role::Wait(slot) => match slot.wait().await {
                    // Walked: the memo has it, unless a write overtook the
                    // walk, in which case this request walks in its turn.
                    Ok(Outcome::Walked) => {}
                    Ok(Outcome::Missing) => return Err(Refusal::Missing),
                    Err(e) => return Err(Refusal::Unavailable(e)),
                },
                Role::Lead(guard) => {
                    let generation = self.memo.generation();
                    return match compute(db, channel, root, now).await {
                        Ok(Some(walked)) => {
                            let reply = walked.reply(request);
                            self.memo.insert(channel, walked, now, generation);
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

    /// Tell the memo `ev` was stored. Called after the save and **before**
    /// the writer's `OK`, so a writer who then asks for the page holding
    /// their own post always finds it.
    pub(crate) fn note_saved(&self, ev: &NostrEvent, now: u64) {
        self.memo.note_saved(ev, now);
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
                ],
            )
            .await
        }

        async fn walk_probe(&self, key: &str) -> Result<u64, String> {
            #[derive(Deserialize)]
            struct Probe {
                n: f64,
            }
            let rows: Vec<Probe> = self
                .all(
                    WALK_PROBE_SQL,
                    &[
                        JsValue::from_str(key),
                        JsValue::from_f64((WALK_CAP + 1) as f64),
                    ],
                )
                .await?;
            Ok(rows.first().map_or(0, |r| r.n.max(0.0) as u64))
        }

        async fn walk(&self, key: &str) -> Result<Vec<StoredRow>, String> {
            self.all(
                WALK_SQL,
                &[JsValue::from_str(key), JsValue::from_f64(WALK_CAP as f64)],
            )
            .await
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
    async fn walk_probe(&self, _: &str) -> Result<u64, String> {
        Err("no D1 binding in a native build".into())
    }
    async fn walk(&self, _: &str) -> Result<Vec<StoredRow>, String> {
        Err("no D1 binding in a native build".into())
    }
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
        match self.serve_topic_page(&request, now).await {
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

#[cfg(test)]
#[path = "topic_page_tests.rs"]
mod tests;
