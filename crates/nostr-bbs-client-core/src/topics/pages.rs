//! Numbered pages of one topic: the relay's `TOPIC-PAGE` answer, the page
//! arithmetic, and how one page's events become the cards a reader sees.
//!
//! A topic reads as pages of [`POSTS_PER_PAGE`] posts. Ordinary topics
//! start with their opening post. Merged topics sort all posts, including
//! every opening post, by creation time then stored ID. An edit is never a
//! post. [`counts_as_post`] is the client's copy of that rule.
//!
//! The wire contract (see the relay's `relay_do/topic_page.rs`):
//!
//! ```text
//! client: ["TOPIC-PAGE", <id>, {"channel", "root", and one of "page", "at", "focus", "after"}]
//! relay:  ["TOPIC-PAGE", <id>, {"channel", "root", "keys", "as_of", "per_page", "total", "pages",
//!                               "page", "fields", "posts", "edits", "focus", "first_unread", "last"}]
//!     or: ["CLOSED", <id>, "<prefix>: <reason>"]
//! ```
//!
//! A client sends it only to a relay whose NIP-11 document advertises it
//! (`nostr_bbs.topic_page`, see [`advertised`]). The answer names one page;
//! the client then fetches that page's events with one ordinary REQ
//! ([`TopicPage::body_filters`]) and paints once everything is in
//! ([`page_ready`]). Any refusal, a timeout or a malformed answer is a
//! failure, never an empty page.
//!
//! Everything here is pure: no signals and no browser APIs.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use nostr_bbs_core::NostrEvent;
use nostr_bbs_sealed_original as sealed;

use super::jump::parent_of;
use super::thread::{
    edit_target_of, first_line, latest_version, quoted_e_tag, QuotedRef, ReplyView,
};
use crate::relay::Filter;

/// The frame verb.
pub const TOPIC_PAGE_VERB: &str = "TOPIC-PAGE";

/// The wire version this client speaks.
pub const TOPIC_PAGE_VERSION: u64 = 1;

/// Posts on one page, including opening posts. The relay's
/// `PER_PAGE`; the two must change together, as every ordinal and page
/// number is derived from it on both sides.
pub const POSTS_PER_PAGE: u32 = 25;

/// How long a request waits for its answer before it counts as failed, in
/// milliseconds.
pub const TOPIC_PAGE_TIMEOUT_MS: i32 = 8_000;

/// The `NOTICE` an old relay sends for the verb, should it ever be sent one
/// (a stale NIP-11 answer). The client fails the request on it and does not
/// show it to the reader.
pub const TOPIC_PAGE_UNKNOWN_NOTICE: &str = "Unknown message type: TOPIC-PAGE";

/// The kinds the page body asks for by `#e`: deletions, reactions, and the
/// posts and comments that answer a post on the page.
const BODY_TAG_KINDS: [u64; 4] = [5, 7, 42, 1111];

/// The most events the page body asks for across all the posts it names in
/// `#e`: the relay's own ceiling for one filter (`MAX_QUERY_LIMIT` in its
/// `relay_do/storage.rs`). The relay applies a filter's limit to the whole
/// filter, newest first, not to each tag value, so asking for less would
/// let one busy post crowd out the rest of the page.
const BODY_TAG_LIMIT: u64 = 1_000;

/// The kinds the page body asks for by the root's ids: deletions and
/// reactions only. Every reply and every edit in the topic names the root
/// in an `e` tag, so a filter that also matched kind 42 would return the
/// topic's newest posts and none of what page 1 needs.
const ROOT_TAG_KINDS: [u64; 2] = [5, 7];

/// The most deletions and reactions of the root the page body asks for.
const ROOT_TAG_LIMIT: u64 = 200;

/// Pages shown either side of the current one in the pager.
const PAGER_NEIGHBOURS: u32 = 2;

/// Which page of a topic a request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageSelector {
    /// A page by its number, from 1. The relay clamps it to the topic.
    Number(u32),
    /// The last page.
    Last,
    /// The page holding this post: a stored id, a sealed original's id or
    /// an edit's id.
    Focus(String),
    /// The page holding the first post created after this time (seconds).
    After(u64),
}

/// The selector a topic opens with: a linked post (`focus`) first, then an
/// explicit page number, then the reader's read mark for the topic, and the
/// last page when there is none of these.
///
/// A blank `focus` counts as absent and is otherwise lower-cased; page 0
/// reads as page 1.
pub fn selector_for(
    focus: Option<&str>,
    page: Option<u32>,
    read_mark: Option<u64>,
) -> PageSelector {
    if let Some(focus) = focus.map(str::trim).filter(|f| !f.is_empty()) {
        return PageSelector::Focus(focus.to_lowercase());
    }
    match (page, read_mark) {
        (Some(number), _) => PageSelector::Number(number.max(1)),
        (None, Some(mark)) => PageSelector::After(mark),
        (None, None) => PageSelector::Last,
    }
}

/// Whether a relay's NIP-11 document advertises the request at a version
/// this client speaks.
pub fn advertised(nip11: &serde_json::Value) -> bool {
    let block = &nip11["nostr_bbs"]["topic_page"];
    block["verb"].as_str() == Some(TOPIC_PAGE_VERB)
        && block["version"]
            .as_u64()
            .is_some_and(|v| v >= TOPIC_PAGE_VERSION)
}

/// The request frame under `id` for one page (`sel`) of topic `root` in
/// `channel`. `root` may be the stored id or a sealed root's original id.
pub fn topic_page_frame(id: &str, channel: &str, root: &str, sel: &PageSelector) -> String {
    let mut body = serde_json::Map::new();
    body.insert("channel".into(), channel.into());
    body.insert("groups".into(), true.into());
    body.insert("chronological".into(), true.into());
    body.insert("root".into(), root.into());
    let (key, value): (&str, serde_json::Value) = match sel {
        PageSelector::Number(number) => ("page", (*number).into()),
        PageSelector::Last => ("at", "last".into()),
        PageSelector::Focus(post) => ("focus", post.as_str().into()),
        PageSelector::After(mark) => ("after", (*mark).into()),
    };
    body.insert(key.into(), value);
    serde_json::json!([TOPIC_PAGE_VERB, id, body]).to_string()
}

/// How many pages a topic of `total` posts has (the root included): never
/// fewer than one.
pub fn page_count(total: u32) -> u32 {
    total.div_ceil(POSTS_PER_PAGE).max(1)
}

/// The page holding the post at `ordinal`.
pub fn page_of_ordinal(ordinal: u32) -> u32 {
    ordinal / POSTS_PER_PAGE + 1
}

/// The ordinals `page` holds. Page 0 reads as page 1.
///
/// The arithmetic saturates at `u32::MAX` and never overflows. A topic
/// holds at most `u32::MAX` posts, so its ordinals end at `u32::MAX - 1`
/// and every one of them is inside the range of the page
/// [`page_of_ordinal`] gives. The last page `u32` can count is therefore
/// cut short at `u32::MAX` (20 ordinals, not 25), and any page past it
/// gives the empty range `u32::MAX..u32::MAX`.
pub fn ordinal_range(page: u32) -> Range<u32> {
    let start = (page.max(1) - 1).saturating_mul(POSTS_PER_PAGE);
    start..start.saturating_add(POSTS_PER_PAGE)
}

/// `page` brought inside a topic of `total` posts: at least 1, at most its
/// last page.
pub fn clamp_page(page: u32, total: u32) -> u32 {
    page.clamp(1, page_count(total))
}

/// Where a post sorts in its topic: creation time, then id. The derived
/// order is the relay's `(created_at ASC, id ASC)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PostKey {
    /// The post's creation time, in seconds.
    pub created_at: u64,
    /// The post's stored id, lower-case.
    pub id: String,
}

/// One row of a page: a post as the relay lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagePost {
    /// The stored id (a sealed post's envelope id), lower-case.
    pub id: String,
    /// The post's creation time, in seconds.
    pub created_at: u64,
    /// A sealed post's original id, which it is held under once opened.
    pub original: Option<String>,
    /// The post it quotes, when that is readable from its plaintext tags.
    /// Always `None` for a sealed post, whose quote tag is inside the
    /// ciphertext: the relay cannot see it, so the page body does not fetch
    /// the quoted post (see [`page_cards`] for what the card then shows).
    pub quote: Option<String>,
}

/// A parsed answer: one page of a topic. All ids are lower-case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicPage {
    /// The channel the topic is filed in.
    pub channel: String,
    /// The topic root, as the relay names it in the answer.
    pub root: String,
    /// Every id the root is known by (its stored id, and a sealed root's
    /// envelope or original). A reply names one of them. Always holds
    /// [`TopicPage::root`].
    pub keys: Vec<String>,
    /// For merged pages only, each original topic's aliases and the newest
    /// timestamp of its posts actually included in this page.
    pub merged: Vec<(Vec<String>, Option<u64>)>,
    /// The relay's clock when it computed the answer.
    pub as_of: u64,
    /// Posts in the topic, the root included.
    pub total: u32,
    /// Pages in the topic, at least 1.
    pub pages: u32,
    /// This page's number, from 1.
    pub page: u32,
    /// This page's posts in the relay's order, at most [`POSTS_PER_PAGE`].
    /// Merged topics include the primary opening post at its chronological position.
    pub posts: Vec<PagePost>,
    /// Edits of this page's posts and of the root, as `(edit id, target id)`.
    pub edits: Vec<(String, String)>,
    /// The stored id of the post a `focus` request matched; `None` when it
    /// asked for none or the relay did not find it.
    pub focus: Option<String>,
    /// The ordinal of the first unread post, for an `after` request; `None`
    /// when it asked for none or everything is read.
    pub first_unread: Option<u32>,
    /// The key of the topic's final post, which a live post is placed
    /// against ([`place_live`]).
    pub last: Option<PostKey>,
}

impl TopicPage {
    /// Parse an answer payload; `None` when it is not one. Post rows are
    /// read by the names in its `fields` list, so added fields (in a row or
    /// in the answer) are ignored.
    ///
    /// An answer is refused when `fields` is missing or lacks `id` or
    /// `created_at`, when a row is malformed, when `channel`, `root`,
    /// `total`, `pages` or `page` is missing, when a page number is 0, when
    /// it lists more than [`POSTS_PER_PAGE`] rows, or when it states
    /// another page size (every ordinal here assumes this one).
    pub fn parse(payload: &serde_json::Value) -> Option<Self> {
        let fields: Vec<&str> = payload["fields"]
            .as_array()?
            .iter()
            .map(|f| f.as_str())
            .collect::<Option<_>>()?;
        let at = |name: &str| fields.iter().position(|f| *f == name);
        let (i_id, i_created) = (at("id")?, at("created_at")?);
        let (i_original, i_quote) = (at("original"), at("quote"));
        let per_page = u64::from(POSTS_PER_PAGE);
        if payload["per_page"].as_u64().is_some_and(|n| n != per_page) {
            return None;
        }
        let lower = |v: &serde_json::Value| v.as_str().map(str::to_lowercase);
        let count =
            |v: &serde_json::Value| v.as_u64().map(|n| u32::try_from(n).unwrap_or(u32::MAX));

        let rows = payload["posts"].as_array()?;
        if rows.len() > POSTS_PER_PAGE as usize {
            return None;
        }
        let mut posts = Vec::with_capacity(rows.len());
        for row in rows {
            let row = row.as_array()?;
            let optional = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(lower);
            posts.push(PagePost {
                id: lower(row.get(i_id)?)?,
                created_at: row.get(i_created)?.as_u64()?,
                original: optional(i_original),
                quote: optional(i_quote),
            });
        }
        let edits: Vec<(String, String)> = match payload.get("edits") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(edits) => edits
                .as_array()?
                .iter()
                .map(|pair| Some((lower(pair.get(0)?)?, lower(pair.get(1)?)?)))
                .collect::<Option<_>>()?,
        };

        let root = lower(&payload["root"])?;
        let mut keys: Vec<String> = payload["keys"]
            .as_array()
            .map(|keys| keys.iter().filter_map(lower).collect())
            .unwrap_or_default();
        if !keys.contains(&root) {
            keys.insert(0, root.clone());
        }
        let (pages, page) = (count(&payload["pages"])?, count(&payload["page"])?);
        if pages == 0 || page == 0 {
            return None;
        }
        let last = &payload["last"];
        Some(Self {
            channel: lower(&payload["channel"])?,
            root,
            keys,
            merged: serde_json::from_value(payload["merged"].clone()).unwrap_or_default(),
            as_of: payload["as_of"].as_u64().unwrap_or(0),
            total: count(&payload["total"])?,
            pages,
            page,
            posts,
            edits,
            focus: lower(&payload["focus"]),
            first_unread: count(&payload["first_unread"]),
            last: last[0]
                .as_u64()
                .zip(lower(&last[1]))
                .map(|(created_at, id)| PostKey { created_at, id }),
        })
    }

    /// The row listed under `id`, a stored id or a sealed post's original.
    fn row_of(&self, id: &str) -> Option<&PagePost> {
        self.posts.iter().find(|p| {
            p.id.eq_ignore_ascii_case(id)
                || p.original
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(id))
        })
    }

    /// Whether this page lists the post `id`, by its stored id or, for a
    /// sealed post, its original id.
    pub fn holds(&self, id: &str) -> bool {
        self.row_of(id).is_some()
    }

    /// Whether `id` is one of the ids the topic root is known by.
    fn is_root_key(&self, id: &str) -> bool {
        self.keys
            .iter()
            .chain(self.merged.iter().flat_map(|(ids, _)| ids))
            .any(|k| k.eq_ignore_ascii_case(id))
    }

    /// The filters of the one REQ that fetches this page's body, up to
    /// three:
    ///
    /// 1. by id: the page's posts, the edits the answer lists and the posts
    ///    the page's posts quote;
    /// 2. the deletions, reactions and answering posts and comments that
    ///    name a post on the page other than the root, at most 1,000 in
    ///    all;
    /// 3. on a page that shows the root: the root's own deletions
    ///    and reactions, at most 200.
    ///
    /// Empty when the page lists no post. There is then no REQ to wait for,
    /// and the caller treats the body as settled at once (see
    /// [`page_ready`]). The second filter is left out when the root is the
    /// page's only post.
    ///
    /// The root is never named beside kinds 42 and 1111. Every reply and
    /// every edit in the topic carries an `e` tag naming the root, so that
    /// one value would match the whole topic and fill the filter's limit
    /// with its newest events. The root's edits come by id (the answer
    /// lists them) and its replies are the pages themselves.
    ///
    /// The relay applies a filter's limit to the whole filter, newest
    /// first, not to each `#e` value. The second filter asks for the
    /// relay's maximum of 1,000. What remains: a page whose posts together
    /// have more than 1,000 reactions, deletions and children loses the
    /// oldest of them, and a root with more than 200 reactions and
    /// deletions loses the oldest of those.
    ///
    /// The second filter names each sealed post by its original id as well
    /// as its envelope id: once opened, a sealed post is held (and reacted
    /// to, answered, edited and deleted) under its original id.
    pub fn body_filters(&self) -> Vec<Filter> {
        if self.posts.is_empty() {
            return Vec::new();
        }
        fn unique<'a>(ids: impl Iterator<Item = &'a String>) -> Vec<String> {
            let mut seen = HashSet::new();
            ids.filter(|id| seen.insert(id.as_str())).cloned().collect()
        }
        fn names(p: &PagePost) -> impl Iterator<Item = &String> {
            std::iter::once(&p.id).chain(p.original.as_ref())
        }
        let by_id = unique(
            self.posts
                .iter()
                .map(|p| &p.id)
                .chain(self.edits.iter().map(|(edit, _)| edit))
                .chain(self.posts.iter().filter_map(|p| p.quote.as_ref())),
        );
        let named = unique(
            self.posts
                .iter()
                .flat_map(names)
                .filter(|id| !self.is_root_key(id)),
        );
        let shows_root = self
            .posts
            .iter()
            .flat_map(names)
            .any(|id| self.is_root_key(id));

        let mut filters = vec![Filter {
            ids: Some(by_id),
            ..Filter::default()
        }];
        if !named.is_empty() {
            filters.push(Filter {
                kinds: Some(BODY_TAG_KINDS.to_vec()),
                e_tags: Some(named),
                limit: Some(BODY_TAG_LIMIT),
                ..Filter::default()
            });
        }
        if shows_root {
            filters.push(Filter {
                kinds: Some(ROOT_TAG_KINDS.to_vec()),
                e_tags: Some(unique(
                    self.keys
                        .iter()
                        .chain(self.merged.iter().flat_map(|(ids, _)| ids)),
                )),
                limit: Some(ROOT_TAG_LIMIT),
                ..Filter::default()
            });
        }
        filters
    }

    /// Whether this is the topic's last page, the one live replies join.
    pub fn is_last(&self) -> bool {
        self.page >= self.pages
    }
}

/// Where a topic's page request stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopicPageState {
    /// Asked, not answered yet.
    Pending,
    /// Answered.
    Answered(Arc<TopicPage>),
    /// Refused, timed out, unsupported or malformed; the value is the
    /// reason.
    Failed(String),
}

impl TopicPageState {
    /// The state a request for topic `root` of `channel` settles in from
    /// the relay's reply: an answer for that topic, or a failure (a
    /// refusal, any `CLOSED` reason, a payload that does not parse or
    /// names another channel or topic). A refusal is never an empty page
    /// (ADR-2034).
    ///
    /// `root` may be any id the answer knows the root by, so a topic asked
    /// for by a sealed root's original id accepts an answer naming its
    /// envelope.
    pub fn from_answer(
        channel: &str,
        root: &str,
        reply: Result<serde_json::Value, String>,
    ) -> Self {
        match reply {
            Ok(payload) => TopicPage::parse(&payload)
                .filter(|p| {
                    p.channel.eq_ignore_ascii_case(channel)
                        && p.keys.iter().any(|k| k.eq_ignore_ascii_case(root))
                })
                .map(|p| Self::Answered(Arc::new(p)))
                .unwrap_or_else(|| Self::Failed("malformed answer".into())),
            Err(reason) => Self::Failed(reason),
        }
    }

    /// Answered or failed: nothing more is coming for this request.
    pub fn settled(&self) -> bool {
        !matches!(self, Self::Pending)
    }

    /// The answer, if there is one.
    pub fn page(&self) -> Option<&Arc<TopicPage>> {
        match self {
            Self::Answered(page) => Some(page),
            _ => None,
        }
    }
}

/// Whether `ev` has expired at `now` under NIP-40, as the relay decides:
/// its first `expiration` tag, read as a number, is strictly before `now`.
fn expired(ev: &NostrEvent, now: u64) -> bool {
    ev.tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "expiration")
        .and_then(|t| t[1].parse::<u64>().ok())
        .is_some_and(|until| until < now)
}

/// Whether `ev` is a post of the topic whose root is known by `keys`, in
/// `channel`, at `now` (seconds): the relay's counting rule, client side.
///
/// A post is a kind-42 filed in the channel (its `root`-marked `e` tag,
/// else its first `e` tag) that carries no `edit` marker, has not expired,
/// and either replies to the root (its first `reply`-marked `e` tag is one
/// of `keys`) or is the root itself (its id is one of `keys` and it
/// replies to nothing). A sealed envelope counts by its outer tags, which
/// copy the reply tag. Edits, quotes without a reply tag, replies to
/// another post, comments (kind 1111) and reactions never count.
///
/// Ids are compared exactly, as the relay's SQL `=` does, so both sides
/// count the same events: pass `channel` and `keys` as the relay holds
/// them (lower-case hex, as [`TopicPage`] carries them). A tag naming the
/// root or the channel in another case does not match.
pub fn counts_as_post(ev: &NostrEvent, channel: &str, keys: &[String], now: u64) -> bool {
    if ev.kind != 42 || edit_target_of(ev).is_some() || expired(ev, now) {
        return false;
    }
    if sealed::channel_of(ev) != Some(channel) {
        return false;
    }
    let is_key = |id: &str| keys.iter().any(|k| k == id);
    match sealed::reply_root_of(ev) {
        Some(parent) => is_key(parent),
        None => is_key(&ev.id),
    }
}

/// What a page does with a post that arrives while it is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivePlacement {
    /// Show it on this page, after the posts the relay listed.
    Append,
    /// It belongs on a later page: count it in the "new replies" marker.
    NewRepliesElsewhere,
    /// It sorts before the topic's final post as this page knows it (a
    /// late-dated or migrated post). Not shown; the next page request
    /// fetches the topic afresh.
    StaleBefore,
    /// Not a new post of this topic: an edit, a child of a post, a
    /// reaction, another topic's post, or a post the page already lists.
    Ignore,
}

/// Where the live event `ev` goes on the shown `page`, which already shows
/// `appended` live posts after its own, at `now` (seconds).
///
/// A new post joins the last page until that page holds
/// [`POSTS_PER_PAGE`]; past that, or on any earlier page, it is a new reply
/// elsewhere. Order is the relay's: a post that sorts before
/// [`TopicPage::last`] is never appended.
///
/// # The caller's part
///
/// This sees the page as the relay answered it and a count, not the tail
/// itself, so two things are the caller's to uphold:
///
/// - **Never pass an event twice.** An event the page lists is recognised
///   and ignored, but one already in the live tail, or already counted as
///   a new reply elsewhere, cannot be told from a new one by `appended`
///   alone. The caller checks its own tail and its seen ids first;
///   otherwise a repeat is appended, or counted, again.
/// - **Keep the tail in the relay's order**, `(created_at, id)` ascending,
///   not in arrival order. [`page_cards`] renders the tail in that order
///   whatever order the ids are given in, so a tail kept otherwise would
///   disagree with what is on screen.
///
/// An [`LivePlacement::Append`] may sort before a post already in the
/// tail (it arrived late but still after [`TopicPage::last`]); it is
/// inserted at its place in that order, not at the end.
pub fn place_live(ev: &NostrEvent, page: &TopicPage, appended: usize, now: u64) -> LivePlacement {
    if !counts_as_post(ev, &page.channel, &page.keys, now)
        && !page
            .merged
            .iter()
            .any(|(ids, _)| counts_as_post(ev, &page.channel, ids, now))
    {
        return LivePlacement::Ignore;
    }
    let id = ev.id.to_lowercase();
    let original = sealed::parse_sealed(&ev.tags).map(|s| s.inner_id);
    let is_root = page.is_root_key(&id);
    if is_root || page.holds(&id) || original.is_some_and(|o| page.holds(&o)) {
        return LivePlacement::Ignore;
    }
    let key = PostKey {
        created_at: ev.created_at,
        id,
    };
    match &page.last {
        Some(last) if key == *last => return LivePlacement::Ignore,
        Some(last) if key < *last => return LivePlacement::StaleBefore,
        _ => {}
    }
    let shown = page.posts.len().saturating_add(appended);
    if page.is_last() && shown < POSTS_PER_PAGE as usize {
        LivePlacement::Append
    } else {
        LivePlacement::NewRepliesElsewhere
    }
}

/// One card of a page, in reading order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageCard {
    /// A readable post.
    Post {
        /// The post, showing its author's latest edit.
        reply: ReplyView,
        /// The posts and comments that answer this post and not the topic
        /// (one level only), oldest first. They are not counted as posts.
        children: Vec<ReplyView>,
    },
    /// A post deleted while the page is shown: a fixed line kept in place
    /// so nothing below it moves.
    Deleted {
        /// The id the post is held under.
        id: String,
    },
    /// A post the reader cannot decrypt.
    Locked {
        /// The id the post is held under.
        id: String,
    },
}

impl PageCard {
    /// The id the card's post is held under: a sealed post's original id
    /// once opened, else its stored id.
    pub fn id(&self) -> &str {
        match self {
            Self::Post { reply, .. } => &reply.id,
            Self::Deleted { id } | Self::Locked { id } => id,
        }
    }
}

/// The cards of `page`, in the relay's page order, followed by the live
/// posts appended since (`live_tail`).
///
/// The tail is rendered in the relay's order, creation time then id,
/// whatever order its ids are given in: two live posts that arrive newest
/// first still read oldest first. A tail id whose event is not held, or
/// that the page already lists, adds nothing.
///
/// `events` is whatever the client holds for the topic; only the page's
/// own posts, the live tail and the posts that answer one of them become
/// cards, so a post from the channel's history window that belongs to
/// another page or topic never appears. The order is the answer's, never a
/// re-sort by creation time: posts made in the same second stay as the
/// relay lists them.
///
/// Ordinary topics render the opening post separately. Merged topics
/// include it in the card list at its position in the relay answer.
///
/// Each post shows its author's latest edit and, when it quotes a readable
/// post other than the root, that post's author and first line. A post
/// named in `deleted` is a [`PageCard::Deleted`]. A post named in `locked`,
/// or a sealed envelope that has not been opened, is a
/// [`PageCard::Locked`]. A row that turns out to be an edit (a sealed edit
/// the relay cannot tell from a post) is folded into its target and has no
/// card, and neither has a row whose event is not held.
///
/// A child is a kind-42 filed in the page's channel, or a comment (kind
/// 1111), that answers a post on the page. A kind-42 filed in another
/// channel is never attached, the rule an edit must also meet: that channel
/// may sit in another zone with other writers. A comment carries no channel
/// tag of its own and belongs with its parent. Deleted and locked children
/// are left out.
///
/// # Quotes of sealed posts
///
/// A sealed post's quote tag is inside its ciphertext, so the relay cannot
/// list the quoted post and the page body does not fetch it. Such a card
/// has a quote block only when the quoted post happens to be held already
/// (it is on this page, for one); otherwise [`ReplyView::quote`] is `None`
/// and the card shows no quote block. Nothing fetches the quoted post
/// later. A renderer must not add the block to a painted card if the post
/// turns up afterwards, as that would move everything below it: the cards
/// a page paints with are the cards it keeps.
///
/// `deleted` and `locked` hold lower-case ids; a sealed post may be named
/// by its envelope or its original id.
pub fn page_cards(
    root: &NostrEvent,
    page: &TopicPage,
    events: &[NostrEvent],
    live_tail: &[String],
    deleted: &HashSet<String>,
    locked: &HashSet<String>,
) -> Vec<PageCard> {
    let mut by_id: HashMap<String, &NostrEvent> = HashMap::with_capacity(events.len());
    for ev in events {
        by_id.entry(ev.id.to_lowercase()).or_insert(ev);
    }
    let is_root = |id: &str| {
        root.id.eq_ignore_ascii_case(id) || page.keys.iter().any(|k| k.eq_ignore_ascii_case(id))
    };

    // The slots a card may fill: (stored id, sealed original), page then tail.
    let mut listed: HashSet<String> = HashSet::new();
    let mut slots: Vec<(String, Option<String>)> = Vec::new();
    for p in &page.posts {
        if listed.insert(p.id.to_lowercase()) {
            let original = p.original.as_ref().map(|o| o.to_lowercase());
            listed.extend(original.clone());
            slots.push((p.id.to_lowercase(), original));
        }
    }
    // The tail in the relay's order, not the order it was given in.
    let mut tail: Vec<PostKey> = Vec::new();
    for id in live_tail {
        let id = id.to_lowercase();
        if let Some(ev) = by_id.get(&id) {
            if listed.insert(id.clone()) {
                tail.push(PostKey {
                    created_at: ev.created_at,
                    id,
                });
            }
        }
    }
    tail.sort();
    slots.extend(tail.into_iter().map(|key| (key.id, None)));

    let unreadable = |ev: &NostrEvent| {
        let id = ev.id.to_lowercase();
        deleted.contains(&id) || locked.contains(&id) || sealed::has_sealed_tag(&ev.tags)
    };
    let view = |ev: &NostrEvent| -> ReplyView {
        let (content, created_at, edited) = latest_version(ev, events);
        let quote = quoted_e_tag(ev)
            .map(|id| id.to_lowercase())
            .filter(|id| !is_root(id))
            .and_then(|id| by_id.get(&id).copied())
            .filter(|target| !unreadable(target))
            .map(|target| QuotedRef {
                pubkey: target.pubkey.clone(),
                snippet: first_line(&latest_version(target, events).0),
            });
        ReplyView {
            id: ev.id.clone(),
            pubkey: ev.pubkey.clone(),
            content,
            created_at,
            edited,
            quote,
            tags: ev.tags.clone(),
        }
    };

    // Depth-1 children: readable posts and comments, not listed themselves,
    // whose parent is a listed post. A kind-42 names its own channel and
    // must be filed in this one; a kind-1111 names only its parent.
    let in_channel = |ev: &NostrEvent| {
        ev.kind == 1111
            || sealed::channel_of(ev).is_some_and(|c| c.eq_ignore_ascii_case(&page.channel))
    };
    let mut children_of: HashMap<String, Vec<&NostrEvent>> = HashMap::new();
    for (id, ev) in &by_id {
        let answers = (ev.kind == 42 || ev.kind == 1111)
            && in_channel(ev)
            && edit_target_of(ev).is_none()
            && !listed.contains(id)
            && !is_root(id)
            && !unreadable(ev);
        if !answers {
            continue;
        }
        if let Some(parent) = parent_of(ev, &page.channel).map(|p| p.to_lowercase()) {
            if listed.contains(&parent) && !page.is_root_key(&parent) {
                children_of.entry(parent).or_default().push(ev);
            }
        }
    }

    let mut cards = Vec::with_capacity(slots.len());
    for (stored, original) in &slots {
        let names = [Some(stored.as_str()), original.as_deref()];
        if names.iter().flatten().any(|id| is_root(id)) {
            if !page.merged.is_empty() {
                cards.push(PageCard::Post {
                    reply: view(root),
                    children: Vec::new(),
                });
            }
            continue;
        }
        let named = |set: &HashSet<String>| names.iter().flatten().any(|id| set.contains(*id));
        // A sealed post is held under its original id once opened.
        let held = names
            .iter()
            .rev()
            .flatten()
            .find_map(|id| by_id.get(*id).copied());
        let id = held.map_or_else(|| stored.clone(), |ev| ev.id.clone());
        if named(deleted) {
            cards.push(PageCard::Deleted { id });
            continue;
        }
        if named(locked) || held.is_some_and(|ev| sealed::has_sealed_tag(&ev.tags)) {
            cards.push(PageCard::Locked { id });
            continue;
        }
        let Some(ev) = held.filter(|ev| edit_target_of(ev).is_none()) else {
            continue;
        };
        let mut children: Vec<&NostrEvent> = names
            .iter()
            .flatten()
            .filter_map(|id| children_of.get(*id))
            .flatten()
            .copied()
            .collect();
        children.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        cards.push(PageCard::Post {
            reply: view(ev),
            children: children.into_iter().map(&view).collect(),
        });
    }
    cards
}

/// Whether `page` may paint: its body REQ has reached its end
/// (`body_settled`), and nothing that belongs to the page is still waiting
/// on a decryption (`undecided`, lower-case ids; a sealed post may be
/// named by its envelope or its original id).
///
/// What belongs to the page: its posts, the edits the answer lists and the
/// posts its posts quote, each by id, whether or not held yet; and any
/// held event in `events` that names one of the page's posts other than
/// the root in an `e` tag (a child, a live edit). Nothing else in `events`
/// counts, so an undecided envelope of another topic, or a reply to this
/// topic that sits on another page, never keeps the page from painting.
/// The root is left out of that second rule because every reply in the
/// topic names it; the root itself counts on whichever page lists it.
///
/// When [`TopicPage::body_filters`] is empty there is no body REQ, and the
/// caller passes `body_settled` as `true` at once.
///
/// A post the relay listed but did not deliver by the end of the body (it
/// was deleted in between) does not hold the page back.
pub fn page_ready(
    page: &TopicPage,
    events: &[NostrEvent],
    undecided: &HashSet<String>,
    body_settled: bool,
) -> bool {
    if !body_settled {
        return false;
    }
    if undecided.is_empty() {
        return true;
    }
    let waiting = |id: &String| undecided.contains(id.as_str());
    let listed = page.posts.iter().any(|p| {
        waiting(&p.id)
            || p.original.as_ref().is_some_and(waiting)
            || p.quote.as_ref().is_some_and(waiting)
    });
    let edits = page.edits.iter().any(|(edit, _)| waiting(edit));
    if listed || edits {
        return false;
    }
    let on_page: HashSet<&str> = page
        .posts
        .iter()
        .flat_map(|p| std::iter::once(p.id.as_str()).chain(p.original.as_deref()))
        .filter(|id| !page.is_root_key(id))
        .collect();
    let names_the_page = |ev: &NostrEvent| {
        ev.tags.iter().any(|t| {
            t.len() >= 2
                && t[0].eq_ignore_ascii_case("e")
                && on_page.contains(t[1].to_lowercase().as_str())
        })
    };
    !events
        .iter()
        .any(|ev| waiting(&ev.id.to_lowercase()) && names_the_page(ev))
}

/// The post a freshly painted page scrolls to, once: the post the relay
/// matched for a `focus` request; else the first unread post on the page;
/// else `None`, and the page opens at its top.
///
/// The first unread post is the relay's [`TopicPage::first_unread`] when
/// that ordinal is on this page, else the first post created after
/// `read_mark`. When that is the page's first post there is nothing read
/// above it, so the result is `None`. A row with no card (a folded edit)
/// gives the next card. A focus on the topic root gives `None`: the root
/// is rendered at the top of page 1, not as a card.
///
/// The value is the card's id ([`PageCard::id`]); [`post_anchor_id`] turns
/// it into the DOM id to scroll to.
pub fn scroll_target(
    page: &TopicPage,
    cards: &[PageCard],
    read_mark: Option<u64>,
) -> Option<String> {
    let card_for = |row: &PagePost| {
        let names = [Some(row.id.as_str()), row.original.as_deref()];
        cards
            .iter()
            .map(PageCard::id)
            .find(|id| names.iter().flatten().any(|n| n.eq_ignore_ascii_case(id)))
            .map(str::to_string)
    };
    if let Some(focus) = &page.focus {
        return page.row_of(focus).and_then(card_for);
    }
    let start = ordinal_range(page.page).start;
    let by_ordinal = page
        .first_unread
        .and_then(|ordinal| ordinal.checked_sub(start))
        .and_then(|index| usize::try_from(index).ok())
        .filter(|index| *index < page.posts.len());
    let by_mark = || read_mark.and_then(|mark| page.posts.iter().position(|p| p.created_at > mark));
    let first_unread = by_ordinal.or_else(by_mark).filter(|index| *index > 0)?;
    page.posts[first_unread..].iter().find_map(card_for)
}

/// Where a page opens for a reader who has read all of it: the newest post
/// on the topic's last page, so a caught-up reader lands where the
/// conversation is (and next to the reply box) instead of at the top.
///
/// `None` unless every condition holds: no `focus` was asked for, the reader
/// has a read mark (a topic never opened still opens at its top), this is
/// the last page, and nothing on it is unread (no [`TopicPage::first_unread`]
/// and no post newer than `read_mark`). `None` too when the page has a
/// single card, which is already in view. Use it only where
/// [`scroll_target`] gave `None`, and not for a page the reader turned to.
pub fn caught_up_target(
    page: &TopicPage,
    cards: &[PageCard],
    read_mark: Option<u64>,
) -> Option<String> {
    let mark = read_mark?;
    if page.focus.is_some() || page.first_unread.is_some() || page.page != page.pages {
        return None;
    }
    if page.posts.iter().any(|p| p.created_at > mark) || cards.len() < 2 {
        return None;
    }
    cards.last().map(|card| card.id().to_string())
}

/// One element of the page navigation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PagerItem {
    /// A link to this page.
    Page(u32),
    /// The page being shown.
    Current(u32),
    /// A run of two or more pages left out.
    Gap,
}

/// The page navigation for `page` of `pages`: the first and last page, the
/// current page and two either side, with a [`PagerItem::Gap`] where two or
/// more pages are left out (`1 … 4 5 [6] 7 8 … 20`). A single missing page
/// is shown rather than replaced by a gap.
///
/// `pages` reads as at least 1 and `page` is brought inside it, so the
/// result always holds exactly one [`PagerItem::Current`].
pub fn pager_items(page: u32, pages: u32) -> Vec<PagerItem> {
    let pages = pages.max(1);
    let page = page.clamp(1, pages);
    let near = page.saturating_sub(PAGER_NEIGHBOURS).max(1)
        ..=page.saturating_add(PAGER_NEIGHBOURS).min(pages);
    let shown = std::iter::once(1).chain(near).chain(std::iter::once(pages));
    let mut items = Vec::new();
    let mut previous = 0u32;
    for number in shown {
        if number <= previous {
            continue;
        }
        match number - previous {
            1 => {}
            2 => items.push(PagerItem::Page(previous + 1)),
            _ => items.push(PagerItem::Gap),
        }
        items.push(if number == page {
            PagerItem::Current(number)
        } else {
            PagerItem::Page(number)
        });
        previous = number;
    }
    items
}

/// DOM id of a rendered post, for deep-link scrolling: `post-<lower-case id>`.
pub fn post_anchor_id(event_id: &str) -> String {
    format!("post-{}", event_id.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CHAN: &str = "chan";
    const ROOT: &str = "root";

    fn ev(
        id: &str,
        pubkey: &str,
        created_at: u64,
        kind: u64,
        content: &str,
        tags: &[&[&str]],
    ) -> NostrEvent {
        NostrEvent {
            id: id.to_string(),
            pubkey: pubkey.to_string(),
            created_at,
            kind,
            tags: tags
                .iter()
                .map(|t| t.iter().map(|s| s.to_string()).collect())
                .collect(),
            content: content.to_string(),
            sig: String::new(),
        }
    }

    /// A plain reply to the topic root, as the forum publishes it.
    fn reply(id: &str, pubkey: &str, created_at: u64, content: &str) -> NostrEvent {
        ev(
            id,
            pubkey,
            created_at,
            42,
            content,
            &[&["e", CHAN, "", "root"], &["e", ROOT, "", "reply"]],
        )
    }

    fn row(id: &str, created_at: u64) -> PagePost {
        PagePost {
            id: id.to_string(),
            created_at,
            original: None,
            quote: None,
        }
    }

    fn sealed_row(id: &str, created_at: u64, original: &str) -> PagePost {
        PagePost {
            original: Some(original.to_string()),
            ..row(id, created_at)
        }
    }

    fn topic_page(posts: Vec<PagePost>, page: u32, pages: u32) -> TopicPage {
        let last = posts.last().map(|p| PostKey {
            created_at: p.created_at,
            id: p.id.clone(),
        });
        TopicPage {
            channel: CHAN.to_string(),
            root: ROOT.to_string(),
            keys: vec![ROOT.to_string()],
            merged: Vec::new(),
            as_of: 1_000,
            total: (pages - 1) * POSTS_PER_PAGE + posts.len() as u32,
            pages,
            page,
            posts,
            edits: Vec::new(),
            focus: None,
            first_unread: None,
            last,
        }
    }

    fn ids(set: &[&str]) -> HashSet<String> {
        set.iter().map(|s| s.to_string()).collect()
    }

    fn answer() -> serde_json::Value {
        json!({
            "channel": "chan", "root": "root", "keys": ["root", "rootenv"],
            "as_of": 1_764_400_123u64, "per_page": 25, "total": 312, "pages": 13, "page": 4,
            "fields": ["id", "created_at", "original", "quote"],
            "posts": [["p75", 1_764_300_000u64, null, null], ["ENV", 1_764_300_050u64, "INNER", "q1"]],
            "edits": [["ed1", "p75"]],
            "focus": "ENV",
            "first_unread": 76,
            "last": [1_764_399_000u64, "zz"]
        })
    }

    #[test]
    fn page_count_rounds_up_and_is_never_zero() {
        for (total, pages) in [
            (0, 1),
            (1, 1),
            (25, 1),
            (26, 2),
            (50, 2),
            (51, 3),
            (5_001, 201),
        ] {
            assert_eq!(page_count(total), pages, "total {total}");
        }
        assert_eq!(page_count(u32::MAX), u32::MAX / 25 + 1);
    }

    #[test]
    fn ordinals_and_ranges_round_trip() {
        assert_eq!(ordinal_range(1), 0..25);
        assert_eq!(ordinal_range(2), 25..50);
        assert_eq!(ordinal_range(0), 0..25, "page 0 reads as page 1");
        // Every ordinal a topic can have (a topic of u32::MAX posts ends at
        // ordinal u32::MAX - 1) is inside the range of the page it is on.
        let near_the_end = (u32::MAX - 60)..u32::MAX;
        for ordinal in (0..200).chain(near_the_end) {
            let page = page_of_ordinal(ordinal);
            let range = ordinal_range(page);
            assert!(range.contains(&ordinal), "ordinal {ordinal} page {page}");
        }
        for page in [1, 2, 8, 171_798_691] {
            assert_eq!(ordinal_range(page).len(), 25, "page {page}");
        }
        assert_eq!(page_of_ordinal(0), 1, "the root is on page 1");
        assert_eq!(page_of_ordinal(24), 1);
        assert_eq!(page_of_ordinal(25), 2);
        // The last post of a topic is on its last page, at any size.
        for total in [1, 25, 26, 5_001, u32::MAX - 20, u32::MAX] {
            assert_eq!(
                page_of_ordinal(total - 1),
                page_count(total),
                "total {total}"
            );
        }
        // The last page u32 can count is cut short at u32::MAX, and a page
        // past it holds nothing.
        let last = page_count(u32::MAX);
        assert_eq!(last, 171_798_692);
        assert_eq!(ordinal_range(last), 4_294_967_275..u32::MAX);
        assert_eq!(ordinal_range(last + 1), u32::MAX..u32::MAX);
        assert_eq!(ordinal_range(u32::MAX), u32::MAX..u32::MAX);
        assert!(ordinal_range(u32::MAX).is_empty());
    }

    #[test]
    fn clamp_page_keeps_a_page_inside_the_topic() {
        assert_eq!(clamp_page(0, 100), 1);
        assert_eq!(clamp_page(3, 100), 3);
        assert_eq!(clamp_page(9, 100), 4);
        assert_eq!(clamp_page(5, 0), 1);
        assert_eq!(clamp_page(2, 26), 2);
    }

    #[test]
    fn selector_prefers_focus_then_page_then_read_mark_then_last() {
        assert_eq!(
            selector_for(Some("ABC"), Some(3), Some(9)),
            PageSelector::Focus("abc".into())
        );
        assert_eq!(
            selector_for(Some("  "), Some(3), Some(9)),
            PageSelector::Number(3),
            "a blank focus is no focus"
        );
        assert_eq!(
            selector_for(None, Some(3), Some(9)),
            PageSelector::Number(3)
        );
        assert_eq!(selector_for(None, Some(0), None), PageSelector::Number(1));
        assert_eq!(selector_for(None, None, Some(9)), PageSelector::After(9));
        assert_eq!(selector_for(None, None, None), PageSelector::Last);
    }

    #[test]
    fn the_frame_names_the_topic_and_exactly_one_selector() {
        let cases = [
            (PageSelector::Number(3), "page", json!(3)),
            (PageSelector::Last, "at", json!("last")),
            (PageSelector::Focus("f".into()), "focus", json!("f")),
            (
                PageSelector::After(1_764_400_000),
                "after",
                json!(1_764_400_000u64),
            ),
        ];
        for (sel, key, value) in cases {
            let frame: serde_json::Value =
                serde_json::from_str(&topic_page_frame("tp1", "c1", "r1", &sel)).unwrap();
            assert_eq!(frame[0], "TOPIC-PAGE");
            assert_eq!(frame[1], "tp1");
            let body = frame[2].as_object().unwrap();
            assert_eq!(
                body.len(),
                5,
                "{sel:?}: channel, root, grouping, ordering and one selector"
            );
            assert_eq!(body["groups"], true);
            assert_eq!(body["chronological"], true);
            assert_eq!(body["channel"], "c1");
            assert_eq!(body["root"], "r1");
            assert_eq!(body[key], value, "{sel:?}");
            assert_eq!(frame.as_array().unwrap().len(), 3);
        }
    }

    #[test]
    fn advertised_needs_the_verb_and_a_known_version() {
        let doc = |v: serde_json::Value| json!({ "nostr_bbs": { "topic_page": v } });
        assert!(advertised(&doc(json!({
            "verb": "TOPIC-PAGE", "version": 1, "per_page": 25, "walk_cap": 30000, "memo_secs": 30
        }))));
        assert!(advertised(&doc(
            json!({"verb": "TOPIC-PAGE", "version": 2})
        )));
        assert!(!advertised(&doc(json!({"verb": "TOPIC-PAGE"}))));
        assert!(!advertised(&doc(
            json!({"verb": "SECTION-STATS", "version": 1})
        )));
        assert!(
            !advertised(
                &json!({ "nostr_bbs": { "section_stats": {"verb": "SECTION-STATS", "version": 1} } })
            ),
            "a relay with section stats only"
        );
    }

    #[test]
    fn parse_reads_the_answer_and_lower_cases_ids() {
        let p = TopicPage::parse(&answer()).unwrap();
        assert_eq!((p.channel.as_str(), p.root.as_str()), ("chan", "root"));
        assert_eq!(p.keys, ["root", "rootenv"]);
        assert_eq!(
            (p.as_of, p.total, p.pages, p.page),
            (1_764_400_123, 312, 13, 4)
        );
        assert_eq!(
            p.posts,
            vec![
                row("p75", 1_764_300_000),
                PagePost {
                    id: "env".into(),
                    created_at: 1_764_300_050,
                    original: Some("inner".into()),
                    quote: Some("q1".into()),
                }
            ]
        );
        assert_eq!(p.edits, vec![("ed1".to_string(), "p75".to_string())]);
        assert_eq!(p.focus.as_deref(), Some("env"));
        assert_eq!(p.first_unread, Some(76));
        assert_eq!(
            p.last,
            Some(PostKey {
                created_at: 1_764_399_000,
                id: "zz".into()
            })
        );
    }

    #[test]
    fn parse_reads_by_field_name_and_ignores_what_it_does_not_know() {
        let p = TopicPage::parse(&json!({
            "channel": "chan", "root": "root", "total": 1, "pages": 1, "page": 1,
            "future": {"anything": true},
            "fields": ["extra", "quote", "id", "created_at"],
            "posts": [[9, null, "root", 100, "trailing"]],
        }))
        .unwrap();
        assert_eq!(p.posts, vec![row("root", 100)]);
        assert_eq!(p.keys, ["root"], "the root is always a key");
        assert!(p.edits.is_empty());
        assert_eq!((p.focus, p.first_unread, p.last), (None, None, None));
    }

    #[test]
    fn parse_rejects_what_is_not_an_answer() {
        let without = |key: &str| {
            let mut v = answer();
            v.as_object_mut().unwrap().remove(key);
            v
        };
        let with = |key: &str, value: serde_json::Value| {
            let mut v = answer();
            v[key] = value;
            v
        };
        let too_many: Vec<serde_json::Value> =
            (0..26).map(|i| json!([format!("p{i}"), i])).collect();
        let bad = [
            ("no fields", without("fields")),
            ("no posts", without("posts")),
            ("no total", without("total")),
            ("no channel", without("channel")),
            ("no root", without("root")),
            ("fields without id", with("fields", json!(["created_at"]))),
            (
                "a field that is not a name",
                with("fields", json!(["id", 1])),
            ),
            ("a row that is not a list", with("posts", json!(["p75"]))),
            ("a short row", with("posts", json!([["p75"]]))),
            ("another page size", with("per_page", json!(50))),
            ("page zero", with("page", json!(0))),
            ("more than a page of rows", with("posts", json!(too_many))),
            ("a malformed edit", with("edits", json!([["only-one"]]))),
            ("not an object", json!([1, 2])),
        ];
        for (why, payload) in bad {
            assert_eq!(TopicPage::parse(&payload), None, "{why}");
        }
    }

    #[test]
    fn a_page_holds_a_post_under_either_id() {
        let p = TopicPage::parse(&answer()).unwrap();
        assert!(p.holds("p75") && p.holds("ENV") && p.holds("inner"));
        assert!(!p.holds("ed1") && !p.holds("q1") && !p.holds("root"));
        assert!(!p.is_last());
        assert!(topic_page(vec![row(ROOT, 1)], 1, 1).is_last());
        assert!(topic_page(vec![row("a", 1)], 3, 3).is_last());
    }

    #[test]
    fn the_body_request_asks_for_the_posts_and_what_hangs_off_them() {
        let p = TopicPage::parse(&answer()).unwrap();
        let filters = serde_json::to_value(p.body_filters()).unwrap();
        assert_eq!(
            filters,
            json!([
                { "ids": ["p75", "env", "ed1", "q1"] },
                { "kinds": [5, 7, 42, 1111], "#e": ["p75", "env", "inner"], "limit": 1000 }
            ]),
            "a page without the root: no root filter"
        );
        let mut twice = p.clone();
        twice.edits.push(("ed1".into(), "p75".into()));
        twice.posts[0].quote = Some("env".into());
        assert_eq!(
            serde_json::to_value(twice.body_filters()).unwrap(),
            filters,
            "no id is asked for twice"
        );
        let mut empty = p;
        empty.posts.clear();
        assert!(empty.body_filters().is_empty());
    }

    /// Every reply and edit names the root in an `e` tag, so a filter that
    /// named the root beside the page's posts would be filled by the topic's
    /// newest events and starve page 1.
    #[test]
    fn the_body_request_never_asks_for_everything_naming_the_root() {
        let inner = "ab".repeat(32);
        let mut page = topic_page(
            vec![
                sealed_row("rootenv", 100, ROOT),
                row("a", 200),
                sealed_row("env", 250, &inner),
            ],
            1,
            3,
        );
        page.keys = vec![ROOT.to_string(), "rootenv".to_string()];
        page.edits = vec![("rooted".into(), ROOT.into()), ("ed".into(), "a".into())];
        assert_eq!(
            serde_json::to_value(page.body_filters()).unwrap(),
            json!([
                { "ids": ["rootenv", "a", "env", "rooted", "ed"] },
                { "kinds": [5, 7, 42, 1111], "#e": ["a", "env", inner], "limit": 1000 },
                { "kinds": [5, 7], "#e": ["root", "rootenv"], "limit": 200 }
            ]),
            "the root is named only by a filter that cannot match a reply or an edit"
        );
        // A topic with no reply yet: the root alone.
        let alone = topic_page(vec![row(ROOT, 100)], 1, 1);
        assert_eq!(
            serde_json::to_value(alone.body_filters()).unwrap(),
            json!([
                { "ids": ["root"] },
                { "kinds": [5, 7], "#e": ["root"], "limit": 200 }
            ])
        );
        // No filter of any page names a root key beside kinds 42 or 1111.
        for filters in [page.body_filters(), alone.body_filters()] {
            for filter in filters {
                let names_root = filter
                    .e_tags
                    .iter()
                    .flatten()
                    .any(|id| page.keys.contains(id));
                let matches_posts = filter
                    .kinds
                    .iter()
                    .flatten()
                    .any(|kind| *kind == 42 || *kind == 1111);
                assert!(!(names_root && matches_posts), "{filter:?}");
            }
        }
    }

    #[test]
    fn a_reply_settles_as_an_answer_only_for_its_topic() {
        let ok = TopicPageState::from_answer("chan", "root", Ok(answer()));
        assert_eq!(ok.page().map(|p| p.page), Some(4));
        assert!(ok.settled());
        let alias = TopicPageState::from_answer("CHAN", "RootEnv", Ok(answer()));
        assert!(alias.page().is_some(), "asked by the root's other id");
        let malformed = TopicPageState::Failed("malformed answer".into());
        assert_eq!(
            TopicPageState::from_answer("other", "root", Ok(answer())),
            malformed
        );
        assert_eq!(
            TopicPageState::from_answer("chan", "elsewhere", Ok(answer())),
            malformed
        );
        assert_eq!(
            TopicPageState::from_answer("chan", "root", Ok(json!({"count": 0}))),
            malformed
        );
        let refused = TopicPageState::from_answer(
            "chan",
            "root",
            Err("restricted: topic not readable".into()),
        );
        assert_eq!(
            refused,
            TopicPageState::Failed("restricted: topic not readable".into())
        );
        assert!(refused.settled() && refused.page().is_none());
        assert!(!TopicPageState::Pending.settled());
    }

    #[test]
    fn counts_as_post_follows_the_relay_rule() {
        let keys = vec![ROOT.to_string(), "rootenv".to_string()];
        let inner = "ab".repeat(32);
        let root_tag: &[&str] = &["e", CHAN, "", "root"];
        let to_root: &[&str] = &["e", ROOT, "", "reply"];
        let k = |tags: &[&[&str]]| ev("x", "pk", 500, 42, "text", tags);
        let cases: Vec<(&str, NostrEvent, bool)> = vec![
            ("a reply to the root", k(&[root_tag, to_root]), true),
            (
                "a reply to the root's other key",
                k(&[root_tag, &["e", "rootenv", "", "reply"]]),
                true,
            ),
            // The relay compares ids exactly (SQL `=`), so the client does.
            (
                "a reply naming the root in upper case",
                k(&[root_tag, &["e", "ROOT", "", "reply"]]),
                false,
            ),
            (
                "the channel in upper case",
                k(&[&["e", "CHAN", "", "root"], to_root]),
                false,
            ),
            (
                "the root under an upper-case id",
                ev("ROOT", "pk", 100, 42, "Title", &[root_tag]),
                false,
            ),
            (
                "the reply tag before the channel tag",
                k(&[to_root, root_tag]),
                true,
            ),
            ("an unmarked channel tag", k(&[&["e", CHAN], to_root]), true),
            (
                "a sealed envelope with the copied reply tag",
                k(&[
                    root_tag,
                    &["zk", "zone", "1", "pk"],
                    &["sealed", &inner, "1"],
                    to_root,
                ]),
                true,
            ),
            (
                "an edit",
                k(&[root_tag, to_root, &["e", "a", "", "edit"]]),
                false,
            ),
            (
                "another channel",
                k(&[&["e", "elsewhere", "", "root"], to_root]),
                false,
            ),
            (
                "a quote of the root with no reply tag",
                k(&[root_tag, &["e", ROOT, "", "quote"]]),
                false,
            ),
            (
                "a reply to a post, not the root",
                k(&[root_tag, &["e", "a", "", "reply"]]),
                false,
            ),
            (
                "expired",
                k(&[root_tag, to_root, &["expiration", "999"]]),
                false,
            ),
            (
                "expiring this second",
                k(&[root_tag, to_root, &["expiration", "1000"]]),
                true,
            ),
            (
                "an expiry that is not a number",
                k(&[root_tag, to_root, &["expiration", "soon"]]),
                true,
            ),
            (
                "a NIP-22 comment",
                ev("x", "pk", 500, 1111, "text", &[root_tag, to_root]),
                false,
            ),
            (
                "a reaction",
                ev("x", "pk", 500, 7, "+", &[&["e", ROOT]]),
                false,
            ),
            (
                "the root itself",
                ev(ROOT, "pk", 100, 42, "Title", &[root_tag]),
                true,
            ),
            (
                "another topic's root",
                ev("other", "pk", 100, 42, "Title", &[root_tag]),
                false,
            ),
        ];
        for (why, event, expected) in cases {
            assert_eq!(
                counts_as_post(&event, CHAN, &keys, 1_000),
                expected,
                "{why}"
            );
        }
    }

    #[test]
    fn live_replies_append_until_the_last_page_is_full() {
        let mut posts = vec![row(ROOT, 100)];
        posts.extend((1..23).map(|i| row(&format!("p{i:02}"), 100 + i)));
        assert_eq!(posts.len(), 23);
        let last_page = topic_page(posts.clone(), 1, 1);
        let new = reply("new", "pk", 300, "hello");
        assert_eq!(
            place_live(&new, &last_page, 0, 1_000),
            LivePlacement::Append
        );
        assert_eq!(
            place_live(&new, &last_page, 1, 1_000),
            LivePlacement::Append
        );
        assert_eq!(
            place_live(&new, &last_page, 2, 1_000),
            LivePlacement::NewRepliesElsewhere,
            "the page holds 25"
        );
        // Sorting before the topic's final post: a late-dated insert.
        let early = reply("early", "pk", 110, "late-dated");
        assert_eq!(
            place_live(&early, &last_page, 0, 1_000),
            LivePlacement::StaleBefore
        );
        // The same second as the final post: the id breaks the tie.
        let tie_before = reply("p00", "pk", 122, "tie");
        let tie_after = reply("p99", "pk", 122, "tie");
        assert_eq!(
            place_live(&tie_before, &last_page, 0, 1_000),
            LivePlacement::StaleBefore
        );
        assert_eq!(
            place_live(&tie_after, &last_page, 0, 1_000),
            LivePlacement::Append
        );
        // Off the last page, whatever room this page has.
        let earlier_page = topic_page(posts, 1, 3);
        let mut earlier_page = earlier_page;
        earlier_page.last = Some(PostKey {
            created_at: 250,
            id: "tail".into(),
        });
        assert_eq!(
            place_live(&new, &earlier_page, 0, 1_000),
            LivePlacement::NewRepliesElsewhere
        );
    }

    #[test]
    fn live_events_that_are_not_new_posts_are_ignored() {
        let inner = "ab".repeat(32);
        let page = topic_page(
            vec![
                row(ROOT, 100),
                row("a", 200),
                sealed_row("env", 250, &inner),
            ],
            1,
            1,
        );
        let chan: &[&str] = &["e", CHAN, "", "root"];
        let to_root: &[&str] = &["e", ROOT, "", "reply"];
        let ignored = [
            (
                "an edit",
                ev(
                    "e1",
                    "pk",
                    300,
                    42,
                    "x",
                    &[chan, to_root, &["e", "a", "", "edit"]],
                ),
            ),
            (
                "a child of a post",
                ev("k", "pk", 300, 42, "x", &[chan, &["e", "a", "", "reply"]]),
            ),
            ("a reaction", ev("r", "pk", 300, 7, "+", &[&["e", "a"]])),
            ("a post already on the page", reply("A", "pk", 200, "x")),
            (
                "a restored original already on the page",
                reply(&inner, "pk", 250, "x"),
            ),
            (
                "an envelope whose original is on the page",
                ev(
                    "env2",
                    "pk",
                    250,
                    42,
                    "x",
                    &[chan, &["sealed", &inner, "1"], to_root],
                ),
            ),
            ("the topic's final post again", reply("ENV", "pk", 250, "x")),
            (
                "another topic",
                ev(
                    "o",
                    "pk",
                    300,
                    42,
                    "x",
                    &[chan, &["e", "other", "", "reply"]],
                ),
            ),
            (
                "expired",
                ev(
                    "old",
                    "pk",
                    300,
                    42,
                    "x",
                    &[chan, to_root, &["expiration", "400"]],
                ),
            ),
        ];
        for (why, event) in ignored {
            assert_eq!(
                place_live(&event, &page, 0, 1_000),
                LivePlacement::Ignore,
                "{why}"
            );
        }
    }

    /// One page with every case a card handles.
    struct Fixture {
        root: NostrEvent,
        page: TopicPage,
        events: Vec<NostrEvent>,
        inner: String,
        locked_env: String,
    }

    fn fixture() -> Fixture {
        let inner = "ab".repeat(32);
        let env = "cd".repeat(32);
        let locked_env = "ef".repeat(32);
        let locked_inner = "12".repeat(32);
        let chan: &[&str] = &["e", CHAN, "", "root"];
        let to_root: &[&str] = &["e", ROOT, "", "reply"];
        let root = ev(ROOT, "alice", 100, 42, "Title", &[chan]);
        let page = topic_page(
            vec![
                row(ROOT, 100),
                // The same second: the relay orders by id.
                row("a", 200),
                row("b", 200),
                sealed_row(&env, 250, &inner),
                row("c", 300),
                row("d", 400),
                sealed_row(&locked_env, 450, &locked_inner),
                // A migrated edit the relay could not tell from a post.
                row("sedit", 460),
            ],
            1,
            1,
        );
        let events = vec![
            // Arrival order differs from the relay's page order.
            reply("b", "bob", 200, "first b"),
            reply("a", "ann", 200, "first a\nmore"),
            root.clone(),
            reply(&inner, "carol", 250, "restored"),
            ev(
                "c",
                "cat",
                300,
                42,
                "c v1",
                &[chan, to_root, &["e", "a", "", "quote"]],
            ),
            ev(
                "c2",
                "cat",
                350,
                42,
                "c v2",
                &[chan, to_root, &["e", "c", "", "edit"]],
            ),
            // Someone else's "edit" of c never applies.
            ev(
                "c3",
                "mallory",
                360,
                42,
                "hijacked",
                &[chan, to_root, &["e", "c", "", "edit"]],
            ),
            reply("d", "dan", 400, "to be deleted"),
            ev(
                &locked_env,
                "migrator",
                450,
                42,
                "[locked]",
                &[chan, &["sealed", &locked_inner, "1"], to_root],
            ),
            ev(
                "sedit",
                "bob",
                460,
                42,
                "b fixed",
                &[chan, to_root, &["e", "b", "", "edit"]],
            ),
            // Depth-1 children of a: a marked reply and a NIP-22 comment.
            ev(
                "k",
                "jarvis",
                210,
                42,
                "answer",
                &[chan, &["e", "a", "", "reply"]],
            ),
            ev(
                "k1111",
                "eve",
                205,
                1111,
                "comment",
                // As the forum publishes it: no channel tag of its own.
                &[
                    &["E", ROOT, "", "root"],
                    &["e", "a", "", "reply"],
                    &["K", "42"],
                    &["k", "42"],
                ],
            ),
            // A post filed in another channel that answers a: never a child.
            ev(
                "kx",
                "mallory",
                208,
                42,
                "from elsewhere",
                &[&["e", "elsewhere", "", "root"], &["e", "a", "", "reply"]],
            ),
            ev(
                "kd",
                "eve",
                206,
                42,
                "gone",
                &[chan, &["e", "a", "", "reply"]],
            ),
            // A reaction to a is not a child.
            ev("r", "eve", 207, 7, "+", &[&["e", "a"]]),
            // The channel window: a post of this topic on another page, a
            // post of another topic, and a child of a post not on this page.
            reply("w", "zed", 500, "page 2"),
            ev(
                "x",
                "zed",
                220,
                42,
                "elsewhere",
                &[chan, &["e", "other", "", "reply"]],
            ),
            ev(
                "wk",
                "zed",
                510,
                42,
                "child of w",
                &[chan, &["e", "w", "", "reply"]],
            ),
            reply("l", "lee", 600, "live"),
        ];
        Fixture {
            root,
            page,
            events,
            inner,
            locked_env,
        }
    }

    fn card_ids(cards: &[PageCard]) -> Vec<&str> {
        cards.iter().map(PageCard::id).collect()
    }

    fn post<'a>(cards: &'a [PageCard], id: &str) -> (&'a ReplyView, &'a [ReplyView]) {
        cards
            .iter()
            .find_map(|c| match c {
                PageCard::Post { reply, children } if reply.id == id => {
                    Some((reply, children.as_slice()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no post card {id}"))
    }

    #[test]
    fn merged_root_appears_once_at_its_slot_even_on_a_later_page() {
        let mut f = fixture();
        f.page.merged = vec![(vec![ROOT.into()], None), (vec!["a".into()], Some(200))];
        let mut opener = f.page.posts.remove(0);
        let cards = |page: &TopicPage| {
            page_cards(
                &f.root,
                page,
                &f.events,
                &[],
                &HashSet::new(),
                &HashSet::new(),
            )
        };
        assert!(!cards(&f.page).iter().any(|c| c.id() == ROOT));
        f.page.page = 2;
        opener.created_at = 200;
        f.page.posts.insert(1, opener);
        let shown = cards(&f.page);
        assert_eq!(card_ids(&shown)[..3], ["a", ROOT, "b"]);
        assert_eq!(shown.iter().filter(|c| c.id() == ROOT).count(), 1);
    }

    #[test]
    fn cards_keep_the_relay_order_and_only_the_page() {
        let f = fixture();
        let cards = page_cards(
            &f.root,
            &f.page,
            &f.events,
            &["l".to_string()],
            &ids(&["d", "kd"]),
            &HashSet::new(),
        );
        assert_eq!(
            card_ids(&cards),
            [
                "a",
                "b",
                f.inner.as_str(),
                "c",
                "d",
                f.locked_env.as_str(),
                "l"
            ],
            "relay order, same-second ties included; the root, the folded edit and \
             the channel window are not cards"
        );
        assert_eq!(cards[4], PageCard::Deleted { id: "d".into() });
        assert_eq!(
            cards[5],
            PageCard::Locked {
                id: f.locked_env.clone()
            }
        );
    }

    #[test]
    fn cards_fold_edits_resolve_quotes_and_attach_children() {
        let f = fixture();
        let cards = page_cards(
            &f.root,
            &f.page,
            &f.events,
            &[],
            &ids(&["d", "kd"]),
            &HashSet::new(),
        );
        let (a, a_children) = post(&cards, "a");
        assert_eq!((a.content.as_str(), a.edited), ("first a\nmore", false));
        assert_eq!(
            a_children.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["k1111", "k"],
            "oldest first; the deleted child and the reaction are left out"
        );
        let (b, b_children) = post(&cards, "b");
        assert_eq!((b.content.as_str(), b.edited), ("b fixed", true));
        assert_eq!(b.created_at, 200, "an edit keeps the post's own time");
        assert!(b_children.is_empty());
        let (c, _) = post(&cards, "c");
        assert_eq!(
            (c.content.as_str(), c.edited),
            ("c v2", true),
            "only the author's edit"
        );
        assert_eq!(
            c.quote,
            Some(QuotedRef {
                pubkey: "ann".into(),
                snippet: "first a".into()
            })
        );
        let (restored, _) = post(&cards, &f.inner);
        assert_eq!(restored.pubkey, "carol");
        assert!(!card_ids(&cards).contains(&"l"), "no live tail given");
    }

    #[test]
    fn cards_show_locked_and_deleted_posts_in_place() {
        let f = fixture();
        let cards = page_cards(
            &f.root,
            &f.page,
            &f.events,
            &["l".to_string(), "A".to_string(), "missing".to_string()],
            &ids(&[&f.inner]),
            &ids(&["b", "k"]),
        );
        assert_eq!(
            card_ids(&cards),
            [
                "a",
                "b",
                f.inner.as_str(),
                "c",
                "d",
                f.locked_env.as_str(),
                "l"
            ],
            "a tail id already on the page or not held adds nothing"
        );
        assert_eq!(cards[1], PageCard::Locked { id: "b".into() });
        assert_eq!(
            cards[2],
            PageCard::Deleted {
                id: f.inner.clone()
            },
            "deleted under either id"
        );
        let (_, a_children) = post(&cards, "a");
        assert_eq!(
            a_children.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["k1111", "kd"],
            "a locked child is left out"
        );
        // A quote of a post that cannot be read shows no quote block.
        let cards = page_cards(
            &f.root,
            &f.page,
            &f.events,
            &[],
            &HashSet::new(),
            &ids(&["a"]),
        );
        assert_eq!(post(&cards, "c").0.quote, None);
    }

    #[test]
    fn a_child_filed_in_another_channel_is_not_attached() {
        let f = fixture();
        let cards = page_cards(
            &f.root,
            &f.page,
            &f.events,
            &[],
            &HashSet::new(),
            &HashSet::new(),
        );
        let (_, children) = post(&cards, "a");
        let shown: Vec<&str> = children.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            shown,
            ["k1111", "kd", "k"],
            "a comment has no channel tag and rides with its parent"
        );
        assert!(
            f.events.iter().any(|e| e.id == "kx"),
            "the fixture holds it"
        );
    }

    #[test]
    fn the_live_tail_reads_in_relay_order_whatever_order_it_arrived_in() {
        let f = fixture();
        let mut events = f.events.clone();
        events.push(reply("l0", "lee", 590, "older, arrived last"));
        events.push(reply("lb", "lee", 600, "same second as l, later id"));
        let tail: Vec<String> = ["lb", "l", "never-held", "l0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cards = page_cards(
            &f.root,
            &f.page,
            &events,
            &tail,
            &HashSet::new(),
            &HashSet::new(),
        );
        let shown = card_ids(&cards);
        assert_eq!(
            shown[shown.len() - 3..],
            ["l0", "l", "lb"],
            "oldest first, the id breaking a same-second tie"
        );
        assert_eq!(
            shown[0], "a",
            "the page's own posts keep the answer's order"
        );
    }

    #[test]
    fn a_later_page_has_no_root_row_and_reads_the_same() {
        let f = fixture();
        let page = topic_page(vec![row("w", 500), row("gone", 505)], 2, 2);
        let cards = page_cards(
            &f.root,
            &page,
            &f.events,
            &[],
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(
            card_ids(&cards),
            ["w"],
            "a row the relay did not deliver has no card"
        );
        let (_, children) = post(&cards, "w");
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].id, "wk");
    }

    #[test]
    fn a_page_is_ready_once_its_body_is_in_and_nothing_is_undecided() {
        let inner = "ab".repeat(32);
        let mut page = topic_page(vec![row("a", 200), sealed_row("env", 250, &inner)], 2, 2);
        page.edits.push(("ed".into(), "a".into()));
        page.posts[0].quote = Some("q".into());
        let chan: &[&str] = &["e", CHAN, "", "root"];
        let events = vec![
            reply("a", "ann", 200, "a"),
            reply(&inner, "carol", 250, "restored"),
            ev("ed", "ann", 260, 42, "a2", &[chan, &["e", "a", "", "edit"]]),
            ev(
                "kid",
                "eve",
                270,
                42,
                "child",
                &[chan, &["e", "a", "", "reply"]],
            ),
        ];
        let none = HashSet::new();
        assert!(
            !page_ready(&page, &events, &none, false),
            "the body is not in"
        );
        assert!(page_ready(&page, &events, &none, true));
        for (why, id) in [
            ("a post", "a"),
            ("a sealed post by its envelope", "env"),
            ("a sealed post by its original", inner.as_str()),
            ("an edit", "ed"),
            ("a quoted post", "q"),
            ("a child", "kid"),
        ] {
            assert!(!page_ready(&page, &events, &ids(&[id]), true), "{why}");
        }
        // What the list also holds but this page does not show: another
        // topic's envelope, a reply to this topic on another page, a child
        // of a post on another page. Undecided, none of them holds the page.
        let mut wider = events.clone();
        wider.extend([
            ev(
                "stranger",
                "zed",
                300,
                42,
                "[locked]",
                &[chan, &["e", "other-topic", "", "reply"]],
            ),
            reply("page3", "zed", 900, "[locked]"),
            ev(
                "far-child",
                "zed",
                910,
                42,
                "[locked]",
                &[chan, &["e", "page3", "", "reply"]],
            ),
        ]);
        let elsewhere = ids(&["stranger", "page3", "far-child"]);
        assert!(
            page_ready(&page, &wider, &elsewhere, true),
            "only this page's events hold it back"
        );
        let mut with_kid = elsewhere.clone();
        with_kid.insert("kid".into());
        assert!(
            !page_ready(&page, &wider, &with_kid, true),
            "the same list is still read for the page's own children"
        );
        // Post a was deleted between the answer and the body: it never
        // arrives, and the page is not held for it.
        assert!(wider.remove(0).id == "a");
        assert!(
            page_ready(&page, &wider, &elsewhere, true),
            "a post deleted since the answer does not hold the page"
        );
    }

    #[test]
    fn page_one_is_not_held_by_the_rest_of_the_topic() {
        // On page 1 the root is a row, and every reply in the topic names it.
        let page = topic_page(vec![row(ROOT, 100), row("a", 200)], 1, 3);
        let chan: &[&str] = &["e", CHAN, "", "root"];
        let events = vec![
            ev(ROOT, "alice", 100, 42, "Title", &[chan]),
            reply("a", "ann", 200, "a"),
            reply("page3", "zed", 900, "[locked]"),
        ];
        assert!(page_ready(&page, &events, &ids(&["page3"]), true));
        assert!(!page_ready(&page, &events, &ids(&["a"]), true));
        assert!(!page_ready(&page, &events, &ids(&[ROOT]), true));
    }

    fn post_card(id: &str, created_at: u64) -> PageCard {
        PageCard::Post {
            reply: ReplyView {
                id: id.into(),
                pubkey: "pk".into(),
                content: "text".into(),
                created_at,
                edited: false,
                quote: None,
                tags: Vec::new(),
            },
            children: Vec::new(),
        }
    }

    #[test]
    fn the_scroll_target_is_the_focus_then_the_first_unread_post() {
        let inner = "ab".repeat(32);
        let page = topic_page(
            vec![
                row(ROOT, 100),
                row("a", 200),
                sealed_row("env", 250, &inner),
                row("folded", 300),
                row("c", 350),
                row("d", 400),
            ],
            1,
            1,
        );
        let cards = vec![
            post_card("a", 200),
            post_card(&inner, 250),
            post_card("c", 350),
            PageCard::Deleted { id: "d".into() },
        ];
        let with = |focus: Option<&str>, first_unread: Option<u32>| TopicPage {
            focus: focus.map(str::to_string),
            first_unread,
            ..page.clone()
        };
        // Focus wins over everything, under either id.
        assert_eq!(
            scroll_target(&with(Some("c"), Some(1)), &cards, Some(0)),
            Some("c".into())
        );
        assert_eq!(
            scroll_target(&with(Some("env"), None), &cards, None),
            Some(inner.clone()),
            "the card is listed under the restored original's id"
        );
        assert_eq!(
            scroll_target(&with(Some("d"), None), &cards, None),
            Some("d".into()),
            "a deleted post still has its line"
        );
        assert_eq!(
            scroll_target(&with(Some(ROOT), Some(4)), &cards, Some(250)),
            None,
            "the root is at the top of page 1"
        );
        // The relay's first unread ordinal.
        assert_eq!(
            scroll_target(&with(None, Some(4)), &cards, None),
            Some("c".into())
        );
        assert_eq!(
            scroll_target(&with(None, Some(3)), &cards, None),
            Some("c".into()),
            "a row with no card gives the next card"
        );
        assert_eq!(
            scroll_target(&with(None, Some(0)), &cards, None),
            None,
            "nothing on the page is read: open at its top"
        );
        // No ordinal (a numbered page): the read mark places it.
        assert_eq!(
            scroll_target(&with(None, None), &cards, Some(250)),
            Some("c".into())
        );
        assert_eq!(
            scroll_target(&with(None, Some(90)), &cards, Some(200)),
            Some(inner.clone()),
            "an ordinal on another page is not used"
        );
        assert_eq!(scroll_target(&with(None, None), &cards, Some(50)), None);
        assert_eq!(scroll_target(&with(None, None), &cards, Some(9_999)), None);
        assert_eq!(scroll_target(&with(None, None), &cards, None), None);
        // Page 2: ordinals are counted from the topic's start.
        let second = TopicPage {
            page: 2,
            pages: 2,
            first_unread: Some(26),
            ..page.clone()
        };
        assert_eq!(scroll_target(&second, &cards, None), Some("a".into()));
    }

    #[test]
    fn a_caught_up_reader_lands_on_the_newest_post_of_the_last_page() {
        let page = topic_page(
            vec![row(ROOT, 100), row("a", 200), row("b", 300), row("c", 400)],
            1,
            1,
        );
        let cards = vec![
            post_card("a", 200),
            post_card("b", 300),
            post_card("c", 400),
        ];
        assert_eq!(caught_up_target(&page, &cards, Some(400)), Some("c".into()));
        assert_eq!(
            caught_up_target(&page, &cards, Some(9_999)),
            Some("c".into())
        );
        // Never opened: no read mark, so the page opens at its top.
        assert_eq!(caught_up_target(&page, &cards, None), None);
        // Something unread: the first unread post is the target, not this.
        assert_eq!(caught_up_target(&page, &cards, Some(300)), None);
        let unread = TopicPage {
            first_unread: Some(3),
            ..page.clone()
        };
        assert_eq!(caught_up_target(&unread, &cards, Some(400)), None);
        // A linked post wins.
        let focused = TopicPage {
            focus: Some("a".into()),
            ..page.clone()
        };
        assert_eq!(caught_up_target(&focused, &cards, Some(400)), None);
        // Not the last page: a full page of read posts opens at its top.
        let earlier = TopicPage {
            pages: 2,
            ..page.clone()
        };
        assert_eq!(caught_up_target(&earlier, &cards, Some(400)), None);
        // One card is already in view.
        assert_eq!(caught_up_target(&page, &cards[..1], Some(400)), None);
    }

    #[test]
    fn the_pager_shows_the_ends_and_two_pages_either_side() {
        use PagerItem::{Current, Gap, Page};
        let cases: Vec<(u32, u32, Vec<PagerItem>)> = vec![
            (1, 1, vec![Current(1)]),
            (1, 0, vec![Current(1)]),
            (0, 3, vec![Current(1), Page(2), Page(3)]),
            (2, 2, vec![Page(1), Current(2)]),
            (1, 5, vec![Current(1), Page(2), Page(3), Page(4), Page(5)]),
            (1, 10, vec![Current(1), Page(2), Page(3), Gap, Page(10)]),
            (
                4,
                12,
                vec![
                    Page(1),
                    Page(2),
                    Page(3),
                    Current(4),
                    Page(5),
                    Page(6),
                    Gap,
                    Page(12),
                ],
            ),
            // One page left out is shown, not replaced by a gap.
            (
                5,
                12,
                vec![
                    Page(1),
                    Page(2),
                    Page(3),
                    Page(4),
                    Current(5),
                    Page(6),
                    Page(7),
                    Gap,
                    Page(12),
                ],
            ),
            (
                6,
                12,
                vec![
                    Page(1),
                    Gap,
                    Page(4),
                    Page(5),
                    Current(6),
                    Page(7),
                    Page(8),
                    Gap,
                    Page(12),
                ],
            ),
            (12, 12, vec![Page(1), Gap, Page(10), Page(11), Current(12)]),
            (99, 12, vec![Page(1), Gap, Page(10), Page(11), Current(12)]),
            (
                u32::MAX,
                u32::MAX,
                vec![
                    Page(1),
                    Gap,
                    Page(u32::MAX - 2),
                    Page(u32::MAX - 1),
                    Current(u32::MAX),
                ],
            ),
        ];
        for (page, pages, expected) in cases {
            assert_eq!(pager_items(page, pages), expected, "page {page} of {pages}");
        }
    }

    #[test]
    fn the_anchor_is_the_lower_cased_id_with_a_prefix() {
        assert_eq!(post_anchor_id("ABC"), "post-abc");
    }
}
