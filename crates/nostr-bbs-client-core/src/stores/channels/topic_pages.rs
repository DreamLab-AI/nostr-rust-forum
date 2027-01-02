//! A topic open as one numbered page: the request, the page's events and
//! the live posts that join it.
//!
//! The pure rules are in [`crate::topics::pages`]; this is the reactive
//! half, on [`ChannelStore`]. A view opens a page with
//! [`ChannelStore::open_topic_page`] and then reads it:
//!
//! 1. One `TOPIC-PAGE` frame goes to the relay (after NIP-42 AUTH for a
//!    gated zone), if its NIP-11 document advertises the verb.
//! 2. The answer names the page. Its body is fetched with one REQ
//!    ([`TopicPage::body_filters`]), or taken from the page cache when the
//!    answer lists the very ids cached.
//! 3. When the body ends, its reactions and deletions are folded into the
//!    reaction store, its posts replace the topic's list
//!    ([`topic_key`]) wholesale, and only then does
//!    [`ChannelStore::topic_page_ready`] turn true: the page paints once.
//! 4. While it is shown, posts arriving on the channel subscription are
//!    placed by [`place_live`]: appended on a last page with room, counted
//!    as new replies elsewhere otherwise. A live edit or answer to a post
//!    on the page joins the list; a deleted post becomes a
//!    [`PageCard::Deleted`].
//!
//! The list holds the shown page and nothing else: it is emptied when a
//! page is asked for and filled when its body ends, never windowed, and no
//! event of another page or topic enters it.
//!
//! # Old relays
//!
//! When the relay does not advertise the verb, answers `too-large`, sends
//! its unknown-verb `NOTICE`, or does not answer within
//! [`TOPIC_PAGE_TIMEOUT_MS`], the topic's newest posts are fetched with one
//! REQ (`{"kinds":[42],"#e":[root],"limit":100}`) and the newest
//! [`POSTS_PER_PAGE`] shown as a single page
//! ([`ChannelStore::topic_page_fallback`] tells a view so). Any other
//! refusal (`restricted`, `auth-required`, ...) is a failure the view shows:
//! [`TopicPageState::Failed`].
//!
//! A dropped socket is not an old relay. A request the connection could not
//! send yet, or whose socket went away before the answer, is sent (again)
//! by the connection once a socket is open and, for a gated zone, signed
//! in; its answer clock runs only while it is on the wire. If no socket
//! opens for about a minute, or the connection is closed for good, the
//! page fails (`offline: ...`, `disconnected: ...`) and nothing is left
//! running. A NIP-11 document that could not be fetched says nothing about
//! the relay either: the verb is sent, and the relay's answer decides.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use leptos::prelude::*;
use nostr_bbs_core::NostrEvent;
use nostr_bbs_sealed_original as sealed;

use super::{
    deletion_targets, insert_message, reply_topic, topic_key, ChannelStore, InsertedMessage,
    HISTORY_PAGE, PAGE_TIMEOUT_MS,
};
use crate::relay::{Filter, RelayConnection};
use crate::stores::reactions::ReactionStore;
use crate::topics::jump::parent_of;
use crate::topics::pages::{
    self, counts_as_post, page_cards, page_ready, place_live, LivePlacement, PageCard, PagePost,
    PageSelector, PostKey, TopicPage, TopicPageState, POSTS_PER_PAGE, TOPIC_PAGE_TIMEOUT_MS,
};
use crate::topics::thread::edit_target_of;
use crate::utils::lookup::KeyState;
use crate::zone_crypto::store::ZoneKeyStore;

/// Pages kept in the page cache, across topics.
const PAGE_CACHE_PAGES: usize = 8;

/// How often a refused page body REQ is asked again before the page fails
/// (the relay refuses a REQ when a connection briefly holds too many).
const BODY_RETRIES: u8 = 1;

/// How long to wait before each further try of a `TOPIC-PAGE` request the
/// relay turned away for the moment ([`is_passing`]). Past the last one the
/// refusal is shown.
const VERB_RETRY_MS: [i32; 3] = [700, 1_500, 3_000];

/// Whether a refusal says the relay could not answer just now (busy, a
/// database error, too many messages this second), not that this reader may
/// not have the page.
fn is_passing(reason: &str) -> bool {
    matches!(
        reason.split(':').next().map(str::trim),
        Some("error" | "rate-limited")
    )
}

/// How many answer periods ([`TOPIC_PAGE_TIMEOUT_MS`] each) in a row a
/// request may wait unsent (no open socket, or AUTH unresolved) before the
/// page fails with [`NOT_CONNECTED_REASON`]: about a minute. The relay
/// connection gives up on a stalled sign-in well inside that, so in
/// practice this bounds a socket that never opens.
const HELD_PERIODS_MAX: u32 = 8;

/// The reason a page fails with when its request could not be sent for
/// [`HELD_PERIODS_MAX`] periods.
const NOT_CONNECTED_REASON: &str = "offline: no connection to the relay";

/// Whether to send the verb, given the relay's NIP-11 document or why it
/// could not be fetched. A document decides. Without one nothing is known:
/// the verb is sent, and an old relay's unknown-verb `NOTICE` then leads to
/// the fallback. A failed fetch is not "not advertised".
fn worth_asking(doc: Result<&serde_json::Value, &str>) -> bool {
    doc.map_or(true, pages::advertised)
}

/// Why a topic is shown as its newest posts on a single page, not as
/// numbered pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackReason {
    /// The relay's NIP-11 document does not advertise `TOPIC-PAGE`.
    NotAdvertised,
    /// The relay answered the verb with its unknown-message `NOTICE` (a
    /// stale NIP-11 answer).
    Unsupported,
    /// The relay refused: the topic is larger than it pages (`too-large`).
    TooLarge,
    /// No answer within [`TOPIC_PAGE_TIMEOUT_MS`].
    Timeout,
}

impl FallbackReason {
    /// The fallback a `CLOSED` reason leads to, if it leads to one. Every
    /// other refusal is the reader's answer and is shown.
    fn of_refusal(reason: &str) -> Option<Self> {
        match reason.split(':').next().map(str::trim) {
            Some("too-large") => Some(Self::TooLarge),
            Some("unsupported") => Some(Self::Unsupported),
            _ => None,
        }
    }
}

/// What [`ChannelStore::topic_own_reply`] did with the reader's own post.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnReply {
    /// It is on the shown page (appended at its end, or an edit or answer
    /// folded into a post there), or it is not a post to navigate to.
    /// Nothing was requested; the view scrolls to it.
    OnPage,
    /// It belongs on another page: that page was requested with the post
    /// as its focus, and the topic is pending again.
    Requested,
    /// The topic is not open as a page.
    NotOpen,
}

/// What a view needs to render the open page of a topic: the inputs of
/// [`page_cards`], read in one reactive step
/// ([`ChannelStore::topic_page_view`]).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TopicPageView {
    /// The page: the relay's answer, or one made from the newest posts in
    /// fallback mode (`pages == 1`, and `total` counts only what was
    /// fetched).
    pub page: Arc<TopicPage>,
    /// `Some` when this is the newest-posts fallback: hide the pager and
    /// say that older posts need a newer relay.
    pub fallback: Option<FallbackReason>,
    /// Whether the page's body is in, with its reactions folded. The paint
    /// gate is [`ChannelStore::topic_page_ready_for`], which also waits for
    /// decryption.
    pub body_settled: bool,
    /// Every event held for the page: its posts, their edits, the posts
    /// they quote, the answers to them, and the live posts appended since.
    pub events: Vec<NostrEvent>,
    /// The live posts appended to the page, in the relay's order, each by
    /// the id it is held under.
    pub live_tail: Vec<String>,
    /// Posts of the page deleted while it was shown.
    pub deleted: HashSet<String>,
    /// Held events the reader cannot read for now: zone-encrypted posts
    /// showing a placeholder, and sealed envelopes not opened.
    pub locked: HashSet<String>,
    /// Live posts that belong on a later page.
    pub new_elsewhere: u32,
}

impl TopicPageView {
    /// The page's cards for the topic `root` ([`page_cards`]). The root is
    /// not a card: the view renders it itself above page 1.
    pub fn cards(&self, root: &NostrEvent) -> Vec<PageCard> {
        page_cards(
            root,
            &self.page,
            &self.events,
            &self.live_tail,
            &self.deleted,
            &self.locked,
        )
    }

    /// The locked events that may still open: all of them while the
    /// reader's zone keys are arriving (`keys`), none once that is settled,
    /// stalled or not needed. The `undecided` input of [`page_ready`].
    pub fn undecided(&self, keys: KeyState) -> HashSet<String> {
        match keys {
            KeyState::Pending | KeyState::Progressing { .. } => self.locked.clone(),
            _ => HashSet::new(),
        }
    }

    /// How far a reader who has seen this page has read (seconds): the
    /// creation time of its newest post, the appended live posts included.
    /// Edits and answers do not count, nor does anything on a later page,
    /// so marking a page read never marks the next one. `None` for a page
    /// with no post.
    pub fn read_upto(&self) -> Option<u64> {
        let listed = self.page.posts.iter().map(|p| p.created_at);
        let tail = self.live_tail.iter().filter_map(|id| {
            self.events
                .iter()
                .find(|ev| ev.id == *id)
                .map(|ev| ev.created_at)
        });
        listed.chain(tail).max()
    }
}

/// A live post appended to the shown page.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TailPost {
    /// Where it sorts; the id is the one it arrived under.
    key: PostKey,
    /// A sealed post's original id, which it is held under once opened.
    original: Option<String>,
}

/// The live posts of one open page.
#[derive(Clone, Debug, Default)]
struct Live {
    /// Appended posts, in the relay's order.
    tail: Vec<TailPost>,
    /// Every id (stored and sealed original) of a live post already
    /// appended or counted, so none is placed twice.
    seen: HashSet<String>,
    /// Live posts counted as new replies elsewhere.
    elsewhere: u32,
}

impl Live {
    /// Place the live post `ev` on `page`: append it, count it, or leave
    /// it. `restored_from` is the envelope `ev` was restored from, when it
    /// is an opened sealed original. A post the page lists, or one placed
    /// before under any of its ids, is left alone.
    fn place(
        &mut self,
        page: &TopicPage,
        ev: &NostrEvent,
        now: u64,
        restored_from: Option<String>,
    ) -> LivePlacement {
        let inner = sealed::parse_sealed(&ev.tags).map(|s| s.inner_id);
        let names: Vec<String> = [Some(ev.id.clone()), inner.clone(), restored_from]
            .into_iter()
            .flatten()
            .collect();
        if names
            .iter()
            .any(|n| self.seen.contains(n) || lists(page, n) || is_root_key(page, n))
        {
            return LivePlacement::Ignore;
        }
        let placement = place_live(ev, page, self.tail.len(), now);
        match placement {
            LivePlacement::Append => {
                let post = TailPost {
                    key: PostKey {
                        created_at: ev.created_at,
                        id: ev.id.clone(),
                    },
                    original: inner,
                };
                let at = self.tail.partition_point(|t| t.key < post.key);
                self.tail.insert(at, post);
                self.seen.extend(names);
            }
            LivePlacement::NewRepliesElsewhere => {
                self.elsewhere = self.elsewhere.saturating_add(1);
                self.seen.extend(names);
            }
            LivePlacement::StaleBefore | LivePlacement::Ignore => {}
        }
        placement
    }
}

/// The reactive state of one open topic.
#[derive(Clone, Debug)]
struct OpenPage {
    /// The request this is the state of (see `Request::gen`).
    gen: u64,
    state: TopicPageState,
    fallback: Option<FallbackReason>,
    body_settled: bool,
    live: Live,
    deleted: HashSet<String>,
}

impl OpenPage {
    fn pending(gen: u64) -> Self {
        Self {
            gen,
            state: TopicPageState::Pending,
            fallback: None,
            body_settled: false,
            live: Live::default(),
            deleted: HashSet::new(),
        }
    }

    /// The page, once its body is in.
    fn painted(&self) -> Option<&Arc<TopicPage>> {
        self.state.page().filter(|_| self.body_settled)
    }
}

/// Where the request of one open topic stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for the relay's NIP-11 document, or to ask again after a
    /// passing refusal.
    Info,
    /// `TOPIC-PAGE` sent (or held for AUTH), not answered.
    Verb,
    /// The page is known; its body REQ is out.
    Body,
    /// The newest-posts REQ is out.
    Fallback(FallbackReason),
    /// Settled: shown, or failed.
    Done,
}

/// The request of one open topic. Not reactive: only the relay's callbacks
/// and the timers read it.
struct Request {
    /// Distinguishes this request from every earlier one, so an answer, a
    /// body or a timer of a page the reader has left changes nothing.
    gen: u64,
    phase: Phase,
    relay: RelayConnection,
    channel: String,
    selector: PageSelector,
    wait_auth: bool,
    /// The reaction store, captured where a reactive owner existed.
    reactions: Option<ReactionStore>,
    /// The pending `TOPIC-PAGE` request's id.
    verb: Option<String>,
    /// The body (or fallback) REQ's subscription id.
    body: Option<String>,
    /// How many times the verb was asked again after a passing refusal.
    retried: usize,
}

impl Request {
    /// Take back what this request still has out on the relay.
    fn release(&mut self) {
        if let Some(id) = self.verb.take() {
            self.relay.cancel_topic_page(&id);
        }
        if let Some(id) = self.body.take() {
            self.relay.unsubscribe(&id);
        }
    }
}

/// What a callback needs of a request it has checked is still current.
struct Current {
    relay: RelayConnection,
    channel: String,
    selector: PageSelector,
    wait_auth: bool,
    reactions: Option<ReactionStore>,
}

/// One cached page body.
struct CachedPage {
    channel: String,
    root: String,
    number: u32,
    /// The ids the answer listed: its posts, then its edits.
    ids: Vec<String>,
    /// The body as the relay delivered it, before admission and decryption
    /// (both run again when it is reused).
    raw: Vec<NostrEvent>,
}

/// The ids an answer lists, which a cached body must match exactly.
fn listed_ids(page: &TopicPage) -> Vec<String> {
    page.posts
        .iter()
        .map(|p| p.id.clone())
        .chain(std::iter::once(String::new()))
        .chain(page.edits.iter().map(|(edit, _)| edit.clone()))
        .collect()
}

/// The page cache: the most recently shown page bodies, newest last.
#[derive(Default)]
struct PageCache {
    pages: Vec<CachedPage>,
}

impl PageCache {
    /// The cached body of `page`, if one is held for the same page and the
    /// answer lists the very same ids. A hit becomes the most recent.
    fn take_matching(&mut self, root: &str, page: &TopicPage) -> Option<Vec<NostrEvent>> {
        let at = self
            .pages
            .iter()
            .position(|c| c.channel == page.channel && c.root == root && c.number == page.page)?;
        let cached = self.pages.remove(at);
        if cached.ids != listed_ids(page) {
            // The page changed: the stale body is dropped.
            return None;
        }
        let raw = cached.raw.clone();
        self.pages.push(cached);
        Some(raw)
    }

    fn put(&mut self, root: &str, page: &TopicPage, raw: Vec<NostrEvent>) {
        self.pages
            .retain(|c| !(c.channel == page.channel && c.root == root && c.number == page.page));
        self.pages.push(CachedPage {
            channel: page.channel.clone(),
            root: root.to_string(),
            number: page.page,
            ids: listed_ids(page),
            raw,
        });
        if self.pages.len() > PAGE_CACHE_PAGES {
            let excess = self.pages.len() - PAGE_CACHE_PAGES;
            self.pages.drain(..excess);
        }
    }
}

/// The topics open as numbered pages, as a field of [`ChannelStore`].
#[derive(Clone, Copy)]
pub(super) struct TopicPages {
    /// Lower-case root id (as opened) -> what a view reads. Reactive.
    open: RwSignal<HashMap<String, OpenPage>>,
    /// Lower-case root id -> its request.
    requests: StoredValue<HashMap<String, Request>, LocalStorage>,
    cache: StoredValue<PageCache>,
    last_gen: StoredValue<u64>,
    /// Lower-case root id -> the request whose page has been reported
    /// ready: a page that may paint stays paintable until another is asked
    /// for, whatever arrives afterwards.
    painted: StoredValue<HashMap<String, u64>>,
}

impl TopicPages {
    pub(super) fn new() -> Self {
        Self {
            open: RwSignal::new(HashMap::new()),
            requests: StoredValue::new_local(HashMap::new()),
            cache: StoredValue::new(PageCache::default()),
            last_gen: StoredValue::new(0),
            painted: StoredValue::new(HashMap::new()),
        }
    }

    /// The request of `root` if it is still request `gen` in `phase`.
    fn current(&self, root: &str, gen: u64, phase: Phase) -> Option<Current> {
        self.requests
            .try_with_value(|m| {
                m.get(root)
                    .filter(|r| r.gen == gen && r.phase == phase)
                    .map(|r| Current {
                        relay: r.relay.clone(),
                        channel: r.channel.clone(),
                        selector: r.selector.clone(),
                        wait_auth: r.wait_auth,
                        reactions: r.reactions,
                    })
            })
            .flatten()
    }

    /// Change request `gen` of `root`, if it is still the current one.
    fn with_request<R>(
        &self,
        root: &str,
        gen: u64,
        f: impl FnOnce(&mut Request) -> R,
    ) -> Option<R> {
        self.requests
            .try_update_value(|m| m.get_mut(root).filter(|r| r.gen == gen).map(f))
            .flatten()
    }

    /// Change what views read of `root`.
    fn update_open(&self, root: &str, f: impl FnOnce(&mut OpenPage)) {
        let _ = self.open.try_update(|m| {
            if let Some(entry) = m.get_mut(root) {
                f(entry);
            }
        });
    }
}

/// Whether `page` lists a post under `id`, its stored id or a sealed
/// post's original, compared exactly as the relay does.
fn lists(page: &TopicPage, id: &str) -> bool {
    page.posts
        .iter()
        .any(|p| p.id == id || p.original.as_deref() == Some(id))
}

/// Whether `id` is one of the ids the topic root is known by.
fn is_root_key(page: &TopicPage, id: &str) -> bool {
    page.keys.iter().any(|k| k == id)
}

/// Whether `id` is a post shown on the page: one the relay listed, or a
/// live post appended since.
fn shown(page: &TopicPage, tail: &[TailPost], id: &str) -> bool {
    lists(page, id)
        || tail
            .iter()
            .any(|t| t.key.id == id || t.original.as_deref() == Some(id))
}

/// The page rule: whether `ev`, filed in channel `cid`, belongs in the list
/// of the open `page` with live posts `tail`.
///
/// It must be in the page's channel, and one of: a post shown on the page;
/// an edit of one, or of the root, or one the answer lists; an answer to a
/// post on the page other than the root (a kind-42, or a kind-1111 comment,
/// that is not an edit); or, while the page's body is still arriving
/// (`body`), a post one of the page's posts quotes. Ids are compared
/// exactly, as the relay compares them. A quoted post that turns up after
/// the body is refused: it would add a quote block to a painted card.
fn belongs(page: &TopicPage, tail: &[TailPost], body: bool, cid: &str, ev: &NostrEvent) -> bool {
    if cid != page.channel || !matches!(ev.kind, 42 | 1111) {
        return false;
    }
    let inner = sealed::parse_sealed(&ev.tags).map(|s| s.inner_id);
    if shown(page, tail, &ev.id) || inner.is_some_and(|i| shown(page, tail, &i)) {
        return true;
    }
    if let Some(target) = edit_target_of(ev) {
        return ev.kind == 42
            && (shown(page, tail, &target)
                || is_root_key(page, &target)
                || page.edits.iter().any(|(edit, _)| *edit == ev.id));
    }
    if body
        && page
            .posts
            .iter()
            .any(|p| p.quote.as_deref() == Some(ev.id.as_str()))
    {
        return true;
    }
    parent_of(ev, &page.channel)
        .is_some_and(|parent| shown(page, tail, &parent) && !is_root_key(page, &parent))
}

/// The seconds of this device's clock.
fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

#[cfg(test)]
thread_local! {
    /// The ids whose decrypt state `forget_unheld` dropped, for tests (which
    /// run without a zone-key store to ask).
    static FORGOTTEN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `f` once, `delay_ms` from now.
#[cfg(target_arch = "wasm32")]
fn after_ms(delay_ms: i32, f: impl FnOnce() + 'static) {
    crate::utils::set_timeout_once(f, delay_ms);
}

/// A scheduled call: its delay in milliseconds, and what to run.
#[cfg(not(target_arch = "wasm32"))]
type Timer = (i32, Box<dyn FnOnce()>);

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    /// Native builds have no browser timer: what would be scheduled waits
    /// here, where a test fires it.
    static TIMERS: std::cell::RefCell<Vec<Timer>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `f` once, `delay_ms` from now.
#[cfg(not(target_arch = "wasm32"))]
fn after_ms(delay_ms: i32, f: impl FnOnce() + 'static) {
    TIMERS.with(|t| t.borrow_mut().push((delay_ms, Box::new(f))));
}

impl ChannelStore {
    // -- Opening and closing --------------------------------------------------

    /// Open one page of topic `root` in `channel`: `sel` says which
    /// ([`pages::selector_for`]). Replaces whatever page of the topic was
    /// open: the topic is pending again, its list is emptied, and an answer
    /// or body still on its way for the page the reader has left is
    /// dropped. Call it once per navigation, never from an effect that
    /// re-runs on traffic: every call sends a request.
    ///
    /// With `wait_auth` (a gated zone and a signed-in reader) the request
    /// goes out once the relay has accepted NIP-42 AUTH, and only an
    /// authenticated body counts. `root` is the id the view knows the root
    /// by (a sealed root's original id once opened, else its stored id);
    /// every reading method takes that same id.
    ///
    /// Call it where a reactive owner exists (a component or an effect), so
    /// the reaction store can be found for the page body's reactions.
    pub fn open_topic_page(
        &self,
        relay: &RelayConnection,
        channel: &str,
        root: &str,
        sel: PageSelector,
        wait_auth: bool,
    ) {
        let tp = self.topic_pages;
        let root = root.to_lowercase();
        let channel = channel.to_lowercase();
        let gen = tp
            .last_gen
            .try_update_value(|g| {
                *g += 1;
                *g
            })
            .unwrap_or(0);
        let mut request = Request {
            gen,
            phase: Phase::Info,
            relay: relay.clone(),
            channel,
            selector: sel,
            wait_auth,
            reactions: use_context::<ReactionStore>(),
            verb: None,
            body: None,
            retried: 0,
        };
        let previous = tp
            .requests
            .try_update_value(|m| {
                // A re-open from a relay callback has no owner to find the
                // reaction store in: it keeps the one found before.
                if request.reactions.is_none() {
                    request.reactions = m.get(&root).and_then(|r| r.reactions);
                }
                m.insert(root.clone(), request)
            })
            .flatten();
        if let Some(mut previous) = previous {
            previous.release();
        }
        self.drop_topic_list(&root);
        tp.open.update(|m| {
            m.insert(root.clone(), OpenPage::pending(gen));
        });

        if let Some(doc) = crate::relay::info::cached() {
            self.send_topic_page(&root, gen, pages::advertised(&doc));
            return;
        }
        // The document is still being fetched. A fetch that fails, or is
        // not back in time, says nothing about the relay: the verb is sent
        // and the relay's own answer decides.
        let store = *self;
        {
            let root = root.clone();
            after_ms(TOPIC_PAGE_TIMEOUT_MS, move || {
                store.send_topic_page(&root, gen, true);
            });
        }
        leptos::task::spawn_local(async move {
            let doc = crate::relay::info::nip11().await;
            let ask = worth_asking(doc.as_deref().map_err(String::as_str));
            store.send_topic_page(&root, gen, ask);
        });
    }

    /// Close topic `root`'s page (the view is leaving): its request is
    /// withdrawn, its list is dropped and anything still on its way is
    /// ignored. The page cache keeps the body for a return visit.
    pub fn close_topic_page(&self, root: &str) {
        let tp = self.topic_pages;
        let root = root.to_lowercase();
        let request = tp.requests.try_update_value(|m| m.remove(&root)).flatten();
        if let Some(mut request) = request {
            request.release();
        }
        let _ = tp.painted.try_update_value(|m| m.remove(&root));
        if tp
            .open
            .try_with_untracked(|m| m.contains_key(&root))
            .unwrap_or(false)
        {
            self.drop_topic_list(&root);
            let _ = tp.open.try_update(|m| {
                m.remove(&root);
            });
        }
    }

    /// The reader's own post `own` was accepted by the relay: show it.
    ///
    /// The post enters the store as a live post would (the relay's echo is
    /// then a duplicate and changes nothing). If that puts it on the shown
    /// page of topic `root` (a last page with room, or an edit or answer of
    /// a post there) nothing more happens and the view scrolls to it.
    /// Otherwise the page holding it is requested with the post as its
    /// focus ([`PageSelector::Focus`]): the relay has indexed the post
    /// before it acknowledged it.
    pub fn topic_own_reply(&self, root: &str, own: NostrEvent) -> OwnReply {
        let tp = self.topic_pages;
        let root = root.to_lowercase();
        let Some((relay, channel, wait_auth)) = tp
            .requests
            .try_with_value(|m| {
                m.get(&root)
                    .map(|r| (r.relay.clone(), r.channel.clone(), r.wait_auth))
            })
            .flatten()
        else {
            return OwnReply::NotOpen;
        };
        let own_id = own.id.clone();
        let inner = sealed::parse_sealed(&own.tags).map(|s| s.inner_id);
        let page = tp
            .open
            .with_untracked(|m| m.get(&root).and_then(|e| e.painted().cloned()));
        // Anything but a post of this topic has no page of its own.
        let is_post = page
            .as_ref()
            .is_none_or(|p| counts_as_post(&own, &p.channel, &p.keys, now_secs()));
        if let Some(x) = self.ingest(self.zone_store(), own, &channel) {
            self.apply_page(vec![x]);
        }
        let on_page = tp.open.with_untracked(|m| {
            m.get(&root).is_some_and(|e| {
                e.painted().is_some_and(|p| {
                    [Some(&own_id), inner.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(|id| shown(p, &e.live.tail, id))
                })
            })
        });
        if on_page || !is_post {
            return OwnReply::OnPage;
        }
        self.open_topic_page(
            &relay,
            &channel,
            &root,
            PageSelector::Focus(own_id),
            wait_auth,
        );
        OwnReply::Requested
    }

    // -- Reading (reactive) ---------------------------------------------------

    /// Where topic `root`'s page request stands: pending, answered (the
    /// page is known, its body may still be arriving) or failed (a refusal
    /// the view shows). In fallback mode the answer is a single page made
    /// from the newest posts ([`Self::topic_page_fallback`]). `None` when
    /// the topic is not open as a page. Reactive.
    pub fn topic_page_state(&self, root: &str) -> Option<TopicPageState> {
        let root = root.to_lowercase();
        self.topic_pages
            .open
            .with(|m| m.get(&root).map(|e| e.state.clone()))
    }

    /// Why topic `root` is shown as its newest posts on one page, when it
    /// is: the relay cannot page it. Set as soon as the fallback starts,
    /// while the state is still pending. A view then hides the pager and
    /// says that older posts need a newer relay. Reactive.
    pub fn topic_page_fallback(&self, root: &str) -> Option<FallbackReason> {
        let root = root.to_lowercase();
        self.topic_pages
            .open
            .with(|m| m.get(&root).and_then(|e| e.fallback))
    }

    /// Whether topic `root`'s page may paint, in a zone where nothing is
    /// waiting on a key: [`Self::topic_page_ready_for`] with
    /// [`KeyState::NotNeeded`]. Reactive.
    pub fn topic_page_ready(&self, root: &str) -> bool {
        self.topic_page_ready_for(root, KeyState::NotNeeded)
    }

    /// The paint gate of topic `root`'s page: its body is in, its reactions
    /// and deletions are folded into the reaction store, and, while the
    /// reader's zone keys are still arriving (`keys`, from
    /// [`key_state_memo`](crate::utils::lookup::key_state_memo)), none of
    /// its posts is still locked ([`page_ready`]).
    ///
    /// Once true for a page it stays true until another page is opened:
    /// the store remembers that the page was reported ready, so a locked
    /// answer or edit arriving later, or a change of `keys`, never takes a
    /// painted page away. Reactive.
    pub fn topic_page_ready_for(&self, root: &str, keys: KeyState) -> bool {
        let tp = self.topic_pages;
        let root = root.to_lowercase();
        let Some(gen) = tp.open.with(|m| m.get(&root).map(|e| e.gen)) else {
            return false;
        };
        let painted = |m: &HashMap<String, u64>| m.get(&root) == Some(&gen);
        if tp.painted.try_with_value(painted).unwrap_or(false) {
            return true;
        }
        let ready = self.topic_page_view(&root).is_some_and(|view| {
            let undecided = view.undecided(keys);
            page_ready(&view.page, &view.events, &undecided, view.body_settled)
        });
        if ready {
            let _ = tp.painted.try_update_value(|m| m.insert(root, gen));
        }
        ready
    }

    /// Everything a view renders topic `root`'s open page from, once the
    /// page is known (answered, or made by the fallback). Before the body
    /// is in ([`TopicPageView::body_settled`]) it holds no events. `None`
    /// while pending, when failed, or when the topic is not open. Reactive.
    pub fn topic_page_view(&self, root: &str) -> Option<TopicPageView> {
        let root = root.to_lowercase();
        let entry = self
            .topic_pages
            .open
            .with(|m| m.get(&root).filter(|e| e.state.page().is_some()).cloned())?;
        let page = entry.state.page()?.clone();
        let events = self
            .channel_messages
            .with(|m| m.get(&topic_key(&root)).cloned().unwrap_or_default());
        let held: HashSet<&str> = events.iter().map(|ev| ev.id.as_str()).collect();
        // A sealed post that opened since it was appended is held under its
        // original id.
        let live_tail = entry
            .live
            .tail
            .iter()
            .map(|t| match &t.original {
                Some(original) if !held.contains(t.key.id.as_str()) => original.clone(),
                _ => t.key.id.clone(),
            })
            .collect();
        let locked = events
            .iter()
            .filter(|ev| is_locked(ev))
            .map(|ev| ev.id.to_lowercase())
            .collect();
        Some(TopicPageView {
            page,
            fallback: entry.fallback,
            body_settled: entry.body_settled,
            events,
            live_tail,
            deleted: entry.deleted,
            locked,
            new_elsewhere: entry.live.elsewhere,
        })
    }

    /// The live posts appended to topic `root`'s shown page, in the relay's
    /// order ([`TopicPageView::live_tail`]). Reactive.
    pub fn topic_live_tail(&self, root: &str) -> Vec<String> {
        self.topic_page_view(root)
            .map(|view| view.live_tail)
            .unwrap_or_default()
    }

    /// How many live posts of topic `root` belong on a later page than the
    /// one shown (the "N new replies" marker). Reactive.
    pub fn topic_new_elsewhere(&self, root: &str) -> u32 {
        let root = root.to_lowercase();
        self.topic_pages
            .open
            .with(|m| m.get(&root).map_or(0, |e| e.live.elsewhere))
    }

    // -- The request ----------------------------------------------------------

    /// Send request `gen`'s `TOPIC-PAGE` frame, or start the fallback when
    /// the relay does not advertise the verb.
    fn send_topic_page(&self, root: &str, gen: u64, advertised: bool) {
        let tp = self.topic_pages;
        let Some(req) = tp.current(root, gen, Phase::Info) else {
            return;
        };
        if !advertised {
            self.start_fallback(root, gen, FallbackReason::NotAdvertised);
            return;
        }
        let store = *self;
        let on_answer = {
            let root = root.to_string();
            Rc::new(move |reply: Result<serde_json::Value, String>| {
                store.topic_page_answered(&root, gen, reply);
            })
        };
        let id = req
            .relay
            .topic_page(&req.channel, root, &req.selector, req.wait_auth, on_answer);
        tp.with_request(root, gen, |r| {
            r.phase = Phase::Verb;
            r.verb = Some(id.clone());
        });
        self.arm_answer_timeout(root, gen, id, false, 0);
    }

    /// Fail request `gen` over to the fallback if `TOPIC-PAGE` request `id`
    /// has had [`TOPIC_PAGE_TIMEOUT_MS`] on the wire of a live socket
    /// without an answer.
    ///
    /// A frame the connection is holding (no open socket, a reconnect in
    /// progress, or AUTH unresolved) has not been asked, or will be asked
    /// again: the clock restarts, and once the frame has gone out `grace`
    /// gives it one full period. `held_periods` counts the periods spent
    /// held in a row; after [`HELD_PERIODS_MAX`] the page fails as not
    /// connected, since there is no relay to fall back to either.
    fn arm_answer_timeout(&self, root: &str, gen: u64, id: String, grace: bool, held_periods: u32) {
        let store = *self;
        let root = root.to_string();
        after_ms(TOPIC_PAGE_TIMEOUT_MS, move || {
            let Some(req) = store.topic_pages.current(&root, gen, Phase::Verb) else {
                return;
            };
            if req.relay.topic_page_held(&id) {
                if held_periods + 1 >= HELD_PERIODS_MAX {
                    store.fail_topic_page(&root, gen, NOT_CONNECTED_REASON.to_string());
                } else {
                    store.arm_answer_timeout(&root, gen, id, true, held_periods + 1);
                }
            } else if grace {
                store.arm_answer_timeout(&root, gen, id, false, 0);
            } else {
                req.relay.cancel_topic_page(&id);
                store
                    .topic_pages
                    .with_request(&root, gen, |r| r.verb = None);
                store.start_fallback(&root, gen, FallbackReason::Timeout);
            }
        });
    }

    /// The relay's reply to request `gen`: the page, a refusal that leads
    /// to the fallback, or a refusal the view shows.
    fn topic_page_answered(&self, root: &str, gen: u64, reply: Result<serde_json::Value, String>) {
        let tp = self.topic_pages;
        let Some(req) = tp.current(root, gen, Phase::Verb) else {
            return;
        };
        tp.with_request(root, gen, |r| r.verb = None);
        if let Err(reason) = &reply {
            if let Some(why) = FallbackReason::of_refusal(reason) {
                self.start_fallback(root, gen, why);
                return;
            }
            if is_passing(reason) && self.retry_topic_page(root, gen) {
                return;
            }
        }
        let state = TopicPageState::from_answer(&req.channel, root, reply);
        let Some(page) = state.page().cloned() else {
            let reason = match state {
                TopicPageState::Failed(reason) => reason,
                _ => "malformed answer".to_string(),
            };
            self.fail_topic_page(root, gen, reason);
            return;
        };
        tp.with_request(root, gen, |r| r.phase = Phase::Body);
        tp.update_open(root, |e| e.state = TopicPageState::Answered(page.clone()));

        let filters = page.body_filters();
        if filters.is_empty() {
            // No REQ to wait for: the body is settled at once.
            self.settle_page(root, gen, page, Vec::new(), &req);
            return;
        }
        let cached = tp
            .cache
            .try_update_value(|c| c.take_matching(root, &page))
            .flatten();
        match cached {
            Some(raw) => self.settle_page(root, gen, page, raw, &req),
            None => self.request_body(root, gen, filters, BODY_RETRIES),
        }
    }

    /// Ask for request `gen`'s page again after a pause, the topic staying
    /// pending meanwhile. `false` once [`VERB_RETRY_MS`] is used up.
    fn retry_topic_page(&self, root: &str, gen: u64) -> bool {
        let delay = self
            .topic_pages
            .with_request(root, gen, |r| {
                let delay = VERB_RETRY_MS.get(r.retried).copied()?;
                r.retried += 1;
                r.phase = Phase::Info;
                Some(delay)
            })
            .flatten();
        let Some(delay) = delay else {
            return false;
        };
        let store = *self;
        let root = root.to_string();
        after_ms(delay, move || store.send_topic_page(&root, gen, true));
        true
    }

    /// Request `gen` failed with a reason the view shows.
    fn fail_topic_page(&self, root: &str, gen: u64, reason: String) {
        let tp = self.topic_pages;
        if tp
            .with_request(root, gen, |r| {
                r.release();
                r.phase = Phase::Done;
            })
            .is_none()
        {
            return;
        }
        tp.update_open(root, |e| e.state = TopicPageState::Failed(reason));
    }

    /// Fetch the newest posts of the topic instead of a numbered page.
    fn start_fallback(&self, root: &str, gen: u64, why: FallbackReason) {
        let tp = self.topic_pages;
        if tp
            .with_request(root, gen, |r| r.phase = Phase::Fallback(why))
            .is_none()
        {
            return;
        }
        tp.update_open(root, |e| e.fallback = Some(why));
        let filter = Filter {
            kinds: Some(vec![42]),
            e_tags: Some(vec![root.to_string()]),
            limit: Some(HISTORY_PAGE),
            ..Default::default()
        };
        self.request_body(root, gen, vec![filter], BODY_RETRIES);
    }

    /// Send the REQ whose events make up request `gen`'s page (the page
    /// body, or the fallback's newest posts) and settle the page when it
    /// ends. With `wait_auth` only an authenticated end counts: the relay
    /// replays the REQ after AUTH. Refused (`CLOSED`), it is asked again
    /// `retries` times; then, or with no end within [`PAGE_TIMEOUT_MS`],
    /// the page fails.
    fn request_body(&self, root: &str, gen: u64, filters: Vec<Filter>, retries: u8) {
        let tp = self.topic_pages;
        let Some((relay, wait_auth)) =
            tp.with_request(root, gen, |r| (r.relay.clone(), r.wait_auth))
        else {
            return;
        };

        #[derive(Default)]
        struct Buf {
            events: Vec<NostrEvent>,
            ids: HashSet<String>,
            done: bool,
        }
        let buf = Rc::new(std::cell::RefCell::new(Buf::default()));
        let store = *self;

        let on_event = {
            let buf = buf.clone();
            Rc::new(move |ev: NostrEvent| {
                let mut b = buf.borrow_mut();
                if !b.done && b.ids.insert(ev.id.clone()) {
                    b.events.push(ev);
                }
            })
        };
        let on_receipt = {
            let buf = buf.clone();
            let root = root.to_string();
            Rc::new(move |authed: bool| {
                if !authed && wait_auth {
                    return;
                }
                let events = {
                    let mut b = buf.borrow_mut();
                    if b.done {
                        return;
                    }
                    b.done = true;
                    std::mem::take(&mut b.events)
                };
                store.body_ended(&root, gen, events);
            })
        };
        let on_closed = {
            let buf = buf.clone();
            let root = root.to_string();
            let filters = filters.clone();
            Rc::new(move |reason: String| {
                if std::mem::replace(&mut buf.borrow_mut().done, true) {
                    return;
                }
                let Some((sub, relay)) = store
                    .topic_pages
                    .with_request(&root, gen, |r| (r.body.take(), r.relay.clone()))
                else {
                    return;
                };
                if let Some(id) = sub {
                    relay.unsubscribe(&id);
                }
                if retries > 0 {
                    store.request_body(&root, gen, filters.clone(), retries - 1);
                } else {
                    store.fail_topic_page(&root, gen, format!("error: page refused: {reason}"));
                }
            })
        };
        let id = relay.subscribe_with_receipt_or_closed(filters, on_event, on_receipt, on_closed);
        tp.with_request(root, gen, |r| r.body = Some(id));

        let root = root.to_string();
        after_ms(PAGE_TIMEOUT_MS as i32, move || {
            if std::mem::replace(&mut buf.borrow_mut().done, true) {
                return;
            }
            store.fail_topic_page(&root, gen, "timeout".to_string());
        });
    }

    /// Request `gen`'s REQ reached its end with `raw` delivered.
    fn body_ended(&self, root: &str, gen: u64, raw: Vec<NostrEvent>) {
        let tp = self.topic_pages;
        let Some((phase, sub)) = tp.with_request(root, gen, |r| (r.phase, r.body.take())) else {
            return;
        };
        let req = match phase {
            Phase::Body | Phase::Fallback(_) => tp.current(root, gen, phase),
            _ => None,
        };
        let Some(req) = req else {
            return;
        };
        if let Some(id) = sub {
            req.relay.unsubscribe(&id);
        }
        match phase {
            Phase::Fallback(why) => self.settle_fallback(root, gen, why, raw, &req),
            _ => {
                let page = tp
                    .open
                    .with_untracked(|m| m.get(root).and_then(|e| e.state.page().cloned()));
                if let Some(page) = page {
                    tp.cache.update_value(|c| c.put(root, &page, raw.clone()));
                    self.settle_page(root, gen, page, raw, &req);
                }
            }
        }
    }

    // -- Settling a page ------------------------------------------------------

    /// The body of request `gen`'s page is in (`raw`, as delivered): fold
    /// its reactions and deletions, admit its posts by the page rule, and
    /// show the page.
    fn settle_page(
        &self,
        root: &str,
        gen: u64,
        page: Arc<TopicPage>,
        raw: Vec<NostrEvent>,
        req: &Current,
    ) {
        let zone_keys = self.zone_store();
        let key = topic_key(root);
        let (signals, posts): (Vec<NostrEvent>, Vec<NostrEvent>) =
            raw.into_iter().partition(|ev| matches!(ev.kind, 5 | 7));
        // Reactions and deletions first, so the page paints with them and a
        // deleted post is refused below.
        if let Some(reactions) = req.reactions {
            reactions.ingest(&signals);
        }
        for ev in signals.iter().filter(|ev| ev.kind == 5) {
            let targets = deletion_targets(ev);
            if !targets.is_empty() {
                self.apply_deletion(zone_keys, &ev.pubkey.to_lowercase(), &targets);
            }
        }
        let mut list: Vec<NostrEvent> = Vec::new();
        for ev in posts {
            if let Some(ev) = self.admit_page_event(&key, &page.channel, zone_keys, ev) {
                insert_message(&mut list, ev);
            }
        }
        self.show_page(root, gen, page, list, None);
    }

    /// Admit one delivered post or comment to the list `key` of a page in
    /// `channel`: the usual admission and decryption, then the page rule
    /// ([`Self::route_to_list`]). `None`, with its decrypt state dropped,
    /// when it is not to be shown.
    fn admit_page_event(
        &self,
        key: &str,
        channel: &str,
        zone_keys: Option<ZoneKeyStore>,
        ev: NostrEvent,
    ) -> Option<NostrEvent> {
        match ev.kind {
            42 => {
                // Its own channel tag decides, exactly: `ingest` falls back
                // to the asked channel for one it cannot resolve.
                if sealed::channel_of(&ev) != Some(channel) {
                    return None;
                }
                let (cid, ev) = self.ingest(zone_keys, ev, channel)?;
                self.route_to_list(key, cid, ev).map(|(_, ev)| ev)
            }
            // A comment names only its parent; it belongs where that is.
            1111 if self.admits_message(zone_keys, &ev) => self
                .route_to_list(key, channel.to_string(), ev)
                .map(|(_, ev)| ev),
            _ => None,
        }
    }

    /// The fallback's newest posts are in: make a single page of the
    /// newest [`POSTS_PER_PAGE`] and show it.
    fn settle_fallback(
        &self,
        root: &str,
        gen: u64,
        why: FallbackReason,
        raw: Vec<NostrEvent>,
        req: &Current,
    ) {
        let zone_keys = self.zone_store();
        let channel = req.channel.as_str();
        let keys = vec![root.to_string()];
        let now = now_secs();
        let mut held: Vec<NostrEvent> = raw
            .into_iter()
            .filter(|ev| ev.kind == 42 && sealed::channel_of(ev) == Some(channel))
            .filter_map(|ev| self.ingest(zone_keys, ev, channel))
            .filter(|(cid, _)| cid == channel)
            .map(|(_, ev)| ev)
            .collect();
        held.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));

        let is_post = |ev: &NostrEvent| ev.id != root && counts_as_post(ev, channel, &keys, now);
        let counted = held.iter().filter(|ev| is_post(ev)).count();
        let skip = counted.saturating_sub(POSTS_PER_PAGE as usize);
        let rows: Vec<PagePost> = held
            .iter()
            .filter(|ev| is_post(ev))
            .skip(skip)
            .map(|ev| PagePost {
                id: ev.id.clone(),
                created_at: ev.created_at,
                original: sealed::parse_sealed(&ev.tags).map(|s| s.inner_id),
                quote: None,
            })
            .collect();
        let on_page = |id: &str| rows.iter().any(|p| p.id == id);
        let edits: Vec<(String, String)> = held
            .iter()
            .filter_map(|ev| Some((ev.id.clone(), edit_target_of(ev)?)))
            .filter(|(_, target)| on_page(target) || target == root)
            .collect();
        let focus = match &req.selector {
            PageSelector::Focus(id) if on_page(id) => Some(id.clone()),
            _ => None,
        };
        let page = Arc::new(TopicPage {
            channel: channel.to_string(),
            root: root.to_string(),
            keys,
            merged: Vec::new(),
            as_of: now,
            total: u32::try_from(counted.saturating_add(1)).unwrap_or(u32::MAX),
            pages: 1,
            page: 1,
            last: rows.last().map(|p| PostKey {
                created_at: p.created_at,
                id: p.id.clone(),
            }),
            posts: rows,
            edits,
            focus,
            first_unread: None,
        });
        // Only the shown posts and their edits are kept; an older post one
        // of them quotes stays too, so its quote block has its text.
        let quoted: HashSet<String> = held
            .iter()
            .filter(|ev| lists(&page, &ev.id))
            .filter_map(crate::topics::thread::quoted_e_tag)
            .collect();
        let (list, dropped): (Vec<NostrEvent>, Vec<NostrEvent>) =
            held.into_iter().partition(|ev| {
                lists(&page, &ev.id)
                    || page.edits.iter().any(|(edit, _)| *edit == ev.id)
                    || quoted.contains(&ev.id)
            });
        self.forget_unheld(dropped.into_iter().map(|ev| ev.id).collect());
        self.show_page(root, gen, page, list, Some(why));
    }

    /// Replace the topic's list with `list` (the page's events, sorted by
    /// creation time), add what the channel list already holds for the
    /// page (edits and answers, and live posts newer than the answer), and
    /// let the page paint.
    fn show_page(
        &self,
        root: &str,
        gen: u64,
        page: Arc<TopicPage>,
        mut list: Vec<NostrEvent>,
        fallback: Option<FallbackReason>,
    ) {
        let tp = self.topic_pages;
        if tp
            .with_request(root, gen, |r| r.phase = Phase::Done)
            .is_none()
        {
            return;
        }
        let key = topic_key(root);
        let zone_keys = self.zone_store();
        let now = now_secs();
        let mut live = Live::default();
        let held: HashSet<String> = list.iter().map(|ev| ev.id.clone()).collect();
        let adopted: Vec<NostrEvent> = self.channel_messages.with_untracked(|m| {
            let mut candidates: Vec<&NostrEvent> = m
                .get(&page.channel)
                .map(|l| l.iter().filter(|ev| !held.contains(&ev.id)).collect())
                .unwrap_or_default();
            candidates.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
            adopt(&page, &mut live, candidates, now, zone_keys)
        });
        for ev in adopted {
            insert_message(&mut list, ev);
        }

        let inserted: Vec<InsertedMessage> = list
            .iter()
            .map(|ev| InsertedMessage::of(&key, ev))
            .collect();
        let replies: Vec<(String, String, u64)> = list
            .iter()
            .filter_map(|ev| Some((topic_key(&reply_topic(ev)?), ev.id.clone(), ev.created_at)))
            .collect();
        let kept: HashSet<String> = list.iter().map(|ev| ev.id.clone()).collect();
        let mut old: Vec<NostrEvent> = Vec::new();
        self.channel_messages.update(|m| {
            old = m.insert(key, list).unwrap_or_default();
        });
        self.forget_unheld(
            old.into_iter()
                .map(|ev| ev.id)
                .filter(|id| !kept.contains(id))
                .collect(),
        );
        // A reply grows its topic's exact total, however it arrived.
        for (topic, id, created_at) in replies {
            self.note_inserted(&topic, &id, created_at);
        }
        tp.update_open(root, |e| {
            e.state = TopicPageState::Answered(page);
            e.fallback = fallback;
            e.live = live;
            e.deleted.clear();
            e.body_settled = true;
        });
        self.notify_inserted(&inserted);
    }

    /// Empty topic `root`'s list, dropping the decrypt state of what no
    /// other list holds.
    fn drop_topic_list(&self, root: &str) {
        let key = topic_key(root);
        if self
            .channel_messages
            .try_with_untracked(|m| !m.contains_key(&key))
            .unwrap_or(true)
        {
            return;
        }
        let mut gone: Vec<NostrEvent> = Vec::new();
        self.channel_messages.update(|m| {
            gone = m.remove(&key).unwrap_or_default();
        });
        self.forget_unheld(gone.into_iter().map(|ev| ev.id).collect());
    }

    /// Drop the decrypt state of the events `ids` that no list holds any
    /// more (one a channel list still shows must keep it, so that a key
    /// arriving later can open it).
    pub(super) fn forget_unheld(&self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let unheld: Vec<String> = self.channel_messages.with_untracked(|m| {
            let held: HashSet<&str> = m.values().flatten().map(|ev| ev.id.as_str()).collect();
            ids.iter()
                .filter(|id| !held.contains(id.as_str()))
                .cloned()
                .collect()
        });
        #[cfg(test)]
        FORGOTTEN.with(|f| f.borrow_mut().extend(unheld.iter().cloned()));
        if let Some(zone) = self.zone_store() {
            zone.forget(&unheld);
        }
    }

    // -- Hooks called by the channel store --------------------------------------

    /// Whether `key` is the list of a topic open as a numbered page.
    pub(super) fn topic_page_is_open(&self, key: &str) -> bool {
        key.strip_prefix("topic:").is_some_and(|root| {
            self.topic_pages
                .open
                .try_with_untracked(|m| m.contains_key(root))
                .unwrap_or(false)
        })
    }

    /// For the list `key` of a topic open as a numbered page: whether `ev`,
    /// filed in channel `cid`, belongs on the page ([`belongs`]). `None`
    /// when `key` is no such list, and the old rule applies. Nothing is
    /// admitted while the page is not known yet.
    pub(super) fn topic_page_admits(&self, key: &str, cid: &str, ev: &NostrEvent) -> Option<bool> {
        let root = key.strip_prefix("topic:")?;
        self.topic_pages
            .open
            .try_with_untracked(|m| {
                m.get(root).map(|e| {
                    e.state
                        .page()
                        .is_some_and(|page| belongs(page, &e.live.tail, !e.body_settled, cid, ev))
                })
            })
            .flatten()
    }

    /// Messages were inserted into channel lists: each open page of those
    /// channels places the new posts, edits and answers.
    pub(super) fn topic_pages_inserted(&self, batch: &[InsertedMessage]) {
        let tp = self.topic_pages;
        let pages: Vec<(String, Arc<TopicPage>)> = tp
            .open
            .try_with_untracked(|m| {
                m.iter()
                    .filter_map(|(root, e)| Some((root.clone(), e.painted()?.clone())))
                    .filter(|(_, page)| batch.iter().any(|b| b.list == page.channel))
                    .collect()
            })
            .unwrap_or_default();
        for (root, page) in pages {
            let wanted: HashSet<&str> = batch
                .iter()
                .filter(|b| b.list == page.channel)
                .map(|b| b.id.as_str())
                .collect();
            self.place_live_posts(&root, &page, &wanted);
        }
    }

    /// Place the events `ids` of the page's channel list on the open page
    /// of `root`.
    fn place_live_posts(&self, root: &str, page: &Arc<TopicPage>, ids: &HashSet<&str>) {
        let tp = self.topic_pages;
        let key = topic_key(root);
        let Some(mut live) = tp
            .open
            .with_untracked(|m| m.get(root).map(|e| e.live.clone()))
        else {
            return;
        };
        let before = (live.tail.len(), live.elsewhere);
        let zone_keys = self.zone_store();
        let adopted: Vec<NostrEvent> = self.channel_messages.with_untracked(|m| {
            let held: HashSet<&str> = m
                .get(&key)
                .map(|l| l.iter().map(|ev| ev.id.as_str()).collect())
                .unwrap_or_default();
            let mut candidates: Vec<&NostrEvent> = m
                .get(&page.channel)
                .map(|l| {
                    l.iter()
                        .filter(|ev| ids.contains(ev.id.as_str()) && !held.contains(ev.id.as_str()))
                        .collect()
                })
                .unwrap_or_default();
            candidates.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
            adopt(page, &mut live, candidates, now_secs(), zone_keys)
        });
        if !adopted.is_empty() {
            self.channel_messages.update(|m| {
                let list = m.entry(key).or_default();
                for ev in adopted {
                    insert_message(list, ev);
                }
            });
        }
        if before != (live.tail.len(), live.elsewhere) {
            tp.update_open(root, |e| e.live = live);
        }
    }

    /// Before a deletion of `targets` is folded: the `(root, id)` of each
    /// target that is a post shown on an open page and held in its list.
    pub(super) fn topic_pages_holding(&self, targets: &[String]) -> Vec<(String, String)> {
        let tp = self.topic_pages;
        let open: Vec<(String, Arc<TopicPage>, Vec<TailPost>)> = tp
            .open
            .try_with_untracked(|m| {
                m.iter()
                    .filter_map(|(root, e)| {
                        Some((root.clone(), e.painted()?.clone(), e.live.tail.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if open.is_empty() {
            return Vec::new();
        }
        self.channel_messages.with_untracked(|m| {
            let mut out = Vec::new();
            for (root, page, tail) in &open {
                let Some(list) = m.get(&topic_key(root)) else {
                    continue;
                };
                for id in targets {
                    if shown(page, tail, id) && list.iter().any(|ev| ev.id == *id) {
                        out.push((root.clone(), id.clone()));
                    }
                }
            }
            out
        })
    }

    /// After the deletion is folded: each of `held` that left its list is a
    /// post deleted while its page was shown. Its card stays in place as a
    /// "deleted" line until the reader moves on.
    pub(super) fn topic_pages_deleted(&self, held: Vec<(String, String)>) {
        if held.is_empty() {
            return;
        }
        let gone: Vec<(String, String)> = self.channel_messages.with_untracked(|m| {
            held.into_iter()
                .filter(|(root, id)| {
                    m.get(&topic_key(root))
                        .is_none_or(|list| !list.iter().any(|ev| ev.id == *id))
                })
                .collect()
        });
        if gone.is_empty() {
            return;
        }
        let _ = self.topic_pages.open.try_update(|m| {
            for (root, id) in gone {
                if let Some(entry) = m.get_mut(&root) {
                    entry.deleted.insert(id);
                }
            }
        });
    }
}

/// From `candidates` (events of the page's channel list, in the relay's
/// order, none of them in the page's list yet), the ones the open `page`
/// takes: an edit of, or an answer to, a post it shows, and each new post
/// [`Live::place`] appends. A post that belongs elsewhere is counted in
/// `live`; anything else is left.
fn adopt(
    page: &TopicPage,
    live: &mut Live,
    candidates: Vec<&NostrEvent>,
    now: u64,
    zone_keys: Option<ZoneKeyStore>,
) -> Vec<NostrEvent> {
    let mut adopted = Vec::new();
    for ev in candidates {
        // A post the page shows, an edit of one or an answer to one. A
        // quoted post is not taken after the body (see `belongs`).
        if belongs(page, &live.tail, false, &page.channel, ev) {
            adopted.push(ev.clone());
            continue;
        }
        let restored_from = crate::zone_crypto::store::restored_envelope_of(zone_keys, &ev.id);
        if live.place(page, ev, now, restored_from) == LivePlacement::Append {
            adopted.push(ev.clone());
        }
    }
    adopted
}

/// Whether the reader cannot read `ev` for now: a sealed envelope not
/// opened, or a zone-encrypted post showing a placeholder.
pub(crate) fn is_locked(ev: &NostrEvent) -> bool {
    sealed::has_sealed_tag(&ev.tags)
        || (crate::zone_crypto::is_zone_message(ev)
            && (ev.content == crate::zone_crypto::PLACEHOLDER_MISSING_KEY
                || ev.content == crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stores::channels::{CachedData, EvictSide};
    use crate::stores::deletion_sync::DeletionSyncState;
    use serde_json::{json, Value};

    const CHAN: &str = "chan";
    const ROOT: &str = "root";
    const VERB_MS: i32 = TOPIC_PAGE_TIMEOUT_MS;
    const BODY_MS: i32 = PAGE_TIMEOUT_MS as i32;

    /// Run the timers scheduled so far for `delay_ms` (not the ones they
    /// schedule in turn).
    fn fire_timers(delay_ms: i32) {
        let due: Vec<Box<dyn FnOnce()>> = TIMERS.with(|t| {
            let mut all = t.borrow_mut();
            let (due, rest): (Vec<_>, Vec<_>) =
                all.drain(..).partition(|(delay, _)| *delay == delay_ms);
            *all = rest;
            due.into_iter().map(|(_, f)| f).collect()
        });
        for f in due {
            f();
        }
    }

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

    /// A reply to the topic root, as the forum publishes it.
    fn post(id: &str, created_at: u64) -> NostrEvent {
        ev(
            id,
            "author",
            created_at,
            42,
            &format!("text of {id}"),
            &[&["e", CHAN, "", "root"], &["e", ROOT, "", "reply"]],
        )
    }

    fn root_event() -> NostrEvent {
        ev(ROOT, "op", 100, 42, "Title", &[&["e", CHAN, "", "root"]])
    }

    fn edit_of(id: &str, target: &str, created_at: u64) -> NostrEvent {
        ev(
            id,
            "author",
            created_at,
            42,
            &format!("{target} edited"),
            &[
                &["e", CHAN, "", "root"],
                &["e", ROOT, "", "reply"],
                &["e", target, "", "edit"],
            ],
        )
    }

    fn child_of(id: &str, parent: &str, created_at: u64) -> NostrEvent {
        ev(
            id,
            "jarvis",
            created_at,
            42,
            "an answer",
            &[&["e", CHAN, "", "root"], &["e", parent, "", "reply"]],
        )
    }

    /// `(id, created_at)` rows `p{from}..p{to}`, one a second from 200.
    fn rows(from: u32, to: u32) -> Vec<(String, u64)> {
        (from..to)
            .map(|i| (format!("p{i:03}"), 200 + u64::from(i)))
            .collect()
    }

    fn events_of(rows: &[(String, u64)]) -> Vec<NostrEvent> {
        rows.iter()
            .map(|(id, at)| {
                if id == ROOT {
                    root_event()
                } else {
                    post(id, *at)
                }
            })
            .collect()
    }

    /// An answer for `page` of `pages` listing `rows`, the last row being
    /// the topic's final post unless `last` says otherwise.
    fn answer(page: u32, pages: u32, rows: &[(String, u64)], last: Option<(u64, &str)>) -> Value {
        let last = last
            .map(|(at, id)| (at, id.to_string()))
            .or_else(|| rows.last().map(|(id, at)| (*at, id.clone())));
        json!({
            "channel": CHAN, "root": ROOT, "keys": [ROOT],
            "as_of": 1_000, "per_page": 25,
            "total": (pages - 1) * 25 + rows.len() as u32, "pages": pages, "page": page,
            "fields": ["id", "created_at", "original", "quote"],
            "posts": rows.iter().map(|(id, at)| json!([id, at, null, null])).collect::<Vec<_>>(),
            "edits": [],
            "focus": null, "first_unread": null,
            "last": last.map(|(at, id)| json!([at, id])),
        })
    }

    /// Page 1 of a one-page topic: the root and `replies` replies.
    fn first_page(replies: u32) -> Vec<(String, u64)> {
        let mut all = vec![(ROOT.to_string(), 100)];
        all.extend(rows(1, replies + 1));
        all
    }

    struct Rig {
        store: ChannelStore,
        relay: RelayConnection,
        reactions: ReactionStore,
    }

    /// A store, a socketless relay connection and a reaction store, with a
    /// NIP-11 document that advertises `TOPIC-PAGE` or does not.
    fn rig(advertised: bool, test: impl FnOnce(&Rig)) {
        let block = if advertised {
            json!({ "topic_page": { "verb": "TOPIC-PAGE", "version": 1 } })
        } else {
            json!({ "section_stats": { "verb": "SECTION-STATS", "version": 1 } })
        };
        crate::relay::info::set(json!({ "nostr_bbs": block }));
        // Nothing an earlier rig on this thread left behind.
        TIMERS.with(|t| t.borrow_mut().clear());
        FORGOTTEN.with(|f| f.borrow_mut().clear());
        let owner = Owner::new();
        owner.with(|| {
            let reactions = ReactionStore::with_progress(DeletionSyncState::default());
            provide_context(reactions);
            let rig = Rig {
                store: ChannelStore::with_state(
                    CachedData::default(),
                    DeletionSyncState::default(),
                ),
                relay: RelayConnection::for_tests(),
                reactions,
            };
            test(&rig);
        });
    }

    impl Rig {
        fn open(&self, sel: PageSelector) {
            self.store
                .open_topic_page(&self.relay, CHAN, ROOT, sel, false);
        }

        /// Every `TOPIC-PAGE` frame sent so far.
        fn verb_frames(&self) -> Vec<Value> {
            self.relay
                .test_sent()
                .iter()
                .filter_map(|f| serde_json::from_str::<Value>(f).ok())
                .filter(|f| f[0] == "TOPIC-PAGE")
                .collect()
        }

        fn verb_id(&self) -> String {
            let frames = self.verb_frames();
            frames.last().expect("a TOPIC-PAGE frame")[1]
                .as_str()
                .unwrap()
                .to_string()
        }

        /// Answer the latest `TOPIC-PAGE` frame.
        fn answer(&self, payload: Value) {
            self.relay
                .test_feed(&json!(["TOPIC-PAGE", self.verb_id(), payload]));
        }

        fn refuse(&self, reason: &str) {
            self.relay
                .test_feed(&json!(["CLOSED", self.verb_id(), reason]));
        }

        /// The live subscriptions: `(id, filters)`.
        fn subs(&self) -> Vec<(String, Value)> {
            self.relay.test_subscriptions()
        }

        /// Deliver `events` on the latest subscription and end it.
        fn body(&self, events: &[NostrEvent]) {
            let (sub, _) = self.subs().pop().expect("a body REQ");
            for ev in events {
                self.relay.test_deliver(&sub, ev.clone());
            }
            self.relay.test_receipt(&sub, false);
        }

        /// Open, answer and deliver a whole page.
        fn show(&self, sel: PageSelector, payload: Value, events: &[NostrEvent]) {
            self.open(sel);
            self.answer(payload);
            self.body(events);
            assert!(self.store.topic_page_ready(ROOT), "the page paints");
        }

        /// A post arriving on the channel subscription.
        fn live(&self, ev: NostrEvent) {
            self.store.apply_page(vec![(CHAN.to_string(), ev)]);
        }

        /// The ids in the topic's list, in list order.
        fn list(&self) -> Vec<String> {
            self.store
                .channel_messages
                .with_untracked(|m| m.get(&topic_key(ROOT)).cloned().unwrap_or_default())
                .into_iter()
                .map(|ev| ev.id)
                .collect()
        }

        fn view(&self) -> TopicPageView {
            self.store.topic_page_view(ROOT).expect("a page view")
        }

        fn card_ids(&self) -> Vec<String> {
            self.view()
                .cards(&root_event())
                .iter()
                .map(|c| c.id().to_string())
                .collect()
        }

        fn state(&self) -> TopicPageState {
            self.store.topic_page_state(ROOT).expect("an open topic")
        }
    }

    #[test]
    fn one_frame_goes_out_per_open() {
        rig(true, |r| {
            assert_eq!(r.store.topic_page_state(ROOT), None, "not open yet");
            r.open(PageSelector::Number(2));
            assert_eq!(
                r.verb_frames(),
                vec![
                    json!(["TOPIC-PAGE", r.verb_id(), {"channel": CHAN, "root": ROOT, "groups":true, "chronological":true, "page": 2}])
                ]
            );
            assert_eq!(r.state(), TopicPageState::Pending);
            assert!(r.subs().is_empty(), "no REQ before the answer");
            let page = rows(25, 50);
            r.answer(answer(2, 2, &page, None));
            assert_eq!(r.state().page().map(|p| p.page), Some(2));
            assert!(!r.store.topic_page_ready(ROOT), "the body is not in");
            assert_eq!(r.subs().len(), 1, "one body REQ");
            r.body(&events_of(&page));
            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(r.verb_frames().len(), 1, "still one frame");
            assert!(r.subs().is_empty(), "the body REQ is closed");
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
        });
    }

    #[test]
    fn the_body_request_is_what_the_page_asks_for() {
        rig(true, |r| {
            let page = first_page(2);
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &page, None));
            let (_, filters) = r.subs().pop().unwrap();
            let parsed = TopicPage::parse(&answer(1, 1, &page, None)).unwrap();
            assert_eq!(
                filters,
                serde_json::to_value(parsed.body_filters()).unwrap(),
                "the page's own filters, however many"
            );
            assert_eq!(filters.as_array().unwrap().len(), 3);
        });
    }

    #[test]
    fn a_gated_topic_asks_after_auth_and_counts_only_an_authenticated_body() {
        rig(true, |r| {
            r.store
                .open_topic_page(&r.relay, CHAN, ROOT, PageSelector::Last, true);
            assert!(r.verb_frames().is_empty(), "nothing before AUTH");
            // Its clock has not started: a frame not sent cannot time out.
            fire_timers(VERB_MS);
            fire_timers(VERB_MS);
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
            r.relay.test_accept_auth();
            assert_eq!(r.verb_frames().len(), 1, "one frame, after AUTH");
            let page = first_page(1);
            r.answer(answer(1, 1, &page, None));
            let (sub, _) = r.subs().pop().unwrap();
            r.relay.test_deliver(&sub, post("p001", 201));
            r.relay.test_receipt(&sub, false);
            assert!(
                !r.store.topic_page_ready(ROOT),
                "an anonymous end is not the answer"
            );
            r.relay.test_deliver(&sub, root_event());
            r.relay.test_receipt(&sub, true);
            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(r.list(), [ROOT, "p001"]);
        });
    }

    #[test]
    fn a_held_frame_gets_its_full_wait_once_it_is_sent() {
        rig(true, |r| {
            r.store
                .open_topic_page(&r.relay, CHAN, ROOT, PageSelector::Last, true);
            fire_timers(VERB_MS);
            r.relay.test_accept_auth();
            // The timer that was running while it was held fires at once.
            fire_timers(VERB_MS);
            assert_eq!(r.store.topic_page_fallback(ROOT), None, "one more period");
            fire_timers(VERB_MS);
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::Timeout)
            );
        });
    }

    #[test]
    fn a_relay_that_does_not_advertise_the_verb_gets_the_newest_posts() {
        rig(false, |r| {
            r.open(PageSelector::Number(3));
            assert!(r.verb_frames().is_empty(), "the verb is never sent");
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::NotAdvertised)
            );
            assert_eq!(r.state(), TopicPageState::Pending);
            let subs = r.subs();
            assert_eq!(subs.len(), 1);
            assert_eq!(
                subs[0].1,
                json!([{"kinds": [42], "#e": [ROOT], "limit": 100}])
            );

            // 30 replies, an edit of one shown and of one not shown, another
            // topic's reply and a post filed in another channel.
            let mut delivered = events_of(&rows(1, 31));
            delivered.push(edit_of("e-new", "p030", 900));
            delivered.push(edit_of("e-old", "p002", 901));
            delivered.push(child_of("other-topic", "elsewhere", 300));
            delivered.push(ev(
                "other-chan",
                "x",
                950,
                42,
                "x",
                &[&["e", "nahc", "", "root"], &["e", ROOT, "", "reply"]],
            ));
            r.body(&delivered);

            assert!(r.store.topic_page_ready(ROOT));
            let view = r.view();
            assert_eq!(view.fallback, Some(FallbackReason::NotAdvertised));
            assert_eq!((view.page.page, view.page.pages), (1, 1), "a single page");
            let shown: Vec<String> = rows(6, 31).into_iter().map(|(id, _)| id).collect();
            assert_eq!(r.card_ids(), shown, "the newest 25, oldest first");
            assert!(
                r.list().contains(&"e-new".to_string()),
                "its edit is folded"
            );
            for absent in ["e-old", "other-topic", "other-chan", "p005"] {
                assert!(!r.list().contains(&absent.to_string()), "{absent}");
            }
            assert_eq!(
                view.page.edits,
                vec![("e-new".to_string(), "p030".to_string())]
            );
            assert_eq!(view.page.total, 31, "what was fetched, and the root");
        });
    }

    #[test]
    fn too_large_a_timeout_and_the_unknown_verb_notice_lead_to_the_fallback() {
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.refuse("too-large: topic exceeds the paging cap");
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::TooLarge)
            );
            assert_eq!(r.subs().len(), 1, "the newest-posts REQ");
            r.body(&events_of(&rows(1, 3)));
            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(r.card_ids(), ["p001", "p002"]);
        });
        rig(true, |r| {
            r.open(PageSelector::Last);
            let id = r.verb_id();
            fire_timers(VERB_MS);
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::Timeout)
            );
            // The answer, late: the request was withdrawn.
            r.relay.test_feed(&json!([
                "TOPIC-PAGE",
                id,
                answer(1, 1, &first_page(1), None)
            ]));
            assert_eq!(r.state(), TopicPageState::Pending);
            assert_eq!(r.subs().len(), 1, "only the fallback's REQ");
        });
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.relay
                .test_feed(&json!(["NOTICE", "Unknown message type: TOPIC-PAGE"]));
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::Unsupported)
            );
            assert_eq!(r.subs().len(), 1);
        });
    }

    #[test]
    fn a_refusal_is_shown_and_never_becomes_a_page() {
        for reason in [
            "restricted: topic not readable",
            "auth-required: topic pages need an authenticated reader",
        ] {
            rig(true, |r| {
                r.open(PageSelector::Last);
                r.refuse(reason);
                assert_eq!(r.state(), TopicPageState::Failed(reason.to_string()));
                assert_eq!(r.store.topic_page_fallback(ROOT), None, "{reason}");
                assert!(r.subs().is_empty(), "no REQ: {reason}");
                assert!(!r.store.topic_page_ready(ROOT));
                assert!(r.store.topic_page_view(ROOT).is_none());
                // Its timer finds nothing to do.
                fire_timers(VERB_MS);
                assert_eq!(r.state(), TopicPageState::Failed(reason.to_string()));
            });
        }
        // An answer for another topic is malformed, not a page.
        rig(true, |r| {
            r.open(PageSelector::Last);
            let mut other = answer(1, 1, &first_page(1), None);
            other["root"] = json!("elsewhere");
            other["keys"] = json!(["elsewhere"]);
            r.answer(other);
            assert_eq!(r.state(), TopicPageState::Failed("malformed answer".into()));
        });
    }

    #[test]
    fn a_busy_relay_is_asked_again_before_the_reader_is_told() {
        let busy = "error: topic pages unavailable, try again";
        for reason in [busy, "rate-limited: slow down"] {
            rig(true, |r| {
                r.open(PageSelector::Last);
                r.refuse(reason);
                assert_eq!(r.state(), TopicPageState::Pending, "{reason}");
                assert_eq!(r.verb_frames().len(), 1, "not at once");
                fire_timers(VERB_RETRY_MS[0]);
                assert_eq!(r.verb_frames().len(), 2);
                r.answer(answer(1, 1, &first_page(1), None));
                assert_eq!(r.state().page().map(|p| p.page), Some(1));
            });
        }
        // A relay that stays busy: the refusal is shown after the last try.
        rig(true, |r| {
            r.open(PageSelector::Last);
            for delay in VERB_RETRY_MS {
                r.refuse(busy);
                assert_eq!(r.state(), TopicPageState::Pending);
                fire_timers(delay);
            }
            r.refuse(busy);
            assert_eq!(r.state(), TopicPageState::Failed(busy.to_string()));
            assert_eq!(r.verb_frames().len(), 1 + VERB_RETRY_MS.len());
        });
        // The reader left during the pause: nothing more is sent.
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.refuse(busy);
            r.store.close_topic_page(ROOT);
            fire_timers(VERB_RETRY_MS[0]);
            assert_eq!(r.verb_frames().len(), 1);
        });
    }

    #[test]
    fn a_retry_that_outlives_the_client_does_nothing() {
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.refuse("error: topic pages unavailable, try again");
            let sent = r.verb_frames().len();
            Owner::current().expect("the rig's owner").cleanup();
            fire_timers(VERB_RETRY_MS[0]);
            assert_eq!(r.verb_frames().len(), sent);
        });
    }

    #[test]
    fn a_body_that_is_refused_is_asked_again_once_and_then_fails() {
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &first_page(1), None));
            let (first, _) = r.subs().pop().unwrap();
            r.relay
                .test_feed(&json!(["CLOSED", first, "error: too many subscriptions"]));
            let (second, _) = r.subs().pop().expect("asked again");
            assert_ne!(first, second);
            assert_eq!(r.subs().len(), 1);
            r.relay
                .test_feed(&json!(["CLOSED", second, "error: still"]));
            assert_eq!(
                r.state(),
                TopicPageState::Failed("error: page refused: error: still".into())
            );
            assert!(r.subs().is_empty());
        });
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &first_page(1), None));
            fire_timers(BODY_MS);
            assert_eq!(r.state(), TopicPageState::Failed("timeout".into()));
            assert!(r.subs().is_empty(), "the body REQ is closed");
        });
    }

    #[test]
    fn an_answer_for_a_page_the_reader_has_left_is_dropped() {
        rig(true, |r| {
            r.open(PageSelector::Number(1));
            let stale = r.verb_id();
            r.open(PageSelector::Number(2));
            assert_eq!(r.verb_frames().len(), 2);
            r.relay.test_feed(&json!([
                "TOPIC-PAGE",
                stale,
                answer(1, 2, &first_page(24), Some((999, "zz")))
            ]));
            assert_eq!(
                r.state(),
                TopicPageState::Pending,
                "page 1's answer is ignored"
            );
            assert!(r.subs().is_empty());

            // Even one that slipped past the relay's own cancel: it belongs
            // to the first request, not the one now pending.
            let slipped = answer(1, 2, &first_page(24), Some((999, "zz")));
            r.store.topic_page_answered(ROOT, 1, Ok(slipped));
            r.store.body_ended(ROOT, 1, vec![post("p001", 201)]);
            assert_eq!(r.state(), TopicPageState::Pending);
            assert!(r.subs().is_empty() && r.list().is_empty());

            // A body still arriving for the page left behind is dropped too.
            let page2 = rows(25, 30);
            r.answer(answer(2, 2, &page2, None));
            assert_eq!(r.subs().len(), 1, "page 2's body REQ is out");
            r.open(PageSelector::Number(1));
            assert!(r.subs().is_empty(), "the old body REQ is closed");
            // Its end, had it been on its way already: request 2 is not the
            // one now pending.
            r.store.body_ended(ROOT, 2, events_of(&page2));
            assert_eq!(r.state(), TopicPageState::Pending);
            assert!(r.list().is_empty());
            // The old request's timers change nothing either.
            fire_timers(BODY_MS);
            assert_eq!(r.state(), TopicPageState::Pending);
        });
    }

    #[test]
    fn a_request_in_flight_survives_a_reconnect_and_does_not_fall_back() {
        rig(true, |r| {
            r.open(PageSelector::Number(2));
            let id = r.verb_id();
            // The socket drops with the request unanswered, and stays down
            // past the answer timeout.
            r.relay.test_socket_closed();
            fire_timers(VERB_MS);
            fire_timers(VERB_MS);
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                None,
                "a supporting relay that reconnects is not an old relay"
            );
            assert_eq!(r.state(), TopicPageState::Pending);
            assert!(r.subs().is_empty(), "no newest-posts REQ");
            // The next socket: the same request again, once.
            r.relay.test_clear_sent();
            r.relay.test_socket_opened();
            assert_eq!(r.verb_frames().len(), 1, "sent again, once");
            assert_eq!(r.verb_id(), id, "under the same id");
            // It gets a full period from there.
            fire_timers(VERB_MS);
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
            let page = rows(25, 30);
            r.answer(answer(2, 2, &page, None));
            r.body(&events_of(&page));
            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
        });
        // A live socket that never answers is still a genuine timeout.
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.relay.test_socket_closed();
            fire_timers(VERB_MS);
            r.relay.test_socket_opened();
            fire_timers(VERB_MS);
            assert_eq!(r.store.topic_page_fallback(ROOT), None, "one full period");
            fire_timers(VERB_MS);
            assert_eq!(
                r.store.topic_page_fallback(ROOT),
                Some(FallbackReason::Timeout)
            );
        });
    }

    #[test]
    fn a_gated_topic_opened_while_reconnecting_waits_for_the_next_auth() {
        rig(true, |r| {
            r.relay.test_accept_auth();
            r.relay.test_socket_closed();
            r.store
                .open_topic_page(&r.relay, CHAN, ROOT, PageSelector::Last, true);
            assert!(r.verb_frames().is_empty(), "held in the reconnect gap");
            r.relay.test_socket_opened();
            assert!(r.verb_frames().is_empty(), "the new socket is anonymous");
            r.relay.test_accept_auth();
            assert_eq!(r.verb_frames().len(), 1, "one frame, after AUTH");
            let page = first_page(1);
            r.answer(answer(1, 1, &page, None));
            assert_eq!(r.state().page().map(|p| p.page), Some(1), "not refused");
        });
    }

    #[test]
    fn disconnecting_fails_a_page_that_is_still_waiting() {
        rig(true, |r| {
            r.store
                .open_topic_page(&r.relay, CHAN, ROOT, PageSelector::Last, true);
            assert!(r.verb_frames().is_empty(), "held for AUTH");
            r.relay.disconnect();
            assert_eq!(
                r.state(),
                TopicPageState::Failed(crate::relay::DISCONNECTED_REASON.to_string())
            );
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
            // No newest-posts REQ is left to replay on the next socket, and
            // the request's timer finds nothing to do.
            assert!(r.subs().is_empty());
            fire_timers(VERB_MS);
            fire_timers(VERB_MS);
            assert!(r.subs().is_empty());
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
            r.relay.test_socket_opened();
            r.relay.test_accept_auth();
            assert!(r.verb_frames().is_empty(), "never sent");
        });
    }

    #[test]
    fn a_request_that_can_never_be_sent_fails_as_not_connected() {
        rig(true, |r| {
            r.relay.test_socket_closed();
            r.open(PageSelector::Last);
            for period in 1..HELD_PERIODS_MAX {
                fire_timers(VERB_MS);
                assert_eq!(r.state(), TopicPageState::Pending, "period {period}");
            }
            fire_timers(VERB_MS);
            assert_eq!(
                r.state(),
                TopicPageState::Failed(NOT_CONNECTED_REASON.to_string())
            );
            assert_eq!(r.store.topic_page_fallback(ROOT), None);
            assert!(r.subs().is_empty());
            // Withdrawn: a socket that opens later sends nothing for it.
            r.relay.test_socket_opened();
            assert!(r.verb_frames().is_empty());
            // No timer is left running.
            fire_timers(VERB_MS);
            assert!(TIMERS.with(|t| t.borrow().is_empty()));
        });
    }

    #[test]
    fn a_nip11_fetch_that_fails_is_not_a_relay_that_lacks_the_verb() {
        let with = json!({ "nostr_bbs": { "topic_page": { "verb": "TOPIC-PAGE", "version": 1 } } });
        let without = json!({ "nostr_bbs": {} });
        assert!(worth_asking(Ok(&with)));
        assert!(!worth_asking(Ok(&without)), "the document decides");
        assert!(
            worth_asking(Err("NIP-11 fetch failed")),
            "unknown: ask, and let the relay's NOTICE decide"
        );
    }

    #[test]
    fn a_painted_page_stays_ready_whatever_arrives_later() {
        rig(true, |r| {
            let page = first_page(2);
            let keys = KeyState::Progressing { until: 0.0 };
            r.open(PageSelector::Last);
            assert!(!r.store.topic_page_ready_for(ROOT, keys));
            r.answer(answer(1, 1, &page, None));
            assert!(!r.store.topic_page_ready_for(ROOT, keys), "no body yet");
            r.body(&events_of(&page));
            assert!(r.store.topic_page_ready_for(ROOT, keys), "painted");

            // An encrypted answer to a post on the page arrives while the
            // reader's keys are still coming: it is locked for now.
            let mut locked = child_of("late-kid", "p001", 900);
            locked
                .tags
                .push(vec!["zk".into(), "zone".into(), "1".into(), "pk".into()]);
            // Through the usual read path: with no key it shows a placeholder.
            let arrived = r.store.ingest(None, locked, CHAN).expect("admitted");
            r.store.apply_page(vec![arrived]);
            assert!(r.list().contains(&"late-kid".to_string()));
            assert!(r.view().locked.contains("late-kid"));
            assert!(
                r.store.topic_page_ready_for(ROOT, keys),
                "the painted page is not taken away"
            );
            assert!(r.store.topic_page_ready_for(ROOT, KeyState::Pending));

            // The next page starts unpainted again.
            r.open(PageSelector::Last);
            assert!(!r.store.topic_page_ready_for(ROOT, keys));
            r.store.close_topic_page(ROOT);
            assert!(!r.store.topic_page_ready_for(ROOT, keys));
        });
    }

    #[test]
    fn an_event_the_page_refuses_keeps_its_decrypt_state_while_a_list_holds_it() {
        let forgotten = || FORGOTTEN.with(|f| f.borrow().clone());
        rig(true, |r| {
            let key = topic_key(ROOT);
            // The channel list holds an answer to a post on another page.
            let held = child_of("held-elsewhere", "p900", 901);
            r.live(held.clone());
            let loose = child_of("held-nowhere", "p900", 902);

            // Refused while the page is still pending, and once it is shown.
            r.open(PageSelector::Last);
            for round in ["pending", "painted"] {
                FORGOTTEN.with(|f| f.borrow_mut().clear());
                assert!(r
                    .store
                    .route_to_list(&key, CHAN.to_string(), held.clone())
                    .is_none());
                assert!(r
                    .store
                    .route_to_list(&key, CHAN.to_string(), loose.clone())
                    .is_none());
                assert_eq!(
                    forgotten(),
                    ["held-nowhere"],
                    "{round}: only what no list holds is forgotten"
                );
                if round == "pending" {
                    let page = first_page(2);
                    r.answer(answer(1, 1, &page, None));
                    r.body(&events_of(&page));
                }
            }
        });
    }

    #[test]
    fn the_list_is_replaced_wholesale_on_a_page_change_and_never_windowed() {
        rig(true, |r| {
            let page1 = first_page(24);
            let last = Some((230, "p030"));
            r.show(
                PageSelector::Number(1),
                answer(1, 2, &page1, last),
                &events_of(&page1),
            );
            assert_eq!(r.list().len(), 25);

            let page2 = rows(25, 31);
            r.open(PageSelector::Number(2));
            assert!(
                r.list().is_empty(),
                "emptied as soon as the reader moves on"
            );
            assert!(!r.store.topic_page_ready(ROOT));
            r.answer(answer(2, 2, &page2, None));
            r.body(&events_of(&page2));
            let ids: Vec<String> = page2.iter().map(|(id, _)| id.clone()).collect();
            assert_eq!(r.list(), ids, "page 2 and nothing of page 1");
            assert_eq!(r.card_ids(), ids);

            // The window of a section's history evicts nothing of an open
            // page, and keeps the section's own list to its size.
            let mut small = r.store;
            small.window_max = 2;
            small
                .channel_messages
                .update(|m| drop(m.insert(CHAN.into(), events_of(&page2))));
            for side in [EvictSide::Oldest, EvictSide::Newest] {
                small.enforce_window(&topic_key(ROOT), side);
            }
            assert_eq!(r.list(), ids, "all six kept");
            small.enforce_window(CHAN, EvictSide::Oldest);
            let held = small
                .channel_messages
                .with_untracked(|m| m[CHAN].iter().map(|e| e.id.clone()).collect::<Vec<_>>());
            assert_eq!(held, ids[4..], "the newest two");
        });
    }

    #[test]
    fn only_the_page_s_own_events_enter_its_list() {
        rig(true, |r| {
            let page = first_page(2);
            let mut payload = answer(1, 1, &page, None);
            payload["posts"][2][3] = json!("quoted");
            payload["edits"] = json!([["ed1", "p001"]]);
            r.open(PageSelector::Last);
            r.answer(payload);
            let mut delivered = events_of(&page);
            delivered.extend([
                edit_of("ed1", "p001", 400),
                // An edit the answer did not list yet, of a post on the page.
                edit_of("ed2", "p002", 401),
                child_of("kid", "p001", 402),
                ev(
                    "comment",
                    "eve",
                    403,
                    1111,
                    "a comment",
                    &[
                        &["E", ROOT, "", "root"],
                        &["e", "p002", "", "reply"],
                        &["K", "42"],
                    ],
                ),
                post("quoted", 150),
                // Not the page's: a reply on another page, an answer to it,
                // a post of another channel naming a page post, and ids in
                // another case (the relay compares exactly).
                post("p900", 900),
                child_of("kid-elsewhere", "p900", 901),
                ev(
                    "foreign",
                    "mallory",
                    404,
                    42,
                    "x",
                    &[&["e", "nahc", "", "root"], &["e", "p001", "", "reply"]],
                ),
                ev(
                    "shouting",
                    "mallory",
                    405,
                    42,
                    "x",
                    &[&["e", "CHAN", "", "root"], &["e", "p001", "", "reply"]],
                ),
                child_of("wrong-case", "P001", 406),
                ev("stray", "x", 407, 1, "a note", &[&["e", "p001"]]),
            ]);
            r.body(&delivered);
            assert_eq!(
                r.list(),
                [ROOT, "quoted", "p001", "p002", "ed1", "ed2", "kid", "comment"]
            );
            assert_eq!(r.card_ids(), ["p001", "p002"]);
        });
    }

    #[test]
    fn a_quoted_post_that_was_not_in_the_body_never_joins_the_page() {
        rig(true, |r| {
            let page = first_page(2);
            let mut payload = answer(1, 1, &page, None);
            payload["posts"][2][3] = json!("quoted");
            // The body ends without the quoted post.
            r.show(PageSelector::Last, payload, &events_of(&page));
            let quoted = post("quoted", 150);
            // Through the old paging path into this list: refused.
            let routed = r
                .store
                .route_to_list(&topic_key(ROOT), CHAN.to_string(), quoted.clone());
            assert!(routed.is_none());
            // Through the channel subscription: not adopted.
            r.live(quoted);
            assert!(!r.list().contains(&"quoted".to_string()));
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 0);
        });
    }

    #[test]
    fn an_answer_with_nothing_to_fetch_is_ready_at_once() {
        rig(true, |r| {
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &[], None));
            assert!(r.subs().is_empty(), "no REQ for an empty body");
            assert!(r.store.topic_page_ready(ROOT));
            assert!(r.view().body_settled);
            assert!(r.card_ids().is_empty());
        });
    }

    #[test]
    fn live_posts_join_the_last_page_until_it_is_full() {
        rig(true, |r| {
            let page = first_page(22);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            assert_eq!(page.len(), 23);

            // Two arrive newest first: the tail reads in the relay's order.
            r.live(post("z-second", 501));
            r.live(post("a-first", 500));
            assert_eq!(r.store.topic_live_tail(ROOT), ["a-first", "z-second"]);
            let cards = r.card_ids();
            assert_eq!(cards[cards.len() - 2..], ["a-first", "z-second"]);
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 0);

            // The page holds 25: the next belongs on a new page.
            r.live(post("overflow", 502));
            assert_eq!(r.store.topic_live_tail(ROOT).len(), 2);
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 1);
            assert!(!r.list().contains(&"overflow".to_string()));

            // A post that sorts before the topic's final post is never shown.
            r.live(post("late-dated", 210));
            assert!(!r.list().contains(&"late-dated".to_string()));
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 1, "nor counted");
            assert_eq!(r.card_ids().len(), 24);
        });
    }

    #[test]
    fn a_live_post_is_placed_once_however_often_it_arrives() {
        rig(true, |r| {
            let page = first_page(23);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            // The reader's own reply, shown on OK, then echoed by the relay.
            let own = post("own", 500);
            assert_eq!(r.store.topic_own_reply(ROOT, own.clone()), OwnReply::OnPage);
            r.live(own.clone());
            assert_eq!(r.store.topic_own_reply(ROOT, own), OwnReply::OnPage);
            assert_eq!(r.store.topic_live_tail(ROOT), ["own"]);
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 0);
            assert_eq!(r.verb_frames().len(), 1, "nothing was requested");

            // The page is now full. A post counted elsewhere counts once.
            r.live(post("next", 501));
            r.live(post("next", 501));
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 1);

            // A sealed envelope counted elsewhere, then its restored
            // original: the same post under its other id.
            let inner = "ab".repeat(32);
            r.live(ev(
                "envelope",
                "migrator",
                502,
                42,
                "[sealed]",
                &[
                    &["e", CHAN, "", "root"],
                    &["sealed", &inner, "1"],
                    &["e", ROOT, "", "reply"],
                ],
            ));
            r.live(post(&inner, 502));
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 2);
        });
    }

    #[test]
    fn off_the_last_page_a_live_post_is_only_counted() {
        rig(true, |r| {
            let page = first_page(24);
            r.show(
                PageSelector::Number(1),
                answer(1, 3, &page, Some((700, "tail"))),
                &events_of(&page),
            );
            r.live(post("new", 800));
            assert!(r.store.topic_live_tail(ROOT).is_empty());
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 1);
            assert_eq!(r.list().len(), 25);
        });
    }

    #[test]
    fn a_post_that_arrived_before_the_page_did_is_placed_when_it_paints() {
        rig(true, |r| {
            // The channel subscription delivers a reply, an edit and an
            // answer while the page is still being fetched.
            r.live(post("early", 500));
            r.live(edit_of("early-edit", "p001", 501));
            r.live(child_of("early-kid", "p002", 502));
            r.live(post("another-page", 150));
            let page = first_page(2);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            assert_eq!(r.store.topic_live_tail(ROOT), ["early"]);
            assert_eq!(
                r.list(),
                [ROOT, "p001", "p002", "early", "early-edit", "early-kid"]
            );
        });
    }

    #[test]
    fn a_live_edit_or_answer_updates_a_post_on_the_page() {
        rig(true, |r| {
            let page = first_page(2);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            r.live(edit_of("fix", "p001", 600));
            r.live(child_of("kid", "p002", 601));
            // An edit of a post on no shown page is not this page's.
            r.live(edit_of("fix-elsewhere", "p900", 602));
            assert_eq!(r.list(), [ROOT, "p001", "p002", "fix", "kid"]);
            let cards = r.view().cards(&root_event());
            match &cards[0] {
                PageCard::Post { reply, .. } => {
                    assert_eq!(reply.content, "p001 edited");
                    assert!(reply.edited);
                }
                other => panic!("p001 is a post card, got {other:?}"),
            }
            match &cards[1] {
                PageCard::Post { children, .. } => assert_eq!(children.len(), 1),
                other => panic!("p002 is a post card, got {other:?}"),
            }
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 0);
            assert!(r.store.topic_live_tail(ROOT).is_empty());
        });
    }

    #[test]
    fn a_post_deleted_while_shown_keeps_its_place_as_a_deleted_card() {
        rig(true, |r| {
            let page = first_page(3);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            r.live(post("tail", 500));
            // A kind-5 from the relay, and the reader's own delete.
            r.store
                .apply_deletion(None, "author", &["p002".to_string(), "p777".to_string()]);
            r.store.remove_message("tail");
            let view = r.view();
            let deleted: HashSet<String> = ["p002", "tail"].iter().map(|s| s.to_string()).collect();
            assert_eq!(view.deleted, deleted, "only posts the page showed");
            let cards = view.cards(&root_event());
            assert_eq!(cards[1], PageCard::Deleted { id: "p002".into() });
            assert_eq!(
                cards.iter().map(PageCard::id).collect::<Vec<_>>(),
                ["p001", "p002", "p003"],
                "nothing moves up; the deleted live post leaves the tail"
            );
            // The next page starts clean.
            r.show(
                PageSelector::Last,
                answer(1, 1, &first_page(1), None),
                &events_of(&first_page(1)),
            );
            assert!(r.view().deleted.is_empty());
        });
    }

    #[test]
    fn the_body_s_reactions_and_deletions_are_folded_before_the_page_is_ready() {
        rig(true, |r| {
            let page = first_page(2);
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &page, None));
            let (sub, _) = r.subs().pop().unwrap();
            let mut delivered = events_of(&page);
            delivered.extend([
                ev("r1", "fan", 300, 7, "+", &[&["e", "p001"]]),
                ev("r2", "fan", 301, 7, "\u{1F389}", &[&["e", ROOT]]),
                ev("r3", "foe", 302, 7, "-", &[&["e", "p001"]]),
                // An un-react, and the deletion of a post on the page.
                ev("d1", "foe", 303, 5, "", &[&["e", "r3"]]),
                ev("d2", "author", 304, 5, "", &[&["e", "p002"]]),
            ]);
            // The store tells its listeners when the page's events go in:
            // the reactions must already be there.
            let seen_at_insert = Rc::new(std::cell::Cell::new(None));
            {
                let seen = seen_at_insert.clone();
                let reactions = r.reactions;
                r.store.on_inserted(Rc::new(move |_| {
                    seen.set(Some(reactions.has_my_reaction("p001", "+", "fan")));
                }));
            }
            for ev in &delivered {
                r.relay.test_deliver(&sub, ev.clone());
            }
            assert!(!r.reactions.has_my_reaction("p001", "+", "fan"));
            assert!(!r.store.topic_page_ready(ROOT));
            r.relay.test_receipt(&sub, false);

            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(seen_at_insert.get(), Some(true), "folded first");
            assert!(r.reactions.has_my_reaction("p001", "+", "fan"));
            assert!(r.reactions.has_my_reaction(ROOT, "\u{1F389}", "fan"));
            assert!(
                !r.reactions.has_my_reaction("p001", "-", "foe"),
                "un-reacted"
            );
            assert_eq!(r.list(), [ROOT, "p001"], "the deleted post is not shown");
            assert_eq!(r.card_ids(), ["p001"]);
            assert!(r.view().deleted.is_empty(), "it was never painted");
        });
    }

    #[test]
    fn a_revisited_page_reuses_its_cached_events_only_for_identical_ids() {
        rig(true, |r| {
            let page1 = first_page(24);
            let last = Some((230, "p030"));
            let mut body1 = events_of(&page1);
            body1.push(ev("r1", "fan", 300, 7, "+", &[&["e", "p001"]]));
            r.show(PageSelector::Number(1), answer(1, 2, &page1, last), &body1);
            let page2 = rows(25, 31);
            r.show(
                PageSelector::Number(2),
                answer(2, 2, &page2, None),
                &events_of(&page2),
            );

            // Back to page 1, unchanged: one frame, no REQ, painted at once.
            r.open(PageSelector::Number(1));
            assert_eq!(r.verb_frames().len(), 3, "every navigation asks");
            r.answer(answer(1, 2, &page1, last));
            assert!(r.subs().is_empty(), "the cached body is used");
            assert!(r.store.topic_page_ready(ROOT));
            assert_eq!(r.list().len(), 25);
            assert_eq!(r.card_ids().len(), 24);

            // Page 1 again, now listing an edit it did not list before.
            r.open(PageSelector::Number(1));
            let mut changed = answer(1, 2, &page1, last);
            changed["edits"] = json!([["ed1", "p001"]]);
            r.answer(changed.clone());
            assert_eq!(r.subs().len(), 1, "a different page: fetched afresh");
            assert!(!r.store.topic_page_ready(ROOT));
            let mut body = events_of(&page1);
            body.push(edit_of("ed1", "p001", 400));
            r.body(&body);
            assert!(r.list().contains(&"ed1".to_string()));

            // And the fresh body is what is cached now.
            r.open(PageSelector::Number(1));
            r.answer(changed);
            assert!(r.subs().is_empty());
            assert!(r.list().contains(&"ed1".to_string()));

            // A page with one post fewer (a deletion shifted it) is new too.
            r.open(PageSelector::Number(2));
            r.answer(answer(2, 2, &page2[1..], None));
            assert_eq!(r.subs().len(), 1);
        });
    }

    #[test]
    fn the_reader_s_own_reply_on_a_full_page_asks_for_its_page() {
        rig(true, |r| {
            assert_eq!(
                r.store.topic_own_reply(ROOT, post("own", 500)),
                OwnReply::NotOpen
            );
            let page = first_page(24);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            // An edit of a post on the page is folded in, with no request.
            assert_eq!(
                r.store
                    .topic_own_reply(ROOT, edit_of("own-edit", "p001", 499)),
                OwnReply::OnPage
            );
            assert!(r.list().contains(&"own-edit".to_string()));
            // A reply has no room here: its page is asked for by focus.
            assert_eq!(
                r.store.topic_own_reply(ROOT, post("own", 500)),
                OwnReply::Requested
            );
            let frames = r.verb_frames();
            assert_eq!(frames.len(), 2);
            assert_eq!(
                frames[1][2],
                json!({"channel": CHAN, "root": ROOT, "groups":true, "chronological":true, "focus": "own"})
            );
            assert_eq!(r.state(), TopicPageState::Pending);

            let page2 = vec![("own".to_string(), 500)];
            let mut payload = answer(2, 2, &page2, None);
            payload["focus"] = json!("own");
            r.answer(payload);
            r.body(&events_of(&page2));
            assert_eq!(r.card_ids(), ["own"]);
            assert_eq!(r.view().page.focus.as_deref(), Some("own"));
            assert!(r.store.topic_live_tail(ROOT).is_empty(), "listed, not live");
            // The relay's echo of it changes nothing.
            r.live(post("own", 500));
            assert!(r.store.topic_live_tail(ROOT).is_empty());
            assert_eq!(r.store.topic_new_elsewhere(ROOT), 0);
        });
    }

    #[test]
    fn a_page_waits_for_keys_only_while_they_are_arriving() {
        rig(true, |r| {
            let page = first_page(2);
            r.open(PageSelector::Last);
            r.answer(answer(1, 1, &page, None));
            let mut locked = post("p002", 202);
            locked
                .tags
                .push(vec!["zk".into(), "zone".into(), "1".into(), "pk".into()]);
            r.body(&[root_event(), post("p001", 201), locked]);
            // No zone-key store here: the post shows the missing-key text.
            let view = r.view();
            assert!(view.locked.contains("p002") && !view.locked.contains("p001"));
            assert!(
                !r.store
                    .topic_page_ready_for(ROOT, KeyState::Progressing { until: 0.0 }),
                "keys still arriving: it may yet open"
            );
            assert!(!r.store.topic_page_ready_for(ROOT, KeyState::Pending));
            assert!(r.store.topic_page_ready_for(ROOT, KeyState::Settled));
            assert!(r.store.topic_page_ready_for(ROOT, KeyState::Stalled));
            assert_eq!(
                view.cards(&root_event())[1],
                PageCard::Locked { id: "p002".into() }
            );
        });
    }

    #[test]
    fn a_page_is_read_up_to_its_newest_post_and_no_further() {
        rig(true, |r| {
            let page = first_page(24);
            // Page 1 of 2: an edit and an answer made later do not count,
            // nor does a live post that belongs on page 2.
            let mut body = events_of(&page);
            body.push(edit_of("late-edit", "p001", 5_000));
            body.push(child_of("late-kid", "p002", 6_000));
            r.show(
                PageSelector::Number(1),
                answer(1, 2, &page, Some((700, "tail"))),
                &body,
            );
            r.live(post("page-two", 7_000));
            assert_eq!(r.view().read_upto(), Some(224), "p024, the last on page 1");

            let page2 = rows(25, 27);
            r.show(
                PageSelector::Number(2),
                answer(2, 2, &page2, None),
                &events_of(&page2),
            );
            // On the last page the live posts appended to it are read too:
            // the one that arrived earlier, and one that arrives now.
            assert_eq!(r.store.topic_live_tail(ROOT), ["page-two"]);
            assert_eq!(r.view().read_upto(), Some(7_000));
            r.live(post("appended", 8_000));
            assert_eq!(r.view().read_upto(), Some(8_000));
        });
    }

    #[test]
    fn closing_a_page_drops_its_list_and_whatever_is_still_coming() {
        rig(true, |r| {
            let page = first_page(2);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            r.open(PageSelector::Last);
            let pending = r.verb_id();
            r.store.close_topic_page(ROOT);
            assert_eq!(r.store.topic_page_state(ROOT), None);
            assert!(r.list().is_empty());
            assert!(r
                .store
                .channel_messages
                .with_untracked(|m| !m.contains_key(&topic_key(ROOT))));
            r.relay
                .test_feed(&json!(["TOPIC-PAGE", pending, answer(1, 1, &page, None)]));
            assert_eq!(r.store.topic_page_state(ROOT), None, "a late answer");
            assert!(r.subs().is_empty());
            fire_timers(VERB_MS);
            assert_eq!(r.store.topic_page_state(ROOT), None);
            // Live posts no longer go anywhere but the channel.
            r.live(post("later", 900));
            assert!(r.list().is_empty());
        });
    }

    #[test]
    fn the_page_rule_decides_only_while_the_topic_is_open_as_a_page() {
        rig(true, |r| {
            let key = topic_key(ROOT);
            let route = |ev: NostrEvent| {
                r.store
                    .route_to_list(&key, CHAN.to_string(), ev)
                    .map(|(list, _)| list)
            };
            assert_eq!(r.store.topic_page_state(ROOT), None);
            assert!(!r.store.topic_page_is_open(&key));

            let page = first_page(2);
            r.show(
                PageSelector::Last,
                answer(1, 1, &page, None),
                &events_of(&page),
            );
            assert_eq!(route(post("p900", 900)), None, "not on this page");
            assert_eq!(route(edit_of("ed", "p001", 902)), Some(key.clone()));
            // Closed again, no page rule applies: the event stays in its channel.
            r.store.close_topic_page(ROOT);
            assert_eq!(route(post("p900", 900)), Some(CHAN.to_string()));
        });
    }

    #[test]
    fn the_page_cache_keeps_the_most_recent_pages() {
        let page_n = |n: u32| {
            TopicPage::parse(&answer(
                n,
                20,
                &rows(n * 25, n * 25 + 2),
                Some((9_999, "zz")),
            ))
            .unwrap()
        };
        let mut cache = PageCache::default();
        for n in 1..=9 {
            cache.put(ROOT, &page_n(n), vec![post("x", u64::from(n))]);
        }
        assert_eq!(cache.pages.len(), PAGE_CACHE_PAGES);
        assert!(
            cache.take_matching(ROOT, &page_n(1)).is_none(),
            "the oldest left"
        );
        assert!(cache.take_matching(ROOT, &page_n(2)).is_some());
        assert!(
            cache.take_matching("other-root", &page_n(3)).is_none(),
            "another topic's page"
        );
        // A hit is the most recent: adding one more drops page 3, not page 2.
        cache.put(ROOT, &page_n(10), Vec::new());
        assert!(cache.take_matching(ROOT, &page_n(3)).is_none());
        assert!(cache.take_matching(ROOT, &page_n(2)).is_some());
    }
}
