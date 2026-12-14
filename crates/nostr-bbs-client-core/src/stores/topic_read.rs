//! Per-topic read marks: how far the reader has read in each topic they
//! have opened, so a topic reopens on the page holding the first unread post.
//!
//! A mark is the creation time (seconds) of the newest post on the last page
//! the reader was shown. It is kept for every topic opened, followed or not;
//! a followed topic also has a marker in
//! [`thread_subs`](crate::stores::thread_subs), and [`read_mark_for`] takes
//! the later of the two.
//!
//! A mark never moves backwards, and never runs ahead of this device's
//! clock: a post's `created_at` is chosen by its author (the relay accepts
//! up to seven days ahead), so a forward-dated post must not hide the posts
//! that follow it. A view marks a page once it has painted, up to the newest
//! post on that page
//! ([`TopicPageView::read_upto`](crate::stores::channels::TopicPageView::read_upto))
//! and no further, so the pages after it stay unread.
//!
//! ## Storage
//!
//! localStorage, under `nostrbbs:topic_read:v1:<pubkey>` (per account,
//! shared by the forum and the BBS on one origin), the
//! [`MAX_MARKS`] most recently moved marks. Not under
//! `nostrbbs:read_positions`, whose map the index badges walk. Every write
//! merges with what another tab stored, and a write by another tab is
//! loaded. A signed-out reader's marks live in memory only, and so do
//! everyone's in a browser that withholds localStorage (storage disabled,
//! or site data blocked): the store then works for the session and nothing
//! throws. The marks hold
//! topic ids and times, never titles or content; they stay on the device at
//! sign-out, as the channel read positions do.
//!
//! ## The floor
//!
//! Each account also has one **floor** (seconds): everything at or before
//! it counts as read, in every topic. It is set once, the first time the
//! account's marks load in this browser, to [`FLOOR_LOOKBACK_SECS`] before
//! that moment, so a topic the reader never opened here is unseen only when
//! it has activity from the last fortnight or later, not for its whole
//! history. "Mark all read" ([`TopicReadStore::mark_all_read`]) moves it to
//! the present. Like a mark it never moves backwards and never runs ahead
//! of this device's clock. It is stored under
//! `nostrbbs:topic_read_floor:v1:<pubkey>`; a signed-out reader's floor is
//! the moment the page loaded, so nothing already posted shows as unseen
//! to someone with no history to compare against.
//!
//! Provide once at the app root with [`provide_topic_read`], after the auth
//! store, then read it anywhere with [`use_topic_read`].

use leptos::prelude::*;

use crate::stores::thread_subs::ThreadSubsStore;
use crate::topics::section_stats::SectionStats;

/// Prefix of the per-account localStorage key; the signed-in pubkey (hex) is
/// appended.
pub const STORAGE_KEY_PREFIX: &str = "nostrbbs:topic_read:v1:";

/// The most topics whose mark is kept; beyond it the mark moved longest ago
/// is dropped (that topic then reopens on its last page). About 80 bytes
/// each, so the stored entry stays near 40 KiB at most.
pub const MAX_MARKS: usize = 500;

/// Prefix of the per-account localStorage key of the floor; the signed-in
/// pubkey (hex) is appended.
pub const FLOOR_KEY_PREFIX: &str = "nostrbbs:topic_read_floor:v1:";

/// How far before its first load in a browser an account's floor is set:
/// activity older than this in a topic never opened here counts as read.
pub const FLOOR_LOOKBACK_SECS: u64 = 14 * 86_400;

/// The localStorage key of `owner`'s floor.
pub fn floor_key(owner: &str) -> String {
    format!("{FLOOR_KEY_PREFIX}{owner}")
}

/// The floor to use given what is stored (`None`: first load in this
/// browser) and this device's clock: the stored one, never ahead of `now`,
/// else [`FLOOR_LOOKBACK_SECS`] before `now`.
pub fn floor_from_stored(stored: Option<u64>, now: u64) -> u64 {
    match stored {
        Some(at) => at.min(now),
        None => now.saturating_sub(FLOOR_LOOKBACK_SECS),
    }
}

/// Whether activity at `latest` is unseen given the topic's read `mark` (if
/// any) and the account's `floor`: it is newer than both.
pub fn is_unseen(latest: u64, mark: Option<u64>, floor: u64) -> bool {
    latest > mark.unwrap_or(0).max(floor)
}

/// The localStorage key of `owner`'s marks.
pub fn storage_key(owner: &str) -> String {
    format!("{STORAGE_KEY_PREFIX}{owner}")
}

/// Read marks by topic root id (lower-case), least recently moved first.
///
/// Serialised as a list of `[root, read_at]` pairs in that order.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct TopicMarks {
    marks: Vec<(String, u64)>,
}

impl TopicMarks {
    /// The mark of topic `root` (seconds), if it has one.
    pub fn read_at(&self, root: &str) -> Option<u64> {
        let root = root.to_ascii_lowercase();
        self.marks
            .iter()
            .find(|(r, _)| *r == root)
            .map(|(_, at)| *at)
    }

    /// How many topics have a mark.
    pub fn len(&self) -> usize {
        self.marks.len()
    }

    /// Whether no topic has a mark.
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }

    /// Move topic `root`'s mark up to `upto` (seconds), clamped to `now`
    /// (this device's clock, seconds). Returns whether the mark moved: a
    /// time at or before the present mark changes nothing. A moved mark
    /// becomes the most recent, and the least recent are dropped beyond
    /// [`MAX_MARKS`].
    pub fn mark(&mut self, root: &str, upto: u64, now: u64) -> bool {
        let root = root.to_ascii_lowercase();
        let upto = upto.min(now);
        let held = self.marks.iter().position(|(r, _)| *r == root);
        if held.is_some_and(|i| self.marks[i].1 >= upto) {
            return false;
        }
        if let Some(i) = held {
            self.marks.remove(i);
        }
        self.marks.push((root, upto));
        self.trim();
        true
    }

    /// Take the later mark of each topic from `other` (another tab's copy).
    /// Marks this copy already holds keep their place; new ones count as
    /// older than them. Returns whether anything changed.
    pub fn merge(&mut self, other: &TopicMarks) -> bool {
        let mut changed = false;
        let mut added: Vec<(String, u64)> = Vec::new();
        for (root, at) in &other.marks {
            match self.marks.iter_mut().find(|(r, _)| r == root) {
                Some((_, mine)) if *mine >= *at => {}
                Some((_, mine)) => {
                    *mine = *at;
                    changed = true;
                }
                None => added.push((root.clone(), *at)),
            }
        }
        if !added.is_empty() {
            changed = true;
            added.append(&mut self.marks);
            self.marks = added;
            self.trim();
        }
        changed
    }

    /// Bring a loaded copy within what this device may hold: lower-case
    /// roots, one mark per topic (the later), no mark ahead of `now`, at
    /// most [`MAX_MARKS`].
    fn sanitised(self, now: u64) -> Self {
        let mut out = TopicMarks::default();
        for (root, at) in self.marks {
            let root = root.to_ascii_lowercase();
            let at = at.min(now);
            match out.marks.iter_mut().find(|(r, _)| *r == root) {
                Some((_, held)) => *held = (*held).max(at),
                None => out.marks.push((root, at)),
            }
        }
        out.trim();
        out
    }

    fn trim(&mut self) {
        if self.marks.len() > MAX_MARKS {
            let excess = self.marks.len() - MAX_MARKS;
            self.marks.drain(..excess);
        }
    }
}

/// The marks in memory and the account they belong to (`None`: signed out,
/// kept in memory only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Owned {
    owner: Option<String>,
    marks: TopicMarks,
    /// Everything at or before this counts as read (see the module docs).
    floor: u64,
}

/// Reactive per-topic read marks, provided via context
/// ([`provide_topic_read`], [`use_topic_read`]). `Copy`.
#[derive(Clone, Copy)]
pub struct TopicReadStore {
    owned: RwSignal<Owned>,
}

impl TopicReadStore {
    /// An empty store that belongs to no account and persists nothing until
    /// an account is set ([`provide_topic_read`] does that).
    fn new() -> Self {
        Self {
            // Signed out until an account is set: the floor is the moment
            // the store was made, so nothing already posted is unseen.
            owned: RwSignal::new(Owned {
                floor: now_secs(),
                ..Owned::default()
            }),
        }
    }

    /// The read mark of topic `root` (seconds): the creation time of the
    /// newest post the reader has been shown there. `None` for a topic
    /// never marked (or whose mark was dropped). Reactive.
    pub fn read_at(&self, root: &str) -> Option<u64> {
        self.owned.with(|o| o.marks.read_at(root))
    }

    /// The account's floor (seconds): everything at or before it counts as
    /// read. Reactive.
    pub fn floor(&self) -> u64 {
        self.owned.with(|o| o.floor)
    }

    /// Whether topic `root` has activity (`latest`, seconds) newer than both
    /// its mark in this store and the floor. A followed topic's marker from
    /// another device is not consulted here; a view that has the
    /// subscriptions store calls [`topic_unseen`] instead. Reactive.
    pub fn has_unseen(&self, root: &str, latest: u64) -> bool {
        self.owned
            .with(|o| is_unseen(latest, o.marks.read_at(root), o.floor))
    }

    /// Count everything posted up to now as read, in every topic: the floor
    /// moves to this device's clock. Marks are kept (they still say where a
    /// topic reopens).
    pub fn mark_all_read(&self) {
        let now = now_secs();
        let mut moved = false;
        self.owned.maybe_update(|o| {
            moved = now > o.floor;
            if moved {
                o.floor = now;
            }
            moved
        });
        if moved {
            self.persist_floor();
        }
    }

    /// Record that the reader has been shown topic `root` up to `upto`
    /// (seconds): the creation time of the newest post on the page just
    /// painted. Never moves the mark backwards and never past this device's
    /// clock. Notifies readers, and writes storage, only when the mark
    /// moves, so it is safe to call from an effect that also reads the
    /// mark.
    pub fn mark(&self, root: &str, upto: u64) {
        self.mark_topics(std::iter::once(root), upto);
    }

    pub(super) fn mark_topics<'a>(&self, roots: impl Iterator<Item = &'a str>, upto: u64) {
        let now = now_secs();
        let mut moved = false;
        self.owned.maybe_update(|o| {
            for root in roots {
                moved |= o.marks.mark(root, upto, now);
            }
            moved
        });
        if moved {
            self.persist();
        }
    }

    pub(super) fn export(self, owner: &str) -> std::collections::BTreeMap<String, u64> {
        self.owned.with(|o| {
            if o.owner.as_deref() == Some(owner) {
                o.marks.marks.iter().cloned().collect()
            } else {
                Default::default()
            }
        })
    }

    pub(super) fn apply(
        self,
        owner: &str,
        marks: &std::collections::BTreeMap<String, u64>,
        floor: u64,
    ) {
        if self
            .owned
            .with_untracked(|o| o.owner.as_deref() != Some(owner))
        {
            return;
        }
        let now = now_secs();
        let mut changed = false;
        let mut moved = false;
        self.owned.maybe_update(|o| {
            if floor > o.floor {
                o.floor = floor.min(now);
                moved = true;
            }
            let mut next = o.marks.clone();
            for (id, ts) in marks {
                next.mark(id, *ts, now);
            }
            if o.marks != next {
                o.marks = next;
                changed = true;
            }
            moved || changed
        });
        if changed {
            self.persist();
        }
        if moved {
            self.persist_floor();
        }
    }

    /// Switch to `owner`'s marks (the signed-in pubkey, or `None`), loading
    /// what is stored for them. The previous account's marks leave memory.
    fn switch_owner(&self, owner: Option<String>) {
        if self.owned.with_untracked(|o| o.owner == owner) {
            return;
        }
        let now = now_secs();
        let marks = owner.as_deref().map(|pk| load(pk, now)).unwrap_or_default();
        // A signed-out reader has no history: nothing already posted is
        // unseen. An account's first load here stores its floor.
        let floor = match owner.as_deref() {
            Some(pk) => {
                let stored = load_floor(pk);
                let floor = floor_from_stored(stored, now);
                if stored.is_none() {
                    store_floor(pk, floor);
                }
                floor
            }
            None => now,
        };
        self.owned.set(Owned {
            owner,
            marks,
            floor,
        });
    }

    /// Another tab moved the floor: take the later one.
    fn reload_floor(&self) {
        let Some(owner) = self.owned.with_untracked(|o| o.owner.clone()) else {
            return;
        };
        let Some(stored) = load_floor(&owner) else {
            return;
        };
        let stored = stored.min(now_secs());
        self.owned.maybe_update(|o| {
            let moved = stored > o.floor;
            if moved {
                o.floor = stored;
            }
            moved
        });
    }

    /// Write the current account's floor, never below what another tab has
    /// stored since.
    fn persist_floor(&self) {
        let Some(owner) = self.owned.with_untracked(|o| o.owner.clone()) else {
            return;
        };
        self.reload_floor();
        let floor = self.owned.with_untracked(|o| o.floor);
        store_floor(&owner, floor);
    }

    /// Another tab wrote: take its later marks.
    fn reload(&self) {
        let Some(owner) = self.owned.with_untracked(|o| o.owner.clone()) else {
            return;
        };
        let stored = load(&owner, now_secs());
        self.owned.maybe_update(|o| o.marks.merge(&stored));
    }

    /// Write the current account's marks, merged with what another tab has
    /// stored since. Nothing is written for a signed-out reader. The owner
    /// is the account this tab is signed in to, as the store tracks it
    /// ([`Self::switch_owner`]).
    fn persist(&self) {
        let Some(owner) = self.owned.with_untracked(|o| o.owner.clone()) else {
            return;
        };
        let stored = load(&owner, now_secs());
        self.owned.maybe_update(|o| o.marks.merge(&stored));
        let marks = self.owned.with_untracked(|o| o.marks.clone());
        store(&owner, &marks);
    }
}

/// The reader's read mark for topic `root` (seconds): the later of the
/// topic-subscription marker (`subs`, when the topic is followed) and the
/// per-topic mark in `topic_read`. `None` when the reader has neither, and
/// the topic then opens on its last page
/// ([`selector_for`](crate::topics::pages::selector_for)). Reactive.
pub fn read_mark_for(
    subs: Option<&ThreadSubsStore>,
    topic_read: &TopicReadStore,
    root: &str,
) -> Option<u64> {
    let followed = subs.and_then(|s| {
        s.followed_markers()
            .get(&root.to_ascii_lowercase())
            .copied()
    });
    later_mark(followed, topic_read.read_at(root))
}

/// Whether topic `root` has activity (`latest`, seconds) the reader has not
/// seen: newer than its read mark from either source ([`read_mark_for`], so
/// a followed topic read on another device counts) and than the account's
/// floor. This is what a topic row's unread marker shows. Reactive.
pub fn topic_unseen(
    subs: Option<&ThreadSubsStore>,
    topic_read: &TopicReadStore,
    root: &str,
    latest: u64,
) -> bool {
    is_unseen(
        latest,
        read_mark_for(subs, topic_read, root),
        topic_read.floor(),
    )
}

/// How many topics of a section-stats answer have activity the reader has
/// not seen, by the same rule as [`topic_unseen`]. A sealed root is looked
/// up under both its stored id and its original, as rows may be listed
/// under either. A topic whose last activity the relay could not determine
/// is judged by its creation time. Reactive.
pub fn unseen_topics(
    subs: Option<&ThreadSubsStore>,
    topic_read: &TopicReadStore,
    stats: &SectionStats,
) -> u32 {
    let floor = topic_read.floor();
    stats
        .topics
        .iter()
        .filter(|t| {
            let latest = t.last_at.unwrap_or(t.created_at);
            let mark = later_mark(
                read_mark_for(subs, topic_read, &t.id),
                t.original
                    .as_deref()
                    .and_then(|o| read_mark_for(subs, topic_read, o)),
            );
            is_unseen(latest, mark, floor)
        })
        .count() as u32
}

/// The later of two optional marks.
fn later_mark(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// This device's clock, in seconds.
pub(super) fn now_secs() -> u64 {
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

/// The marks in a stored entry (`raw`, its JSON), brought within bounds
/// for `now`; empty when the entry is absent or unreadable.
fn parse_stored(raw: Option<&str>, now: u64) -> TopicMarks {
    raw.and_then(|json| serde_json::from_str::<TopicMarks>(json).ok())
        .map(|marks| marks.sanitised(now))
        .unwrap_or_default()
}

/// The browser's localStorage, when there is one. `None` when the browser
/// withholds it (storage disabled, or site data blocked): the marks then
/// live in memory only, and nothing here throws.
#[cfg(target_arch = "wasm32")]
fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window().and_then(|w| w.local_storage().ok().flatten())
}

/// `owner`'s stored marks; empty when absent, unreadable, or when there is
/// no storage to read.
fn load(owner: &str, now: u64) -> TopicMarks {
    #[cfg(target_arch = "wasm32")]
    let raw: Option<String> =
        local_storage().and_then(|s| s.get_item(&storage_key(owner)).ok().flatten());
    // Native builds have no browser storage: nothing is stored.
    #[cfg(not(target_arch = "wasm32"))]
    let raw: Option<String> = {
        let _ = owner;
        None
    };
    parse_stored(raw.as_deref(), now)
}

/// Write `owner`'s marks. A browser with no storage, or one that refuses
/// the write (quota), keeps them in memory only.
fn store(owner: &str, marks: &TopicMarks) {
    #[cfg(target_arch = "wasm32")]
    if let (Some(storage), Ok(json)) = (local_storage(), serde_json::to_string(marks)) {
        let _ = storage.set_item(&storage_key(owner), &json);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (owner, marks);
}

/// `owner`'s stored floor; `None` when absent, unreadable, or when there is
/// no storage to read.
fn load_floor(owner: &str) -> Option<u64> {
    #[cfg(target_arch = "wasm32")]
    {
        local_storage()
            .and_then(|s| s.get_item(&floor_key(owner)).ok().flatten())
            .and_then(|raw| raw.trim().parse::<u64>().ok())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = owner;
        None
    }
}

/// Write `owner`'s floor; kept in memory only when there is no storage.
fn store_floor(owner: &str, floor: u64) {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = local_storage() {
        let _ = storage.set_item(&floor_key(owner), &floor.to_string());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (owner, floor);
}

// -- Context ------------------------------------------------------------------

/// Provide the per-topic read marks and keep them on the signed-in
/// account's. Call once at the app root, after the auth store is provided.
pub fn provide_topic_read() -> TopicReadStore {
    let store = TopicReadStore::new();
    provide_context(store);
    let pubkey = crate::auth::use_auth().pubkey();
    Effect::new(move |_| {
        store.switch_owner(pubkey.get().map(|pk| pk.to_ascii_lowercase()));
    });
    // Another tab wrote a marks key (any account: the reload reads only the
    // current owner's).
    crate::utils::on_cross_tab_storage_prefix_write(STORAGE_KEY_PREFIX, move || {
        store.reload();
    });
    crate::utils::on_cross_tab_storage_prefix_write(FLOOR_KEY_PREFIX, move || {
        store.reload_floor();
    });
    store
}

/// The per-topic read marks from context. Panics if [`provide_topic_read`]
/// has not run.
pub fn use_topic_read() -> TopicReadStore {
    expect_context::<TopicReadStore>()
}

/// The per-topic read marks from context, if provided.
pub fn try_use_topic_read() -> Option<TopicReadStore> {
    use_context::<TopicReadStore>()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_764_400_000;

    #[test]
    fn unseen_tracks_the_page_shown_to_this_account_and_browser() {
        Owner::new().with(|| {
            // Recent activity: after the account's floor, before now.
            let t = now_secs() - 3_600;
            let store = TopicReadStore::new();
            store.switch_owner(Some("alice".into()));
            let other_browser = TopicReadStore::new();
            other_browser.switch_owner(Some("alice".into()));
            assert!(store.has_unseen("a", t));
            store.mark("a", t);
            assert!(!store.has_unseen("a", t));
            assert!(store.has_unseen("a", t + 1), "later page or new reply");
            assert!(store.has_unseen("b", t - 1), "unopened sibling");
            assert!(other_browser.has_unseen("a", t));
            store.switch_owner(Some("bob".into()));
            assert!(store.has_unseen("a", t));
        });
    }

    #[test]
    fn activity_at_or_before_the_floor_is_read_in_every_topic() {
        assert!(
            is_unseen(101, None, 100),
            "never opened, newer than the floor"
        );
        assert!(!is_unseen(100, None, 100), "never opened, at the floor");
        assert!(!is_unseen(50, None, 100), "old history is not unseen");
        assert!(is_unseen(201, Some(200), 100), "a reply since the mark");
        assert!(!is_unseen(200, Some(200), 100));
        assert!(!is_unseen(150, Some(120), 160), "the floor passed the mark");
    }

    #[test]
    fn a_first_load_sets_the_floor_a_fortnight_back_and_a_stored_one_is_kept() {
        assert_eq!(floor_from_stored(None, NOW), NOW - FLOOR_LOOKBACK_SECS);
        assert_eq!(floor_from_stored(None, 5), 0, "a clock near zero");
        assert_eq!(floor_from_stored(Some(NOW - 9), NOW), NOW - 9);
        assert_eq!(
            floor_from_stored(Some(NOW + 99), NOW),
            NOW,
            "written by a fast clock: never ahead of this device"
        );
    }

    #[test]
    fn mark_all_read_moves_the_floor_to_now_and_never_back() {
        Owner::new().with(|| {
            let store = TopicReadStore::new();
            store.switch_owner(Some("alice".into()));
            let t = now_secs() - 3_600;
            let before = store.floor();
            assert!(before <= now_secs() - FLOOR_LOOKBACK_SECS);
            assert!(store.has_unseen("a", t));
            store.mark_all_read();
            assert!(store.floor() > t && store.floor() <= now_secs());
            assert!(!store.has_unseen("a", t), "everything so far is read");
            assert!(!store.has_unseen("never-opened", t));
            let moved = store.floor();
            store.mark_all_read();
            assert!(store.floor() >= moved);
        });
    }

    #[test]
    fn a_signed_out_reader_has_nothing_unseen_from_before_the_page_loaded() {
        Owner::new().with(|| {
            let never_signed_in = TopicReadStore::new();
            never_signed_in.switch_owner(None);
            assert!(!never_signed_in.has_unseen("a", now_secs() - 60));
            let store = TopicReadStore::new();
            store.switch_owner(Some("alice".into()));
            store.switch_owner(None);
            assert!(!store.has_unseen("a", now_secs() - 60));
        });
    }

    #[test]
    fn a_section_s_unseen_topics_follow_marks_from_either_id_and_the_floor() {
        Owner::new().with(|| {
            let t = now_secs() - 3_600;
            let old = now_secs() - FLOOR_LOOKBACK_SECS - 86_400;
            let payload = serde_json::json!({
                "channel": "c", "as_of": t, "truncated": false,
                "fields": ["id", "created_at", "last_at", "last_pubkey", "replies", "original"],
                "topics": [
                    ["read", t - 50, t, null, 3, null],
                    ["behind", t - 50, t, null, 3, null],
                    ["never", t - 50, t, null, 0, null],
                    ["ancient", old - 5, old, null, 9, null],
                    ["envelope", t - 50, t, null, 1, "original"],
                    ["nolast", t - 50, null, null, null, null],
                ],
            });
            let stats = SectionStats::parse(&payload).unwrap();
            let store = TopicReadStore::new();
            store.switch_owner(Some("alice".into()));
            store.mark("read", t);
            store.mark("behind", t - 10);
            store.mark("original", t);
            // behind, never and nolast; not read, ancient or the sealed one.
            assert_eq!(unseen_topics(None, &store, &stats), 3);
            store.mark_all_read();
            assert_eq!(unseen_topics(None, &store, &stats), 0);
        });
    }

    #[test]
    fn a_mark_never_moves_backwards() {
        let mut m = TopicMarks::default();
        assert_eq!(m.read_at("root"), None);
        assert!(m.mark("ROOT", 500, NOW));
        assert_eq!(m.read_at("root"), Some(500), "roots are lower-cased");
        assert!(!m.mark("root", 400, NOW), "an earlier page");
        assert!(!m.mark("root", 500, NOW), "the same page again");
        assert_eq!(m.read_at("Root"), Some(500));
        assert!(m.mark("root", 501, NOW));
        assert_eq!(m.read_at("root"), Some(501));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn a_mark_never_runs_ahead_of_this_device_s_clock() {
        let mut m = TopicMarks::default();
        // A post dated a week ahead: the mark stops at now.
        assert!(m.mark("root", NOW + 7 * 86_400, NOW));
        assert_eq!(m.read_at("root"), Some(NOW));
        assert!(!m.mark("root", NOW + 9, NOW), "still clamped: no move");
        assert!(m.mark("root", NOW + 9, NOW + 5), "the clock moved on");
        assert_eq!(m.read_at("root"), Some(NOW + 5));
    }

    #[test]
    fn only_the_most_recently_moved_marks_are_kept() {
        let mut m = TopicMarks::default();
        for i in 0..MAX_MARKS {
            assert!(m.mark(&format!("t{i}"), 100, NOW));
        }
        // Reading on in the oldest topic makes it the most recent.
        assert!(m.mark("t0", 200, NOW));
        assert!(m.mark("extra", 100, NOW));
        assert_eq!(m.len(), MAX_MARKS);
        assert_eq!(m.read_at("t0"), Some(200), "moved recently: kept");
        assert_eq!(m.read_at("t1"), None, "the least recently moved is dropped");
        assert_eq!(m.read_at("extra"), Some(100));
    }

    #[test]
    fn merging_another_tab_takes_the_later_mark_of_each_topic() {
        let mut mine = TopicMarks::default();
        mine.mark("a", 300, NOW);
        mine.mark("b", 100, NOW);
        let mut theirs = TopicMarks::default();
        theirs.mark("a", 200, NOW);
        theirs.mark("b", 150, NOW);
        theirs.mark("c", 50, NOW);
        assert!(mine.merge(&theirs));
        assert_eq!(mine.read_at("a"), Some(300), "never backwards");
        assert_eq!(mine.read_at("b"), Some(150));
        assert_eq!(mine.read_at("c"), Some(50));
        assert!(!mine.merge(&theirs), "nothing new the second time");
    }

    #[test]
    fn a_stored_copy_round_trips_and_is_sanitised_on_load() {
        let mut m = TopicMarks::default();
        m.mark("a", 300, NOW);
        m.mark("b", 100, NOW);
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(json, r#"[["a",300],["b",100]]"#);
        let back: TopicMarks = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
        // A copy written by a fast clock, with a duplicate and an upper-case
        // root, comes back within bounds.
        let odd = format!(r#"[["A",{}],["a",7],["b",9]]"#, NOW + 99);
        let clean = parse_stored(Some(&odd), NOW);
        assert_eq!(clean.read_at("a"), Some(NOW));
        assert_eq!(clean.read_at("b"), Some(9));
        assert_eq!(clean.len(), 2);
        assert!(parse_stored(None, NOW).is_empty());
        assert!(parse_stored(Some("not json"), NOW).is_empty());
    }

    #[test]
    fn the_read_mark_is_the_later_of_the_two_sources() {
        assert_eq!(later_mark(None, None), None);
        assert_eq!(later_mark(Some(5), None), Some(5));
        assert_eq!(later_mark(None, Some(7)), Some(7));
        assert_eq!(later_mark(Some(5), Some(7)), Some(7));
        assert_eq!(later_mark(Some(9), Some(7)), Some(9));
    }

    #[test]
    fn storage_keys_are_per_account() {
        assert_eq!(floor_key("ab"), "nostrbbs:topic_read_floor:v1:ab");
        assert!(!floor_key("ab").starts_with(STORAGE_KEY_PREFIX));
        assert_eq!(storage_key("ab"), "nostrbbs:topic_read:v1:ab");
        assert_ne!(storage_key("ab"), storage_key("cd"));
    }

    #[test]
    fn the_store_moves_a_mark_forward_only_and_wakes_readers_only_then() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let owner = Owner::new();
        owner.with(|| {
            let store = TopicReadStore::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let counter = runs.clone();
            let reader = Memo::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                store.read_at("root")
            });
            assert_eq!(reader.get_untracked(), None);
            store.mark("root", 500);
            assert_eq!(reader.get_untracked(), Some(500));
            let woken = runs.load(Ordering::SeqCst);
            // The page before, and the same page again: no move, no wake.
            store.mark("root", 300);
            store.mark("root", 500);
            assert_eq!(reader.get_untracked(), Some(500));
            assert_eq!(runs.load(Ordering::SeqCst), woken, "no recompute");
            store.mark("root", 600);
            assert_eq!(reader.get_untracked(), Some(600));
            // A post dated far ahead stops at this device's clock.
            store.mark("root", u64::MAX);
            let at = reader.get_untracked().unwrap();
            assert!(at >= 600 && at <= now_secs());
        });
    }
}
