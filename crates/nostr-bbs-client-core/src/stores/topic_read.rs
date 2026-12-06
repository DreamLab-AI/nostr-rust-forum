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
//! Provide once at the app root with [`provide_topic_read`], after the auth
//! store, then read it anywhere with [`use_topic_read`].

use leptos::prelude::*;

use crate::stores::thread_subs::ThreadSubsStore;

/// Prefix of the per-account localStorage key; the signed-in pubkey (hex) is
/// appended.
pub const STORAGE_KEY_PREFIX: &str = "nostrbbs:topic_read:v1:";

/// The most topics whose mark is kept; beyond it the mark moved longest ago
/// is dropped (that topic then reopens on its last page). About 80 bytes
/// each, so the stored entry stays near 40 KiB at most.
pub const MAX_MARKS: usize = 500;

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
            owned: RwSignal::new(Owned::default()),
        }
    }

    /// The read mark of topic `root` (seconds): the creation time of the
    /// newest post the reader has been shown there. `None` for a topic
    /// never marked (or whose mark was dropped). Reactive.
    pub fn read_at(&self, root: &str) -> Option<u64> {
        self.owned.with(|o| o.marks.read_at(root))
    }

    /// Whether this account has seen the latest activity on this device.
    /// Section visits and subscription markers from other devices do not advance it.
    pub fn has_unseen(&self, root: &str, latest: u64) -> bool {
        self.read_at(root).is_none_or(|mark| latest > mark)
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

    /// Switch to `owner`'s marks (the signed-in pubkey, or `None`), loading
    /// what is stored for them. The previous account's marks leave memory.
    fn switch_owner(&self, owner: Option<String>) {
        if self.owned.with_untracked(|o| o.owner == owner) {
            return;
        }
        let marks = owner
            .as_deref()
            .map(|pk| load(pk, now_secs()))
            .unwrap_or_default();
        self.owned.set(Owned { owner, marks });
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
            let store = TopicReadStore::new();
            store.switch_owner(Some("alice".into()));
            let other_browser = TopicReadStore::new();
            assert!(store.has_unseen("a", 100));
            store.mark("a", 100);
            assert!(!store.has_unseen("a", 100));
            assert!(store.has_unseen("a", 101), "later page or new reply");
            assert!(store.has_unseen("b", 99), "unopened sibling");
            assert!(other_browser.has_unseen("a", 100));
            store.switch_owner(Some("bob".into()));
            assert!(store.has_unseen("a", 100));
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
