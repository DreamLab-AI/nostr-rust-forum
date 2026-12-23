//! Account-scoped read progress and recent post receipts, shared by both clients.
//! Only the client sees event ids. The relay stores one NIP-44-to-self NIP-78
//! document per signer. A receipt can suppress a second alert without claiming
//! the post was read. Read receipts dominate alerts for the same post.

use super::{
    app_data as sync,
    notifications::use_notification_store,
    read_position::use_read_positions,
    topic_read::{now_secs, use_topic_read},
};
use crate::{auth::use_auth, relay::RelayConnection};
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod transport;
pub(crate) use transport::sign_out_flush;

const TAG: &str = "nostr-bbs/read-state/v1";
const PREFIX: &str = "nostrbbs:read-state:v1:";
const WEEK: u64 = 7 * 86400;
type Marks = BTreeMap<String, u64>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    // Only an explicit "mark all" advances this. Never export a new
    // browser's default lookback as a user action.
    floor: u64,
    topics: Marks,
    channels: Marks,
    // Event creation time and read flag. Presence alone means do not alert.
    posts: BTreeMap<String, (u64, bool)>,
}

fn newest<T>(map: &mut BTreeMap<String, T>, limit: usize, time: impl Fn(&T) -> u64) {
    if map.len() <= limit {
        return;
    }
    let mut order: Vec<_> = map.iter().map(|(k, v)| (time(v), k.clone())).collect();
    order.sort_unstable();
    for (_, key) in order.into_iter().take(map.len() - limit) {
        map.remove(&key);
    }
}

impl State {
    fn receipt(&mut self, id: &str, at: u64, read: bool) {
        self.posts
            .entry(id.to_ascii_lowercase())
            .and_modify(|(ts, r)| {
                *ts = (*ts).max(at);
                *r |= read;
            })
            .or_insert((at, read));
    }

    fn read(&self, id: &str, at: u64) -> bool {
        (self.floor != 0 && at <= self.floor) || self.posts.get(id).is_some_and(|p| p.1)
    }

    fn covered_by_topic(&self, event: &nostr_bbs_core::NostrEvent) -> bool {
        let root = nostr_bbs_sealed_original::reply_root_of(event).unwrap_or(&event.id);
        self.topics
            .get(root)
            .is_some_and(|at| *at >= event.created_at)
    }

    fn merge(&mut self, other: &Self, now: u64) {
        self.floor = self.floor.max(other.floor).min(now);
        for (ours, theirs) in [
            (&mut self.topics, &other.topics),
            (&mut self.channels, &other.channels),
        ] {
            for (id, at) in theirs {
                let t = ours.entry(id.clone()).or_default();
                *t = (*t).max(*at).min(now);
            }
        }
        for (id, (at, read)) in &other.posts {
            self.receipt(id, *at, *read);
        }
        self.prune(now);
    }

    fn prune(&mut self, now: u64) {
        use nostr_bbs_core::nip98::is_canonical_pubkey as valid;
        self.floor = self.floor.min(now);
        for marks in [&mut self.topics, &mut self.channels] {
            marks.retain(|id, ts| {
                *ts = (*ts).min(now);
                valid(id)
            });
        }
        self.posts.retain(|id, (ts, _)| {
            *ts = (*ts).min(now);
            valid(id) && *ts > self.floor && *ts >= now.saturating_sub(WEEK)
        });
        newest(&mut self.posts, 2000, |p| p.0);
        newest(&mut self.topics, 500, |t| *t);
        newest(&mut self.channels, 500, |t| *t);
    }

    // Reserve room for all three kinds of progress under the relay's
    // encrypted content limit. Free space goes to the most recent receipts.
    fn snapshot(&self, now: u64) -> Self {
        let mut out = self.clone();
        out.prune(now);
        newest(&mut out.channels, 32, |t| *t);
        let topics = out
            .topics
            .len()
            .min(460 - out.channels.len() - out.posts.len().min(280));
        newest(&mut out.topics, topics, |t| *t);
        newest(&mut out.posts, 460 - topics - out.channels.len(), |p| p.0);
        out
    }

    fn encode(&self) -> Result<String, sync::LocalOnlyReason> {
        let plain = serde_json::to_string(self).map_err(|_| sync::LocalOnlyReason::TooLarge)?;
        if plain.len() > sync::MAX_PLAINTEXT_BYTES {
            return Err(sync::LocalOnlyReason::TooLarge);
        }
        Ok(plain)
    }
}

fn load(owner: &str) -> State {
    use gloo::storage::{LocalStorage, Storage};
    LocalStorage::get(format!("{PREFIX}{owner}")).unwrap_or_default()
}

#[derive(Clone, Copy)]
pub struct ReadStateStore {
    topics: super::topic_read::TopicReadStore,
    notices: super::notifications::NotificationStoreV2,
    channels: super::channels::ChannelStore,
    positions: super::read_position::ReadPositionStore,
    owner: Memo<Option<String>>,
    current: RwSignal<Option<String>>,
    state: RwSignal<State>,
    ready: RwSignal<bool>,
    dirty: RwSignal<bool>,
}

impl ReadStateStore {
    fn active(self, owner: &str) -> bool {
        self.current.with_untracked(|o| o.as_deref() == Some(owner))
            && self.owner.with_untracked(|o| o.as_deref() == Some(owner))
    }

    fn update(self, delta: &State) {
        use gloo::storage::{LocalStorage, Storage};
        let Some(owner) = self.current.get_untracked().filter(|o| self.active(o)) else {
            return;
        };
        let now = now_secs();
        let mut next = self.state.get_untracked();
        next.merge(delta, now);
        if self.state.with_untracked(|s| s == &next) {
            return;
        }
        let stored = load(&owner);
        next.merge(&stored, now);
        if next != stored {
            let _ = LocalStorage::set(format!("{PREFIX}{owner}"), &next);
        }
        self.state.set(next);
        self.dirty.set(true);
    }

    /// Called after a readable page is painted, with original post ids.
    pub fn record(self, posts: impl IntoIterator<Item = (String, u64)>) {
        let mut delta = State::default();
        for (id, t) in posts {
            delta.receipt(&id, t, true);
        }
        if !delta.posts.is_empty() {
            self.update(&delta);
        }
    }

    /// A topic list alone is never proof that any of its replies were read.
    pub fn unread_count(self, events: &[nostr_bbs_core::NostrEvent], last_read: u64) -> u32 {
        let cutoff = now_secs().saturating_sub(WEEK);
        self.state.with(|s| {
            events
                .iter()
                .filter(|e| {
                    e.created_at > last_read
                        && !s.read(&e.id, e.created_at)
                        && crate::topics::board::is_board_post(e)
                        && (e.created_at >= cutoff || !s.covered_by_topic(e))
                })
                .count() as u32
        })
    }

    pub(super) fn waiting(self, owner: Option<&str>) -> bool {
        owner.is_some() && (self.current.get().as_deref() != owner || !self.ready.get())
    }

    pub(super) fn suppress(self, id: &str, at: u64) -> bool {
        self.state
            .with_untracked(|s| s.read(id, at) || s.posts.contains_key(id))
    }

    /// Only readable cards count. Quoted context, edits and locked placeholders
    /// must never create receipts for posts the reader hasn't been shown.
    pub fn record_page(
        self,
        root: Option<&nostr_bbs_core::NostrEvent>,
        cards: &[crate::topics::PageCard],
    ) {
        let mut shown = Vec::new();
        if let Some(root) = root.filter(|r| !super::channels::is_locked(r)) {
            shown.push((root.id.clone(), root.created_at));
        }
        for card in cards {
            if let crate::topics::PageCard::Post { reply, children } = card {
                shown.push((reply.id.clone(), reply.created_at));
                shown.extend(
                    children
                        .iter()
                        .map(|child| (child.id.clone(), child.created_at)),
                );
            }
        }
        self.record(shown);
    }

    /// Apply one account-wide boundary from the forum index or either bell.
    pub fn mark_all_read(self) {
        self.positions
            .mark_many_read(&self.channels.latest_message_per_channel());
        self.topics.mark_all_read();
        self.notices.mark_all_read();
        self.update(&State {
            floor: now_secs(),
            ..Default::default()
        });
    }
}

pub fn use_read_state() -> ReadStateStore {
    expect_context()
}

/// Install only after the per-account stores have been provided.
pub fn provide_read_state() {
    let owner = use_auth().pubkey();
    let store = ReadStateStore {
        owner,
        topics: use_topic_read(),
        notices: use_notification_store(),
        channels: super::channels::use_channel_store(),
        positions: use_read_positions(),
        current: RwSignal::new(None),
        state: RwSignal::new(State::default()),
        ready: RwSignal::new(false),
        dirty: RwSignal::new(false),
    };
    provide_context(store);
    let topics = store.topics;
    let channels = store.positions;
    let notices = store.notices;
    let subs = super::thread_subs::try_use_thread_subs();
    Effect::new(move |_| {
        let pk = owner.get();
        if pk == store.current.get_untracked() {
            return;
        }
        let mut state = pk.as_deref().map(load).unwrap_or_default();
        state.prune(now_secs());
        store.ready.set(false);
        store.current.set(pk);
        store.state.set(state);
        store.dirty.set(true);
    });
    // Bring old local data forward. Only visible post notices carry reliable
    // evidence of delivery. The old dedup FIFO also includes the user's own posts.
    Effect::new(move |_| {
        let Some(pk) = store.current.get() else {
            return;
        };
        let mut delta = State {
            topics: topics.export(&pk),
            channels: channels.read_timestamps().into_iter().collect(),
            ..Default::default()
        };
        if notices.owner.get().as_ref() == Some(&pk) {
            notices.items.with(|items| {
                for n in items {
                    if let Some(id) = n.id.strip_prefix("post:") {
                        delta.receipt(id, n.timestamp, n.read);
                    }
                }
            });
        }
        store.update(&delta);
    });
    Effect::new(move |_| {
        let Some(pk) = store.current.get() else {
            return;
        };
        let state = store.state.get();
        if !store.active(&pk) {
            return;
        }
        topics.apply(&pk, &state.topics, state.floor);
        if let Some(subs) = subs {
            for (key, mark) in subs.followed_markers() {
                let upto = state
                    .topics
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .max(state.floor);
                if upto > mark {
                    untrack(|| subs.mark_read(&key, upto));
                }
            }
        }
        let local = untrack(|| channels.read_timestamps());
        let advances: Vec<_> = state
            .channels
            .iter()
            .filter(|(id, t)| local.get(*id).copied().unwrap_or(0) < **t)
            .map(|(id, t)| (id.clone(), String::new(), *t))
            .collect();
        channels.mark_many_read(&advances);
        if notices.owner.get().as_ref() == Some(&pk) {
            let ids = notices.items.with(|items| {
                items
                    .iter()
                    .filter(|n| {
                        !n.read
                            && n.id
                                .strip_prefix("post:")
                                .is_some_and(|id| state.read(id, n.timestamp))
                    })
                    .map(|n| n.id.clone())
                    .collect()
            });
            notices.mark_read_ids(&ids);
        }
    });
    crate::utils::on_cross_tab_storage_prefix_write(PREFIX, move || {
        if let Some(pk) = store.current.get_untracked() {
            store.update(&load(&pk));
        }
    });
    transport::start(store, use_auth(), expect_context::<RelayConnection>());
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_800_000_000;
    fn key(n: usize) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn concurrent_devices_union_acknowledgements_without_marking_alerts_read() {
        let mut a = State::default();
        let mut b = State::default();
        a.receipt(&key(1), NOW, true);
        b.receipt(&key(1), NOW, false);
        b.receipt(&key(2), NOW, false);
        a.topics.insert(key(3), NOW - 1);
        b.topics.insert(key(3), NOW - 5);
        b.channels.insert(key(4), NOW);
        let before = a.clone();
        a.merge(&b, NOW);
        b.merge(&before, NOW);
        assert_eq!(a, b);
        assert_eq!(a.topics[&key(3)], NOW - 1);
        assert!(a.read(&key(1), NOW));
        assert!(!a.read(&key(2), NOW));
        assert!(a.posts.contains_key(&key(2)));
        assert!(!a.read(&key(5), NOW));
        a.merge(&b, NOW);
        assert_eq!(a, b);
    }

    #[test]
    fn mark_all_survives_late_writes_and_expiry() {
        let mut state = State {
            floor: NOW - 1,
            ..Default::default()
        };
        let mut late = State::default();
        late.receipt(&key(1), NOW - 2, false);
        late.receipt(&key(2), NOW, false);
        state.merge(&late, NOW);
        assert!(state.read(&key(1), NOW - 2));
        assert!(!state.read(&key(2), NOW));
        assert_eq!(state.posts.len(), 1);
        state.prune(NOW + WEEK + 1);
        assert!(state.posts.is_empty());
        assert_eq!(state.floor, NOW - 1);
    }

    #[test]
    fn bounded_snapshot_converges_and_fits_the_encrypted_relay_budget() {
        let mut state = State::default();
        for i in 0..2100 {
            state.receipt(&key(i), NOW - i as u64, false);
            state.channels.insert(key(i), NOW);
            state.topics.insert(key(i), NOW);
        }
        let snap = state.snapshot(NOW);
        assert_eq!(snap.posts.len(), 280);
        assert_eq!(snap.channels.len(), 32);
        assert_eq!(snap.topics.len(), 148);
        assert!(snap.posts.contains_key(&key(0)));
        assert!(sync::nip44_payload_len(snap.encode().unwrap().len()) <= sync::RELAY_CONTENT_CAP);
        assert_eq!(snap, snap.snapshot(NOW));
        assert_eq!(state.posts.len(), 2100);
    }

    #[test]
    fn future_timestamps_are_clamped_and_malformed_ids_never_get_exported() {
        let mut state = State::default();
        state.topics.insert(key(1), NOW + 1000);
        state.receipt("secret title", NOW, true);
        state.receipt(&key(4), NOW - WEEK - 1, true);
        let snap = state.snapshot(NOW);
        assert!(snap.posts.is_empty());
        assert_eq!(snap.topics[&key(1)], NOW);
        assert!(serde_json::from_str::<State>(r#"{"subs":[]}"#).is_err());
    }
}
