//! Notification store backed by localStorage with 7-day eviction.
//!
//! Provides `NotificationStore` via Leptos context. Any component can push
//! notifications which persist across page reloads and auto-evict after 7 days.
//!
//! ## Live wiring (#31)
//!
//! [`NotificationStoreV2::init_sync`] attaches reactive effects to the shared
//! [`ChannelStore`](crate::stores::channels::ChannelStore) so that new topics
//! (kind-40 channel creations) and new posts (kind-42 messages) generate
//! notifications automatically — no extra relay subscription is opened, the
//! existing channel-store subscriptions already stream every event.
//!
//! Suppression rules:
//! - never notify on the user's OWN events (author/subject == current pubkey),
//! - never notify on backlog (anything older than the per-pubkey sync baseline —
//!   a fresh baseline is stamped the first time each account logs in on a
//!   device, so a recovery-key login never inherits prior history),
//! - never notify twice for the same event id,
//! - never notify on a post the user has already read (its `created_at` is at
//!   or before the channel's last-read position).

use std::collections::{HashSet, VecDeque};

use gloo::events::EventListener;
use gloo::storage::{LocalStorage, Storage};
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsCast;

use crate::auth::use_auth;
use crate::stores::channels::use_channel_store;
use crate::stores::profile_cache::try_use_profile_cache;
use crate::stores::read_position::use_read_positions;
use crate::stores::zone_access::use_zone_access;
use crate::types::KeyRef;
use crate::utils::shorten_pubkey;
use crate::utils::web_storage::Area;

/// Prefix of the visible notification list. The owning pubkey is appended (see
/// [`items_key`]), exactly as for [`SYNC_STATE_KEY`], so a second account on a
/// shared browser never sees the previous account's notifications.
const ITEMS_KEY: &str = "nostrbbs:notifications";
/// Prefix for the per-pubkey producer sync state (baseline high-water mark +
/// already-notified event ids). The signed-in pubkey is appended (see
/// [`sync_state_key`]) so a different account logging in on the same device
/// (e.g. a recovery-key login) starts from a fresh baseline instead of
/// inheriting the previous user's history — the cause of the stale historical
/// join-notification backlog (#10/#12). A separate key from the visible list
/// also lets it survive the 7-day eviction of that list — otherwise a backlog
/// post would re-notify once its notification aged out (see [`SyncState`]).
const SYNC_STATE_KEY: &str = "nostrbbs:notif_sync";
/// Storage-key owner suffix used before a pubkey is known (anonymous browsing).
const ANON_OWNER: &str = "anon";
const MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
/// Cap on persisted dedup ids so the set can't grow without bound. Far above the
/// 100-notification visible cap; the oldest id is evicted first on overflow
/// ([`SeenIds`]).
const MAX_SEEN_IDS: usize = 2_000;
/// Cap on each persisted list of already-announced section and member ids
/// ([`SyncState::announced_channels`], [`SyncState::announced_members`]). Sections
/// and joins are rare next to posts, so this is generous; the oldest id is
/// evicted first on overflow.
const MAX_ANNOUNCED_IDS: usize = 1_000;

// -- Types --------------------------------------------------------------------

/// Category of notification for icon display and routing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationKind {
    Message,
    Mention,
    DM,
    JoinRequest,
    JoinApproved,
    EventRSVP,
    System,
}

/// A single notification entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notification {
    pub id: String,
    pub kind: NotificationKind,
    pub title: String,
    pub body: String,
    pub timestamp: u64,
    pub read: bool,
    pub link: Option<String>,
    /// The member key the body names, when it may show it abridged (a member
    /// with no profile name). The notification centre renders that abridged
    /// text as a click-to-copy key. Absent on notifications persisted before
    /// this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyRef>,
    /// Set on every notification built since post previews stopped carrying
    /// decrypted zone text. A post notification persisted before that (absent,
    /// so `false`) may hold such text in its body, and has the body replaced
    /// with `LEGACY_POST_BODY` when the list is loaded.
    #[serde(default)]
    pub preview_safe: bool,
}

/// Body given to a post notification persisted before previews stopped
/// carrying decrypted zone text: it cannot be told which zone it came from.
const LEGACY_POST_BODY: &str = "Open to read this message.";

/// Body of a post notification. For a message from an encrypted zone neither
/// its text (decrypted or not) nor its author reaches the notification list,
/// which is kept in LocalStorage and shown to a locked session: only the
/// channel name (also in the title) and, on the entry, the time.
fn post_body(author: &str, content: &str, channel: &str, encrypted: bool) -> String {
    if encrypted {
        format!("New encrypted message in {channel}")
    } else {
        format!("{author}: {}", post_preview(content))
    }
}

/// Where a notification came from: when, the stable dedup id of its source
/// event (if any), the member key its body may name, and whether it is a post
/// in a topic the member subscribed to (see [`level_admits`]).
struct Origin {
    timestamp: u64,
    dedup_id: Option<String>,
    key: Option<KeyRef>,
    followed: bool,
}

impl Origin {
    /// Now, with no dedup id and no key, not from a subscribed topic.
    fn now() -> Self {
        Self {
            timestamp: now_secs(),
            dedup_id: None,
            key: None,
            followed: false,
        }
    }
}

/// Serializable store persisted to localStorage.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedNotifications {
    items: Vec<Notification>,
}

/// Persisted producer state so notifications survive reloads correctly.
///
/// Two fields, both load-bearing for the "burst reader" workflow (log in, glance,
/// leave; come back later to genuine unread activity):
///
/// - `baseline`: the first-sync wall-clock floor for THIS account, captured once
///   and then persisted (per-pubkey) until the user clears storage. It exists
///   only to stop the first sync from dumping the entire channel history as
///   notifications. It is NOT reset to `now()` on the same account's later
///   logins — so a post that arrived while the user was away
///   (`created_at > baseline`) still qualifies (the burst-reader case). A
///   DIFFERENT account (recovery-key login) has no persisted state under its own
///   key, so it gets a fresh `now()` floor and never inherits this account's
///   history (#10/#12).
/// - `notified_ids`: event ids already turned into a notification. Persisted so
///   a still-on-relay backlog post is not re-notified after its visible
///   notification is evicted by the 7-day rule, and so a reload does not
///   re-announce everything. Bounded by [`MAX_SEEN_IDS`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SyncState {
    #[serde(default)]
    baseline: u64,
    #[serde(default)]
    notified_ids: Vec<String>,
    /// Section (kind-40) ids already turned into a "New section" notice,
    /// persisted so clearing the visible list does not bring the notice back
    /// on the next load. Absent in state stored by older builds.
    #[serde(default)]
    announced_channels: Vec<String>,
    /// Member pubkeys already turned into a "New member" notice (admins only),
    /// persisted for the same reason. Absent in state stored by older builds.
    #[serde(default)]
    announced_members: Vec<String>,
}

/// Insertion-ordered, capacity-bounded set of already-handled event ids.
///
/// Eviction is genuinely FIFO: the id inserted longest ago goes first, so the
/// ids dropped on overflow are always the ones least likely to still be on the
/// relay. (A bare `HashSet` evicts an arbitrary element.)
#[derive(Clone, Debug)]
struct SeenIds {
    order: VecDeque<String>,
    set: HashSet<String>,
    cap: usize,
}

impl SeenIds {
    fn with_cap(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
            cap,
        }
    }

    /// Rebuild from persisted ids, oldest first; later duplicates are ignored
    /// and an over-long list keeps its newest `cap` entries.
    fn from_ids<I: IntoIterator<Item = String>>(ids: I, cap: usize) -> Self {
        let mut seen = Self::with_cap(cap);
        for id in ids {
            seen.insert(id);
        }
        seen
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    /// Record `id`, evicting the oldest entry when full. Returns `false` if it
    /// was already present (its age is not refreshed).
    fn insert(&mut self, id: String) -> bool {
        if self.set.contains(&id) {
            return false;
        }
        while self.order.len() >= self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.set.remove(&old);
                }
                None => break,
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
        true
    }

    /// The ids, oldest first, for persistence.
    fn ids(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }
}

// -- Reactive store -----------------------------------------------------------

/// Reactive notification store, provided via context.
#[derive(Clone, Copy)]
pub struct NotificationStoreV2 {
    pub items: RwSignal<Vec<Notification>>,
    /// Set once `init_sync` has attached its effects, so the bell can call it
    /// idempotently from its (post-context) mount.
    synced: RwSignal<bool>,
    /// First-sync floor (UNIX secs) for the CURRENT account, loaded from /
    /// persisted to its per-pubkey storage key so it is stable across that
    /// account's logins. Only the first sync uses it to avoid dumping all
    /// history; thereafter the read-position is the real "already seen" signal.
    /// A different account gets its own fresh floor. See [`SyncState`].
    baseline: RwSignal<u64>,
    /// Pubkey whose sync state (baseline + dedup) is currently loaded. `None`
    /// until the resolver's first pass. Appended to [`SYNC_STATE_KEY`] so state
    /// is scoped per account; a change here (login / account switch) reloads the
    /// baseline and resets the dedup sets.
    pub(super) owner: RwSignal<Option<String>>,
    /// Channel ids already turned into a "new topic" notification (in-memory;
    /// channel creations are rare and the persisted `notified_ids` covers reload
    /// dedup for posts, which is where flooding matters).
    seen_channels: RwSignal<HashSet<String>>,
    /// Message event ids already turned into a "new post" notification. Seeded
    /// from the persisted [`SyncState::notified_ids`] on construction so dedup
    /// survives reloads and 7-day item eviction.
    seen_messages: RwSignal<SeenIds>,
    /// Section ids already announced, seeded from and persisted to
    /// [`SyncState::announced_channels`].
    announced_channels: RwSignal<SeenIds>,
    /// Member pubkeys already announced, seeded from and persisted to
    /// [`SyncState::announced_members`].
    announced_members: RwSignal<SeenIds>,
}

impl NotificationStoreV2 {
    fn new() -> Self {
        // The visible list AND the sync state are loaded per-pubkey by
        // `init_sync`'s resolver once auth resolves — not here, where the
        // signed-in account is not yet known.
        Self {
            items: RwSignal::new(Vec::new()),
            synced: RwSignal::new(false),
            baseline: RwSignal::new(0),
            owner: RwSignal::new(None),
            seen_channels: RwSignal::new(HashSet::new()),
            seen_messages: RwSignal::new(SeenIds::with_cap(MAX_SEEN_IDS)),
            announced_channels: RwSignal::new(SeenIds::with_cap(MAX_ANNOUNCED_IDS)),
            announced_members: RwSignal::new(SeenIds::with_cap(MAX_ANNOUNCED_IDS)),
        }
    }

    /// Number of unread notifications.
    pub fn unread_count(&self) -> Memo<usize> {
        let items = self.items;
        Memo::new(move |_| items.get().iter().filter(|n| !n.read).count())
    }

    /// Mark a single notification as read.
    pub fn mark_read(&self, id: &str) {
        let id = id.to_string();
        self.items.update(|list| {
            if let Some(n) = list.iter_mut().find(|n| n.id == id) {
                n.read = true;
            }
        });
        self.persist();
    }

    /// Mark the notifications with these ids read (ids compared
    /// case-insensitively), in one update and one save. Used when a
    /// subscribed thread is read, so its post notices clear with its unread
    /// count.
    pub fn mark_read_ids(&self, ids: &HashSet<String>) {
        if ids.is_empty() {
            return;
        }
        let hit = self.items.with_untracked(|list| {
            list.iter()
                .any(|n| !n.read && ids.contains(&n.id.to_ascii_lowercase()))
        });
        if !hit {
            return;
        }
        self.items.update(|list| {
            for n in list.iter_mut() {
                if ids.contains(&n.id.to_ascii_lowercase()) {
                    n.read = true;
                }
            }
        });
        self.persist();
    }

    /// Mark all notifications as read, and every subscribed topic with
    /// them, so the panel's numerals clear too (the reverse already holds:
    /// reading a topic marks its post notices read).
    pub fn mark_all_read(&self) {
        self.items.update(|list| {
            for n in list.iter_mut() {
                n.read = true;
            }
        });
        self.persist();
        if let Some(subs) = crate::stores::thread_subs::global_thread_subs() {
            subs.mark_all_read();
        }
    }

    /// Push a new notification.
    pub fn add(&self, kind: NotificationKind, title: &str, body: &str, link: Option<&str>) {
        self.add_at(kind, title, body, link, Origin::now());
    }

    /// Push a new notification whose body may name a member by their abridged
    /// key (`key.display`); the notification centre makes that text copyable.
    pub fn add_naming(
        &self,
        kind: NotificationKind,
        title: &str,
        body: &str,
        link: Option<&str>,
        key: KeyRef,
    ) {
        self.add_at(
            kind,
            title,
            body,
            link,
            Origin {
                key: Some(key),
                ..Origin::now()
            },
        );
    }

    /// Push a new notification carrying an explicit [`Origin`]. When
    /// `origin.dedup_id` is supplied and a notification with that id already
    /// exists, this is a no-op.
    fn add_at(
        &self,
        kind: NotificationKind,
        title: &str,
        body: &str,
        link: Option<&str>,
        origin: Origin,
    ) {
        let Origin {
            timestamp,
            dedup_id,
            key,
            followed,
        } = origin;
        // A sender controls the timestamp they put on a DM rumor or a post. A
        // future one would sort to the top and, because age is computed with
        // `saturating_sub`, never be evicted, pushing real history out of the
        // capped list. Clamp it to now.
        let timestamp = clamp_to_now(timestamp, now_secs());
        // Honour the user's notification level (#wire-settings). The level
        // gates which categories ever reach the store:
        //   None         -> nothing,
        //   MentionsOnly -> only @-mentions and direct-to-user events (DMs,
        //                   join approvals, RSVPs, system) — never generic
        //                   channel chatter,
        //   All          -> everything.
        // A post in a subscribed topic also passes MentionsOnly (see
        // `level_admits`).
        if !notice_allowed(&kind, followed) {
            return;
        }

        let id = match dedup_id {
            Some(id) => {
                if self
                    .items
                    .with_untracked(|list| list.iter().any(|n| n.id == id))
                {
                    return;
                }
                id
            }
            None => {
                // Random ID via js_sys (WASM-safe, no getrandom crate needed).
                let mut bytes = [0u8; 8];
                for b in bytes.iter_mut() {
                    *b = (js_sys::Math::random() * 256.0) as u8;
                }
                hex::encode(bytes)
            }
        };

        // Tier 0 (ADR-2023): also raise a system notification when the page is
        // hidden. Text is generic by design: it can appear on a lock screen.
        let local_alert = (
            system_text(&kind),
            format!("nbbs-local-{}", system_tag(&kind)),
            link.map(|l| l.trim_start_matches('/').to_string())
                .unwrap_or_default(),
            system_alert_allowed(&kind),
        );

        let notification = Notification {
            id,
            kind,
            title: title.to_string(),
            body: body.to_string(),
            timestamp,
            read: false,
            link: link.map(|s| s.to_string()),
            key,
            preview_safe: true,
        };

        self.items.update(|list| {
            list.insert(0, notification);
            // Keep the list time-ordered (newest first) even when backfilling
            // events that arrive out of order from the relay.
            list.sort_by_key(|b| std::cmp::Reverse(b.timestamp));
            // Cap at 100 notifications.
            if list.len() > 100 {
                list.truncate(100);
            }
        });
        self.persist();

        if local_alert.3 {
            crate::utils::push::show_local_if_hidden(
                &crate::utils::push::brand_label(),
                local_alert.0,
                &local_alert.2,
                &local_alert.1,
            );
        }
    }

    /// Whether a DM wrap has already been announced or settled as backlog, so
    /// the watcher can skip decrypting it.
    pub fn dm_settled(&self, wrap_id: &str) -> bool {
        self.seen_messages.with_untracked(|s| s.contains(wrap_id))
    }

    /// Remember a wrap that is no chat message, so the watcher does not open it
    /// again ([`dm_settled`](Self::dm_settled)).
    pub fn settle_wrap(&self, wrap_id: &str) {
        self.seen_messages.update(|s| {
            s.insert(wrap_id.to_string());
        });
        self.persist_sync_state();
    }

    /// Notify about a received direct message (Tier 0, ADR-2023).
    ///
    /// Called by the DM store for every gift wrap it successfully opens. The
    /// same gates as channel posts apply: never the user's own message, never
    /// history older than this account's sync baseline, and never twice for the
    /// same wrap (persisted, so a reload does not re-announce). `wrap_id` is the
    /// kind-1059 event id, which is stable across reloads.
    pub fn notify_dm(&self, wrap_id: &str, sender: &str, timestamp: u64, is_sent: bool) {
        // The sync floor is stamped when the bell mounts (`init_sync`). A wrap
        // that somehow arrives first must not be judged against floor 0, which
        // would announce the whole two-day lookback. Not burned: nothing is
        // decided yet.
        if self.baseline.get_untracked() == 0 {
            return;
        }
        let seen = self.seen_messages.with_untracked(|s| s.contains(wrap_id));
        let verdict = dm_verdict(is_sent, timestamp, self.baseline.get_untracked(), seen);
        // Not burned when the notification level would reject the message:
        // loosening the level later must still be able to announce it.
        let level_allows = notification_kind_allowed(&NotificationKind::DM);
        if should_burn(verdict.burn, verdict.notify, level_allows) {
            self.seen_messages.update(|s| {
                s.insert(wrap_id.to_string());
            });
            self.persist_sync_state();
        }
        if !verdict.notify {
            return;
        }
        self.add_at(
            NotificationKind::DM,
            "New direct message",
            &format!("From {}", author_display(sender)),
            Some(&format!("/dm/{sender}")),
            Origin {
                timestamp,
                dedup_id: Some(format!("dm:{wrap_id}")),
                key: Some(pubkey_ref(sender)),
                followed: false,
            },
        );
    }

    /// Clear all notifications.
    pub fn clear_all(&self) {
        self.items.set(Vec::new());
        self.persist();
    }

    /// Attach reactive effects that turn live relay traffic into notifications.
    ///
    /// Idempotent: safe to call from every render of the bell. Must be invoked
    /// AFTER `provide_channel_store` / `provide_read_positions` / `provide_auth`
    /// have run (the bell mounts inside the Layout, so by then all app-root
    /// context is available).
    ///
    /// Reads the channel store's `channels` (kind-40) and `channel_messages`
    /// (kind-42) reactive signals — no new relay subscription is opened.
    pub fn init_sync(&self) {
        if self.synced.get_untracked() {
            return;
        }
        self.synced.set(true);

        // Reconcile read-state across same-account tabs / PWA clients (once).
        self.init_cross_tab_sync();

        // Provisional floor: stamp `now` immediately so no producer effect ever
        // runs against baseline 0 (which would treat the entire channel history
        // as unread "new" activity and flood the bell). The per-pubkey resolver
        // below refines this to the signed-in account's own persisted baseline
        // once auth resolves.
        if self.baseline.get_untracked() == 0 {
            self.baseline.set(now_secs());
        }

        let store = *self;
        let channels_store = use_channel_store();
        let read_positions = use_read_positions();
        let auth = use_auth();
        let my_pubkey = auth.pubkey();
        // Captured here: the effects below cannot reach context later.
        let zone_keys = crate::zone_crypto::store::try_use_zone_key_store();
        // Subscribed topics (absent in an app that does not provide them).
        let thread_subs = crate::stores::thread_subs::try_use_thread_subs();

        // Join-effect dedup state, declared up-front so the resolver below can
        // reset it on an account switch. `known_profiles` holds pubkeys already
        // decided (notified, suppressed as backlog, or our own); `join_seeded`
        // guards the one-time backlog snapshot.
        let known_profiles: RwSignal<HashSet<String>> = RwSignal::new(HashSet::new());
        let join_seeded: RwSignal<bool> = RwSignal::new(false);
        // Loaded channel posts, read point-in-time by the join-alert effect to
        // tell a genuine first-time join from an existing member's profile edit
        // (both surface a post-baseline kind-0, so the timestamp alone cannot).
        let msgs_for_joins = channels_store.channel_messages;

        // -- Per-pubkey sync-state resolver (#10/#12) -------------------------
        // Baseline + dedup are persisted PER PUBKEY. A different account logging
        // in on this device (recovery-key login, shared browser) therefore
        // starts from a fresh `now` baseline and never inherits the previous
        // user's history — exactly what produced the backlog of stale historical
        // join notifications. For the SAME account across logins the persisted
        // baseline is reused, preserving the burst-reader behaviour (activity
        // that arrived while away still notifies). Tracks `my_pubkey` so it
        // re-runs when auth resolves or the account switches.
        Effect::new(move |_| {
            let owner_key = my_pubkey.get().unwrap_or_else(|| ANON_OWNER.to_string());
            if store.owner.get_untracked().as_deref() == Some(owner_key.as_str()) {
                return; // already loaded for this account
            }
            let state = load_sync_state(&owner_key);
            let owner_for_items = owner_key.clone();
            store.owner.set(Some(owner_key));
            // Reset per-account dedup so a switch never leaks the prior
            // account's "already seen" sets.
            store.seen_channels.set(HashSet::new());
            store.seen_messages.set(SeenIds::from_ids(
                state.notified_ids.iter().cloned(),
                MAX_SEEN_IDS,
            ));
            // The visible list is per-account too: swap in this owner's own.
            let items = load_from_storage(&owner_for_items);
            let mut channels =
                SeenIds::from_ids(state.announced_channels.iter().cloned(), MAX_ANNOUNCED_IDS);
            let mut members =
                SeenIds::from_ids(state.announced_members.iter().cloned(), MAX_ANNOUNCED_IDS);
            // State stored before the announced lists existed knows nothing of
            // notices already in the list; adopt them so clearing them sticks.
            let adopted = adopt_listed_notices(&items, &mut channels, &mut members);
            store.announced_channels.set(channels);
            store.announced_members.set(members);
            store.items.set(items);
            known_profiles.set(HashSet::new());
            join_seeded.set(false);
            if state.baseline == 0 {
                // First login for this account on this device: floor at now so
                // all pre-existing history is backlog, not a flood.
                store.baseline.set(now_secs());
                store.persist_sync_state();
            } else {
                store.baseline.set(state.baseline);
                if adopted {
                    store.persist_sync_state();
                }
            }
        });

        // -- New topics (kind-40 channel creation) ----------------------------
        let channels_sig = channels_store.channels;
        Effect::new(move |_| {
            // Tracked read: re-run once the per-pubkey baseline resolves.
            let baseline = store.baseline.get();
            let channels = channels_sig.get();
            for c in channels.iter() {
                if store.seen_channels.with_untracked(|s| s.contains(&c.id)) {
                    continue;
                }
                store.seen_channels.update(|s| {
                    s.insert(c.id.clone());
                });
                // Only notify on channels created after we started watching —
                // existing channels are backlog, not "new topics". ChannelMeta
                // carries no author pubkey, so OWN-topic suppression is not
                // possible here; backlog suppression already prevents notifying
                // on a channel the user made in a prior session (it predates
                // the baseline).
                if c.created_at <= baseline {
                    continue;
                }
                // A section already announced, even if its notice was cleared
                // or evicted since, never comes back.
                let announced = store.announced_channels.get_untracked();
                match notice_state(
                    &store.items.get_untracked(),
                    &announced,
                    &c.id,
                    TOPIC_NOTICE_PREFIX,
                ) {
                    NoticeState::Due => {}
                    // Picked up from another tab: record it so this tab's own
                    // saves keep it, then leave the existing notice alone.
                    NoticeState::ListedOnly => {
                        store.announced_channels.update(|s| {
                            s.insert(c.id.clone());
                        });
                        store.persist_sync_state();
                        continue;
                    }
                    NoticeState::Announced => continue,
                }
                let name = if c.name.is_empty() {
                    "a new section".to_string()
                } else {
                    c.name.clone()
                };
                store.add_at(
                    NotificationKind::Message,
                    "New section",
                    &format!("{} was created", name),
                    Some(&format!("/chat/{}", c.id)),
                    Origin {
                        timestamp: c.created_at,
                        dedup_id: Some(format!("{TOPIC_NOTICE_PREFIX}{}", c.id)),
                        key: None,
                        followed: false,
                    },
                );
                // Burn the id only if the level let the notice through, as for
                // posts: raising the level later must still announce it.
                if notification_kind_allowed(&NotificationKind::Message) {
                    store.announced_channels.update(|s| {
                        s.insert(c.id.clone());
                    });
                    store.persist_sync_state();
                }
            }
        });

        // -- New posts (kind-42 messages) -------------------------------------
        let reads = use_context::<super::read_state::ReadStateStore>();
        let messages_sig = channels_store.channel_messages;
        let channels_for_msgs = channels_store.channels;
        Effect::new(move |_| {
            // Tracked read: re-run once the per-pubkey baseline resolves.
            let baseline = store.baseline.get();
            let me = my_pubkey.get();
            if reads.is_some_and(|r| r.waiting(me.as_deref())) {
                return;
            }
            let msgs = messages_sig.get();
            // Channel id -> display name for the notification body.
            let names: std::collections::HashMap<String, String> = channels_for_msgs
                .with_untracked(|list| {
                    list.iter()
                        .map(|c| (c.id.clone(), c.name.clone()))
                        .collect()
                });
            // Read the read-position map ONCE per run (tracked: marking a channel
            // read re-runs this effect so the badge clears), then index per
            // channel below.
            let read_map = read_positions.read_timestamps();
            // Read markers of subscribed topics (tracked: subscribing or
            // reading a topic re-runs this effect).
            let followed = thread_subs
                .map(|s| s.followed_markers())
                .unwrap_or_default();
            // Whether this run recorded any newly-seen event id; if so we persist
            // the dedup set + baseline once at the end (not per event).
            let mut seen_changed = false;
            for (cid, events) in msgs.iter() {
                // Last-read position for this channel: posts at or before it are
                // already read and must not re-notify.
                let read_ts = read_map.get(cid).copied().unwrap_or(0);
                let channel_name = names
                    .get(cid)
                    .filter(|n| !n.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "a section".to_string());

                for event in events.iter() {
                    if me.is_some()
                        && reads.is_some_and(|r| r.suppress(&event.id, event.created_at))
                    {
                        continue;
                    }
                    if store
                        .seen_messages
                        .with_untracked(|s| s.contains(&event.id))
                    {
                        continue;
                    }

                    // Suppression model — see `post_is_notifiable`. Notify only
                    // on genuinely unread activity from someone else: unread
                    // in-channel (`> read_ts`), past the persisted first-sync
                    // floor (`> baseline`), and not the user's own.
                    // Computed up front because it is now an INPUT to the
                    // suppression decision, not merely a label: see
                    // `classify_post`'s `directed_at_me` note.
                    let mentions_me = me
                        .as_deref()
                        .map(|pk| event_mentions(event, pk))
                        .unwrap_or(false);

                    // A reply (not an edit) in a subscribed topic is judged by
                    // the topic's own read marker instead of the channel's:
                    // opening a section's topic list marks the whole channel
                    // read without showing a single reply.
                    let followed_read = followed_marker(event, &followed);
                    let verdict = classify_post(
                        &event.pubkey,
                        event.created_at,
                        me.as_deref(),
                        followed_read.unwrap_or(read_ts),
                        baseline,
                        mentions_me,
                    );

                    // ORDER MATTERS, and it used to be wrong.
                    //
                    // `seen_messages` is persisted (as `notified_ids`), so
                    // writing an id into it is a PERMANENT statement that this
                    // event has had its chance. The previous code inserted
                    // BEFORE evaluating notifiability, which meant any event the
                    // effect happened to observe during a transient bad state —
                    // auth not yet resolved, a provisional `now` baseline, read
                    // positions freshly clobbered — was burned in and could never
                    // notify again, on this reload or any future one. That is
                    // what turned a recoverable glitch into permanent silence,
                    // and it is the "ingress isn't working" report.
                    //
                    // So we only burn the id when the answer cannot change:
                    // either we are notifying now, or the event is rejected on a
                    // ground that is immutable (it is the user's own post, or it
                    // predates the sync floor, which only ever moves forward).
                    // A read-position rejection is left unburned; re-checking it
                    // on a later pass is cheap, and it means a corrected read
                    // position can still surface the reply.
                    //
                    // The notification LEVEL is the one mutable input left: a
                    // post that would notify but is rejected by the level
                    // (`MentionsOnly` vs a plain post, or `None`) is not burned,
                    // so loosening the level later can still surface it.
                    //
                    // `mentions_me` (computed above) also classifies the
                    // notification as `Mention` so it survives the MentionsOnly
                    // notification level; plain channel posts stay `Message` and
                    // are gated out under it.
                    //
                    // Precedence: a mention stays a mention; otherwise a post
                    // in a subscribed topic gets its own title (never the topic
                    // title, which this list would store unencrypted) and
                    // passes MentionsOnly; otherwise a plain message. One
                    // notice per event whichever it is: same dedup id.
                    let is_followed = followed_read.is_some();
                    let (kind, title) = if mentions_me {
                        (
                            NotificationKind::Mention,
                            format!("You were mentioned in {}", channel_name),
                        )
                    } else if is_followed {
                        (
                            NotificationKind::Message,
                            format!("New post in a subscribed topic in {}", channel_name),
                        )
                    } else {
                        (
                            NotificationKind::Message,
                            format!("New reply in {}", channel_name),
                        )
                    };
                    let followed_notice = is_followed && !mentions_me;
                    let level_allows = notice_allowed(&kind, followed_notice);
                    if should_burn(
                        verdict.is_permanent(),
                        verdict == PostVerdict::Notify,
                        level_allows,
                    ) {
                        store.seen_messages.update(|s| {
                            // Bounded FIFO: re-notifying a long-evicted post is
                            // far less bad than an unbounded set.
                            s.insert(event.id.clone());
                        });
                        seen_changed = true;
                    }

                    if verdict != PostVerdict::Notify {
                        continue;
                    }

                    let author = author_display(&event.pubkey);
                    // A zone message (its tags, or a restored sealed original
                    // the zone store recorded), or any post in an encrypted
                    // zone's channel.
                    let encrypted = crate::zone_crypto::is_zone_message(event)
                        || zone_keys.is_some_and(|z| {
                            z.encrypted_ids.with_untracked(|s| s.contains(&event.id))
                        })
                        || crate::zone_crypto::store::channel_zone(channels_store, cid)
                            .is_some_and(|(_, _, enc)| enc);
                    // Deep-link to the post itself: `/go/:event_id` resolves it
                    // to its thread and focuses it. `/chat/:channel_id` only
                    // reached the section's topic list, so a reply or mention
                    // landed the reader on a list and not the post. The link
                    // carries the post's channel (`?c=`): in an encrypted zone
                    // the relay holds only the envelope, under another id, so
                    // the jump page resolves the post from that channel.
                    store.add_at(
                        kind,
                        &title,
                        &post_body(&author, &event.content, &channel_name, encrypted),
                        Some(&crate::utils::post_link::post_link(event, cid)),
                        Origin {
                            timestamp: event.created_at,
                            dedup_id: Some(format!("post:{}", event.id)),
                            // The author key is persisted with the entry:
                            // left out for an encrypted zone, like the name.
                            key: (!encrypted).then(|| pubkey_ref(&event.pubkey)),
                            followed: followed_notice,
                        },
                    );
                }
            }
            // Persist the dedup set (and baseline) once per run if it grew, so
            // already-notified posts are not re-announced after a reload or once
            // their visible notification is evicted by the 7-day rule.
            if seen_changed {
                store.persist_sync_state();
            }
        });

        // -- New user profiles (admin-only join alerts) ----------------------
        // Watch the ProfileCache entries signal for kind-0 events from pubkeys
        // not previously known. Only fires for admin users.
        let zone_access = use_zone_access();
        if let Some(cache) = try_use_profile_cache() {
            let entries_sig = cache.entries;
            Effect::new(move |_| {
                // Tracked reads: re-run when admin status resolves, when the
                // per-pubkey baseline lands, when auth resolves (own-join
                // suppression) and on every new profile.
                if !zone_access.is_admin.get() {
                    return;
                }
                let baseline = store.baseline.get();
                if baseline == 0 {
                    return;
                }
                let me = my_pubkey.get();
                let entries = entries_sig.get();

                // One-time backlog snapshot (#10/#12): the first time we have a
                // resolved baseline as an admin, record every pubkey already
                // known to us as pre-existing WITHOUT notifying. This suppresses
                // the historical-member flood deterministically even when the
                // profile projection carries no per-member join timestamp.
                // Genuine joins that arrive AFTER this snapshot still notify —
                // that is the Carol-Chen case (#15).
                if !join_seeded.get_untracked() {
                    join_seeded.set(true);
                    known_profiles.update(|s| {
                        for pk in entries.keys() {
                            s.insert(pk.clone());
                        }
                    });
                    return;
                }

                for (pk, entry) in entries.iter() {
                    if known_profiles.with_untracked(|s| s.contains(pk)) {
                        continue;
                    }
                    // #8: never alert on our OWN join. Mark known so a later
                    // re-render can't resurface it.
                    if me.as_deref() == Some(pk.as_str()) {
                        known_profiles.update(|s| {
                            s.insert(pk.clone());
                        });
                        continue;
                    }
                    // A profile whose kind-0 predates the baseline is an existing
                    // member being lazily fetched now (e.g. the admin viewed
                    // their post), not a new join — suppress it. Marking known
                    // here is safe: a genuine NEW member's kind-0 is
                    // post-baseline, so it never lands in this branch on its
                    // first sighting. (The #15 dropped-join trap was the OLD
                    // order — mark-known BEFORE the backlog/own checks — which
                    // permanently suppressed a pubkey first seen as backlog even
                    // when its genuine, post-baseline join arrived later.)
                    if entry.fetched_at <= baseline {
                        known_profiles.update(|s| {
                            s.insert(pk.clone());
                        });
                        continue;
                    }
                    // A member who edited their display name/avatar after the
                    // baseline produces a post-baseline kind-0 that is
                    // indistinguishable, on timestamp alone, from a genuine
                    // first-time join (the #15 trap in reverse). Existing
                    // members betray themselves through activity: any post they
                    // authored predating the baseline proves they are not new.
                    // Point-in-time (untracked) scan of the loaded posts — when
                    // the admin views the member's post that post is loaded, so
                    // a long-standing member's pre-baseline history suppresses
                    // the false "joined" alert while a genuine join (no
                    // pre-baseline posts) still notifies.
                    let posted_before_baseline = msgs_for_joins.with_untracked(|by_channel| {
                        by_channel.values().any(|events| {
                            events.iter().any(|ev| {
                                ev.pubkey.as_str() == pk.as_str() && ev.created_at <= baseline
                            })
                        })
                    });
                    if posted_before_baseline {
                        known_profiles.update(|s| {
                            s.insert(pk.clone());
                        });
                        continue;
                    }
                    known_profiles.update(|s| {
                        s.insert(pk.clone());
                    });
                    // Announced before (and since cleared or evicted): never
                    // again, across reloads.
                    let announced = store.announced_members.get_untracked();
                    match notice_state(
                        &store.items.get_untracked(),
                        &announced,
                        pk,
                        JOIN_NOTICE_PREFIX,
                    ) {
                        NoticeState::Due => {}
                        // Picked up from another tab: record it so this tab's
                        // own saves keep it, then leave the notice alone.
                        NoticeState::ListedOnly => {
                            store.announced_members.update(|s| {
                                s.insert(pk.clone());
                            });
                            store.persist_sync_state();
                            continue;
                        }
                        NoticeState::Announced => continue,
                    }
                    let label = entry.best_label().unwrap_or_else(|| shorten_pubkey(pk));
                    store.add_at(
                        NotificationKind::JoinRequest,
                        "New member",
                        &format!("{} joined the forum", label),
                        Some("/admin"),
                        Origin {
                            timestamp: entry.fetched_at,
                            dedup_id: Some(format!("{JOIN_NOTICE_PREFIX}{pk}")),
                            key: Some(pubkey_ref(pk)),
                            followed: false,
                        },
                    );
                    if notification_kind_allowed(&NotificationKind::JoinRequest) {
                        store.announced_members.update(|s| {
                            s.insert(pk.clone());
                        });
                        store.persist_sync_state();
                    }
                }
            });
        }
    }

    /// Keep this tab's `items` in lock-step with any OTHER same-account client
    /// (a second tab, or the installed PWA open alongside a browser tab — under
    /// "remember me" / passkey every client auto-authenticates the same account
    /// off shared localStorage).
    ///
    /// Root cause of "mark all read keeps resetting" (multi-client clobber):
    /// each client holds its OWN in-memory `items`, but they share the single
    /// per-owner [`items_key`] entry with no reconciliation. Tab A marking all read
    /// persists `read:true`; a STALE tab B then persists its own `read:false`
    /// snapshot (on its next `mark_read` / `add` / producer write) and silently
    /// reverts the shared key back to unread. The `storage` event fires ONLY in
    /// the OTHER tabs when one writes localStorage, so on a write to our key we
    /// reload `items` from that authoritative snapshot — after which no client
    /// holds a stale list to clobber with. Load-only (never re-persists) so it
    /// can never echo into a cross-tab write loop.
    fn init_cross_tab_sync(&self) {
        let items = self.items;
        let owner = self.owner;
        let listener = EventListener::new(&gloo::utils::window(), "storage", move |event| {
            let changed = event
                .dyn_ref::<web_sys::StorageEvent>()
                .and_then(|e| e.key());
            let Some(owner) = owner.get_untracked() else {
                return;
            };
            if storage_change_is_ours(changed.as_deref(), &owner) {
                items.set(load_items_no_persist(&owner));
            }
        });
        // The store lives for the whole app session; keep the listener alive.
        listener.forget();
    }

    fn persist(&self) {
        // No owner yet (auth unresolved): there is no account to file the list
        // under, so keep it in memory only.
        let Some(owner) = self.owner.get_untracked() else {
            return;
        };
        let data = PersistedNotifications {
            items: self.items.get_untracked(),
        };
        let _ = LocalStorage::set(items_key(&owner), data);
    }

    /// Persist the producer sync state (baseline + already-handled ids) to the
    /// CURRENT account's per-pubkey localStorage key. No-op until the resolver
    /// has established an owner. Cheap; called at most once per effect run.
    ///
    /// The stored value is shared with every other tab of the account, and the
    /// `storage` listener deliberately ignores this key, so a plain overwrite
    /// would drop any id another tab recorded and this tab never processed
    /// (last writer wins). The id lists are therefore merged with what is
    /// stored ([`merge_sync_state`]) before writing, and this tab's in-memory
    /// sets adopt the merge, so the ids are also honoured here from now on.
    /// The baseline stays this tab's own. An unreadable stored value is
    /// replaced by the in-memory state, as before.
    fn persist_sync_state(&self) {
        let owner = match self.owner.get_untracked() {
            Some(o) => o,
            None => return,
        };
        let key = sync_state_key(&owner);
        let memory = SyncState {
            baseline: self.baseline.get_untracked(),
            notified_ids: self.seen_messages.with_untracked(|s| s.ids()),
            announced_channels: self.announced_channels.with_untracked(|s| s.ids()),
            announced_members: self.announced_members.with_untracked(|s| s.ids()),
        };
        let stored = LocalStorage::get::<SyncState>(&key).ok();
        let merged = merge_sync_state(stored.as_ref(), &memory);

        // Adopt the merge in memory without notifying: these sets feed no view,
        // and a notifying write from inside an effect that reads them could
        // re-trigger that effect.
        if merged.notified_ids != memory.notified_ids {
            self.seen_messages.update_untracked(|s| {
                *s = SeenIds::from_ids(merged.notified_ids.clone(), MAX_SEEN_IDS)
            });
        }
        if merged.announced_channels != memory.announced_channels {
            self.announced_channels.update_untracked(|s| {
                *s = SeenIds::from_ids(merged.announced_channels.clone(), MAX_ANNOUNCED_IDS)
            });
        }
        if merged.announced_members != memory.announced_members {
            self.announced_members.update_untracked(|s| {
                *s = SeenIds::from_ids(merged.announced_members.clone(), MAX_ANNOUNCED_IDS)
            });
        }
        let _ = LocalStorage::set(key, merged);
    }
}

// -- Context providers --------------------------------------------------------

/// Provide the notification store context. Call once near the app root.
///
/// The created store is also registered as the fallback singleton so that any
/// later context miss (see [`use_notification_store`]) resolves to *this* exact
/// instance rather than a divergent one — keeping the bell badge and the
/// notification center in lock-step on a single `items` signal.
pub fn provide_notification_store() {
    let store = NotificationStoreV2::new();
    FALLBACK_STORE.with(|cell| {
        *cell.borrow_mut() = Some(store);
    });
    provide_context(store);
}

/// Read the notification store from context.
///
/// Resolves the single store installed by [`provide_notification_store`] at the
/// app root. If `use_context` misses (it can, when called inside a transiently
/// re-created reactive owner such as the body of a toggling `<Show>` — the
/// notification center is rendered inside one), this falls back to a **single
/// process-wide instance**, not a fresh one per call.
///
/// Root cause (BUG: bell badge shows a count while the expanded center is
/// empty): the old fallback minted a *new* `NotificationStoreV2` — with its own
/// empty `items` signal — on every context miss. The bell resolved the real
/// (root) store, `init_sync` populated it and the badge counted its unread
/// items, but a consumer that fell through to a freshly-minted empty store
/// rendered nothing. Same invariant ("badge and list read one signal") but two
/// physical stores. Sharing one singleton on the fallback path guarantees every
/// consumer observes the same `items`, so the badge and list can never diverge.
pub fn use_notification_store() -> NotificationStoreV2 {
    if let Some(store) = use_context::<NotificationStoreV2>() {
        return store;
    }
    let store = fallback_singleton();
    // Re-provide into the current reactive subtree so descendants resolve it via
    // context directly (and we don't hit this path repeatedly).
    provide_context(store);
    store
}

thread_local! {
    /// Single shared store used only when context resolution misses, so all
    /// consumers still observe one set of reactive signals (see
    /// `use_notification_store`). On WASM the app is single-threaded.
    static FALLBACK_STORE: std::cell::RefCell<Option<NotificationStoreV2>> =
        const { std::cell::RefCell::new(None) };
}

fn fallback_singleton() -> NotificationStoreV2 {
    FALLBACK_STORE.with(|cell| {
        if let Some(store) = *cell.borrow() {
            return store;
        }
        let store = NotificationStoreV2::new();
        *cell.borrow_mut() = Some(store);
        store
    })
}

/// The process-wide store, for code that runs outside a reactive owner (the DM
/// store's spawned tasks). `None` before `provide_notification_store` ran.
pub fn global_notification_store() -> Option<NotificationStoreV2> {
    FALLBACK_STORE.with(|cell| *cell.borrow())
}

/// Outcome of the DM notification gate: whether to notify, and whether the wrap
/// id is now settled and belongs in the persisted dedup set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DmVerdict {
    notify: bool,
    burn: bool,
}

/// Decide whether a received DM notifies. The id is only burned when the
/// answer cannot change (own message, or older than the sync floor), or when it
/// notifies; the same rule as [`PostVerdict::is_permanent`].
fn dm_verdict(is_sent: bool, timestamp: u64, baseline: u64, already_seen: bool) -> DmVerdict {
    if already_seen {
        return DmVerdict {
            notify: false,
            burn: false,
        };
    }
    if is_sent || timestamp <= baseline {
        return DmVerdict {
            notify: false,
            burn: true,
        };
    }
    DmVerdict {
        notify: true,
        burn: true,
    }
}

/// Whether `kind` may be raised as an OS-level alert while the page is hidden.
/// Generic channel chatter (`Message`) stays in-app: it mirrors the server push
/// defaults, where new posts are opt-in, and under the default "All" level it
/// would otherwise buzz for every post in every channel.
fn system_alert_allowed(kind: &NotificationKind) -> bool {
    !matches!(kind, NotificationKind::Message)
}

/// A notification cannot be from the future: clamp `timestamp` to `now`.
fn clamp_to_now(timestamp: u64, now: u64) -> u64 {
    timestamp.min(now)
}

/// Generic body for the system notification of `kind`. Never message content:
/// lock screens show it.
fn system_text(kind: &NotificationKind) -> &'static str {
    match kind {
        NotificationKind::DM => "New direct message",
        NotificationKind::Mention => "You were mentioned",
        NotificationKind::Message => "New activity",
        NotificationKind::JoinRequest => "New membership request",
        NotificationKind::JoinApproved => "Your membership was approved",
        NotificationKind::EventRSVP => "Event update",
        NotificationKind::System => "New notice",
    }
}

/// Per-kind tag so a burst of one kind collapses into one system notification.
fn system_tag(kind: &NotificationKind) -> &'static str {
    match kind {
        NotificationKind::DM => "dm",
        NotificationKind::Mention => "mention",
        NotificationKind::Message => "message",
        NotificationKind::JoinRequest => "join",
        NotificationKind::JoinApproved => "approved",
        NotificationKind::EventRSVP => "rsvp",
        NotificationKind::System => "system",
    }
}

// -- Helpers ------------------------------------------------------------------

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Id prefix of "New section" notices (`topic:<channel id>`).
const TOPIC_NOTICE_PREFIX: &str = "topic:";
/// Id prefix of admin "New member" notices (`join:<pubkey>`).
const JOIN_NOTICE_PREFIX: &str = "join:";

/// Where a section or member notice stands, as seen by one tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoticeState {
    /// Neither announced nor listed: the notice must be raised.
    Due,
    /// Already in the visible list but not yet in the announced set. This is
    /// what a second tab sees when the storage listener delivered the notice
    /// from the first: nothing to raise, but the id must still be recorded, or
    /// this tab's next sync-state save omits it and Clear + reload revives it.
    ListedOnly,
    /// Recorded in the persisted announced set: never raised again.
    Announced,
}

/// Classify the section or member `subject` (notice id = `prefix` + `subject`).
///
/// The persisted `announced` set is what keeps a cleared or 7-day-evicted
/// notice from being announced again; the visible list covers notices this tab
/// has not recorded yet.
fn notice_state(
    items: &[Notification],
    announced: &SeenIds,
    subject: &str,
    prefix: &str,
) -> NoticeState {
    if announced.contains(subject) {
        return NoticeState::Announced;
    }
    let id = format!("{prefix}{subject}");
    if items.iter().any(|n| n.id == id) {
        NoticeState::ListedOnly
    } else {
        NoticeState::Due
    }
}

/// Record the section and member notices already in `items` as announced.
///
/// Sync state written before the announced lists existed is empty, yet its
/// owner's visible list may hold `topic:` and `join:` notices; without this
/// they would be announced once more after being cleared. Returns whether any
/// id was newly recorded, so the caller knows to persist.
fn adopt_listed_notices(
    items: &[Notification],
    channels: &mut SeenIds,
    members: &mut SeenIds,
) -> bool {
    let mut adopted = false;
    for n in items {
        if let Some(id) = n.id.strip_prefix(TOPIC_NOTICE_PREFIX) {
            adopted |= channels.insert(id.to_string());
        } else if let Some(id) = n.id.strip_prefix(JOIN_NOTICE_PREFIX) {
            adopted |= members.insert(id.to_string());
        }
    }
    adopted
}

/// Merge the sync state stored for an account with this tab's in-memory state.
///
/// Another tab of the same account may have recorded ids this tab never saw;
/// the `storage` listener ignores the sync-state key, so without a merge the
/// next save from this tab would silently drop them. Each id list becomes the
/// union, stored ids first (they are older), then this tab's ids not already
/// present, in order; when the union exceeds its cap the oldest entries go,
/// exactly as [`SeenIds`] evicts. The baseline is always this tab's own. With
/// no readable stored state the result is the in-memory state, unchanged.
/// Merging twice gives the same result as merging once.
fn merge_sync_state(stored: Option<&SyncState>, memory: &SyncState) -> SyncState {
    fn union(stored: &[String], memory: &[String], cap: usize) -> Vec<String> {
        SeenIds::from_ids(stored.iter().chain(memory).cloned(), cap).ids()
    }
    let Some(stored) = stored else {
        return memory.clone();
    };
    SyncState {
        baseline: memory.baseline,
        notified_ids: union(&stored.notified_ids, &memory.notified_ids, MAX_SEEN_IDS),
        announced_channels: union(
            &stored.announced_channels,
            &memory.announced_channels,
            MAX_ANNOUNCED_IDS,
        ),
        announced_members: union(
            &stored.announced_members,
            &memory.announced_members,
            MAX_ANNOUNCED_IDS,
        ),
    }
}

/// Compute the per-pubkey localStorage key for the producer sync state.
fn sync_state_key(owner: &str) -> String {
    format!("{}:{}", SYNC_STATE_KEY, owner)
}

/// Load the persisted producer sync state for `owner`, tolerating absence and
/// schema drift (returns the default — baseline 0, empty set — on any parse
/// failure, so a corrupt or missing blob just means "first sync" rather than a
/// crash).
fn load_sync_state(owner: &str) -> SyncState {
    LocalStorage::get::<SyncState>(&sync_state_key(owner)).unwrap_or_default()
}

/// Pure suppression predicate for a kind-42 post (extracted so it is unit
/// testable without a DOM). Returns `true` when the post represents genuine,
/// unseen activity that should raise a notification.
///
/// A post is notifiable iff ALL hold:
/// - it is not the user's own (`author != me`),
/// - it is unread in its channel (`created_at > read_ts`) — the canonical
///   timestamp read-model,
/// - it is newer than the first-ever-sync floor (`created_at > baseline`), which
///   only suppresses pre-first-visit history because `baseline` is persisted and
///   never reset between sessions.
///
/// De-dup against already-notified ids is handled by the caller's persisted
/// `seen_messages` set, not here.
/// Thin compatibility wrapper over [`classify_post`], kept because the
/// suppression model's truth table is asserted against it. Production code
/// calls `classify_post` directly, because it needs the verdict's DURABILITY
/// (see `PostVerdict`), not merely a boolean.
#[cfg(test)]
fn post_is_notifiable(
    author: &str,
    created_at: u64,
    me: Option<&str>,
    read_ts: u64,
    baseline: u64,
) -> bool {
    classify_post(author, created_at, me, read_ts, baseline, false) == PostVerdict::Notify
}

/// Why a post was or was not turned into a notification.
///
/// The distinction that matters is not notify-vs-not, it is whether the answer
/// can ever CHANGE. `seen_messages` is persisted, so recording an id there is a
/// permanent statement; doing that for a rejection that might later be reversed
/// silences the post forever. See the call site for the bug this prevents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PostVerdict {
    /// Raise a notification. Terminal: it has had its chance.
    Notify,
    /// The viewer wrote it. Immutable — authorship never changes.
    OwnPost,
    /// Older than the persisted first-sync floor. Immutable in practice: the
    /// baseline only ever moves forward, so this can never become notifiable.
    BeforeBaseline,
    /// At or before the channel's read position. NOT recorded as seen: read
    /// positions are written by render-time effects and can be wrong, so a
    /// cheap re-check on a later pass is worth more than a permanent veto.
    AlreadyRead,
}

impl PostVerdict {
    /// Whether this verdict should be burned into the persisted dedup set.
    fn is_permanent(self) -> bool {
        matches!(
            self,
            PostVerdict::Notify | PostVerdict::OwnPost | PostVerdict::BeforeBaseline
        )
    }
}

/// Classify a post for notification purposes.
///
/// Order is deliberate: authorship first (cheapest and most absolute), then the
/// sync floor, then the read position — so the most durable reason wins and a
/// post is not filed under a reversible verdict when an irreversible one
/// applies.
fn classify_post(
    author: &str,
    created_at: u64,
    me: Option<&str>,
    read_ts: u64,
    baseline: u64,
    directed_at_me: bool,
) -> PostVerdict {
    if let Some(pk) = me {
        if author == pk {
            return PostVerdict::OwnPost;
        }
    }
    if created_at <= baseline {
        return PostVerdict::BeforeBaseline;
    }
    // A post DIRECTED AT ME skips the read-position gate.
    //
    // This is the "ingress particularly" half of the reply/unread report. The
    // read position is per CHANNEL, but a channel holds many topics, and it is
    // stamped to the channel's newest message by render-time effects — opening a
    // section's topic-title list (`pages/section.rs`) marks every reply in every
    // topic of that section read, having shown the reader nothing but titles.
    // A reply to your post in a topic you never opened was therefore
    // `created_at <= read_ts` before you could ever see it, and silently
    // suppressed.
    //
    // Channel-read and I-have-seen-this-reply are simply different claims. A
    // p-tag means someone addressed this to you by name — a forum reply always
    // p-tags the topic author, and the per-post Reply affordance additionally
    // p-tags the immediate parent's author — so it is the strongest signal the
    // client has that a channel-wide "read" does not cover this event.
    //
    // The baseline and own-post gates still apply: this widens ingress, it does
    // not open a backfill floodgate, and it cannot notify you about yourself.
    if directed_at_me {
        return PostVerdict::Notify;
    }
    if created_at <= read_ts {
        return PostVerdict::AlreadyRead;
    }
    PostVerdict::Notify
}

/// Whether a notification of `kind` is allowed under the persisted
/// `notification_level` preference (#wire-settings).
///
/// - `None`: nothing is allowed.
/// - `MentionsOnly`: only `Mention` plus inherently direct-to-user categories
///   (`DM`, `JoinRequest`, `JoinApproved`, `EventRSVP`, `System`) — generic
///   channel `Message` traffic (new topics / new posts) is suppressed.
/// - `All`: everything is allowed.
fn notification_kind_allowed(kind: &NotificationKind) -> bool {
    notice_allowed(kind, false)
}

/// [`notification_kind_allowed`] for a notice that may be a post in a topic
/// the member subscribed to (`followed`).
fn notice_allowed(kind: &NotificationKind, followed: bool) -> bool {
    level_admits(
        crate::stores::preferences::notification_level_pref(),
        kind,
        followed,
    )
}

/// Whether notification level `level` lets a notice of `kind` through.
///
/// A post in a subscribed topic (`followed`) is let through by
/// `MentionsOnly` as well as `All`: subscribing is the member asking for that
/// topic by name, which is what `MentionsOnly` keeps (mentions and other
/// notices addressed to the member), not the generic channel chatter it
/// drops. `None` still lets nothing through.
fn level_admits(
    level: crate::stores::preferences::NotificationLevel,
    kind: &NotificationKind,
    followed: bool,
) -> bool {
    use crate::stores::preferences::NotificationLevel;
    match level {
        NotificationLevel::All => true,
        NotificationLevel::None => false,
        NotificationLevel::MentionsOnly => followed || !matches!(kind, NotificationKind::Message),
    }
}

/// The read marker of the subscribed topic `event` replies to, if it replies
/// to one and is not an edit: the gate a subscribed-topic notice uses in place
/// of the channel's read position.
fn followed_marker(
    event: &nostr_bbs_core::NostrEvent,
    followed: &std::collections::HashMap<String, u64>,
) -> Option<u64> {
    // A still-locked sealed envelope names the migrator, not the author, so
    // it cannot be judged as a subscribed-topic post until it opens.
    if followed.is_empty()
        || crate::topics::thread::edit_target_of(event).is_some()
        || nostr_bbs_sealed_original::parse_sealed(&event.tags).is_some()
    {
        return None;
    }
    let root = nostr_bbs_sealed_original::reply_root_of(event)?.to_ascii_lowercase();
    followed.get(&root).copied()
}

/// Whether `event` @-mentions `pubkey` — i.e. carries a `p` tag whose value is
/// that pubkey (NIP-10 mention convention; also how typed @-mentions in posts
/// are tagged). Case-insensitive hex compare.
fn event_mentions(event: &nostr_bbs_core::NostrEvent, pubkey: &str) -> bool {
    event
        .tags
        .iter()
        .any(|tag| tag.len() >= 2 && tag[0] == "p" && tag[1].eq_ignore_ascii_case(pubkey))
}

/// The key a notification names, abridged the way [`author_display`] and the
/// join label fall back to it.
fn pubkey_ref(pubkey: &str) -> KeyRef {
    KeyRef {
        full: pubkey.to_string(),
        display: shorten_pubkey(pubkey),
    }
}

/// Resolve a pubkey to a human display name, falling back to a shortened hex.
fn author_display(pubkey: &str) -> String {
    if let Some(cache) = try_use_profile_cache() {
        if let Some(entry) = cache.lookup(pubkey) {
            if let Some(name) = entry.display_name.filter(|s| !s.is_empty()) {
                return name;
            }
            if let Some(name) = entry.name.filter(|s| !s.is_empty()) {
                return name;
            }
        }
    }
    shorten_pubkey(pubkey)
}

/// Trim a post body to a short single-line preview for the notification list.
fn post_preview(content: &str) -> String {
    let cleaned: String = crate::utils::sealed_attachment::name_sealed_links(content)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    const MAX: usize = 80;
    if cleaned.chars().count() > MAX {
        let truncated: String = cleaned.chars().take(MAX).collect();
        format!("{}…", truncated)
    } else {
        cleaned
    }
}

/// Storage key of `owner`'s visible notification list.
fn items_key(owner: &str) -> String {
    format!("{}:{}", ITEMS_KEY, owner)
}

/// Whether to record an id in the persisted dedup set. `permanent` is "the
/// verdict can never change"; a verdict that WOULD notify but is refused by the
/// mutable notification level must stay unburned so a looser level can still
/// announce it later.
fn should_burn(permanent: bool, would_notify: bool, level_allows: bool) -> bool {
    permanent && (!would_notify || level_allows)
}

/// Remove the persisted notification lists on logout: `pubkey`'s own, the
/// anonymous one, and the pre-scoping global key (whose owner is unknowable).
/// The next account to sign in on this browser therefore starts empty. The
/// per-pubkey sync state is deliberately kept — it is the same account's
/// baseline and dedup history, not content a successor could read.
pub fn clear_persisted_for_logout(pubkey: Option<&str>) {
    if let Some(pk) = pubkey {
        Area::Local.remove(&items_key(pk));
    }
    Area::Local.remove(&items_key(ANON_OWNER));
    Area::Local.remove(ITEMS_KEY);
}

/// Whether a `storage` event on `changed_key` should reload the notification
/// list of `owner`: a targeted write to OUR per-owner [`items_key`], or a
/// whole-storage clear (`None`, e.g. `localStorage.clear()` on logout in
/// another tab). Any other key (e.g. the sync state, or another account's list)
/// is irrelevant to the visible list.
/// Extracted pure so the cross-tab dispatch is unit-testable without a DOM.
fn storage_change_is_ours(changed_key: Option<&str>, owner: &str) -> bool {
    match changed_key {
        None => true,
        Some(k) => k == items_key(owner),
    }
}

/// Parse the persisted notification list WITHOUT re-persisting it — the
/// read-only path used by the cross-tab `storage` handler ([`NotificationStoreV2::init_cross_tab_sync`]).
/// Re-persisting here would bounce a fresh `storage` event back to the other
/// tabs; mirrors [`load_from_storage`] minus the migration write-back.
fn load_items_no_persist(owner: &str) -> Vec<Notification> {
    let now = now_secs();
    match LocalStorage::get::<serde_json::Value>(items_key(owner)) {
        Ok(value) => parse_persisted_items(&value, now),
        Err(_) => Vec::new(),
    }
}

/// Load notifications from localStorage, evicting entries older than 7 days and
/// dropping any that fail to deserialize against the current schema.
///
/// Defensive against schema drift (BUG: count-but-not-render): a notification
/// written by an older build (e.g. a `NotificationKind` variant that no longer
/// exists, or a renamed field) must NOT poison the whole list. Strict
/// `LocalStorage::get::<PersistedNotifications>()` fails the *entire* blob on one
/// bad entry, so we parse leniently — element by element — and keep only the
/// entries that map cleanly onto the current `Notification` schema. The migrated
/// (cleaned) list is written straight back so the drift heals on first load.
fn load_from_storage(owner: &str) -> Vec<Notification> {
    let now = now_secs();
    let key = items_key(owner);

    // Parse leniently: read the raw JSON value, then deserialize each item on its
    // own so a single legacy/corrupt entry is dropped rather than blanking all.
    let items: Vec<Notification> = match LocalStorage::get::<serde_json::Value>(&key) {
        Ok(value) => parse_persisted_items(&value, now),
        Err(_) => Vec::new(),
    };

    // Persist the cleaned/evicted/migrated list back.
    let _ = LocalStorage::set(
        &key,
        PersistedNotifications {
            items: items.clone(),
        },
    );
    items
}

/// A post notification persisted before [`Notification::preview_safe`]
/// existed may carry decrypted zone text: its body is replaced. Others pass
/// through.
fn redact_legacy_preview(mut n: Notification) -> Notification {
    if !n.preview_safe && n.link.as_deref().is_some_and(|l| l.starts_with("/go/")) {
        n.body = LEGACY_POST_BODY.to_string();
        n.key = None;
    }
    n.preview_safe = true;
    n
}

/// Lenient, per-item parse of the persisted `{ "items": [...] }` blob.
///
/// Each element is deserialized independently: entries that don't match the
/// current [`Notification`] schema (legacy variant, missing/renamed field) are
/// dropped rather than failing the whole list, and anything older than 7 days is
/// evicted. Extracted from [`load_from_storage`] so it is unit-testable without
/// a DOM.
fn parse_persisted_items(value: &serde_json::Value, now: u64) -> Vec<Notification> {
    value
        .get("items")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| serde_json::from_value::<Notification>(item.clone()).ok())
                .filter(|n| now.saturating_sub(n.timestamp) < MAX_AGE_SECS)
                .map(redact_legacy_preview)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── Verdict durability (the "ingress isn't working" regression) ─────────
    //
    // The bug was not in WHETHER a post notifies — `post_is_notifiable` was
    // already correct and already tested. It was that the producer recorded the
    // event in the PERSISTED dedup set before asking, so a rejection made under
    // transient bad state became permanent. These tests pin the durability
    // classification that fix depends on.

    #[test]
    fn a_read_position_rejection_is_not_permanent() {
        // THE regression. Read positions are written by render-time effects and
        // can be wrong (opening a section index used to stamp every topic in it
        // as read). If such a rejection burned the id, the reply could never
        // notify again — on this reload or any future one. It must stay
        // re-checkable.
        let v = classify_post(
            OTHER,
            100,
            Some(ME),
            /* read_ts */ 200,
            /* baseline */ 0,
            false,
        );
        assert_eq!(v, PostVerdict::AlreadyRead);
        assert!(
            !v.is_permanent(),
            "a read-position rejection must remain re-checkable"
        );
    }

    #[test]
    fn own_posts_and_pre_baseline_posts_are_permanent() {
        // Both grounds are immutable — authorship never changes, and the sync
        // floor only moves forward — so burning the id is safe and saves the
        // producer from re-evaluating them on every pass.
        let own = classify_post(ME, 500, Some(ME), 0, 0, false);
        assert_eq!(own, PostVerdict::OwnPost);
        assert!(own.is_permanent());

        let old = classify_post(OTHER, 100, Some(ME), 0, /* baseline */ 200, false);
        assert_eq!(old, PostVerdict::BeforeBaseline);
        assert!(old.is_permanent());
    }

    #[test]
    fn a_notified_post_is_permanent() {
        let v = classify_post(OTHER, 500, Some(ME), 100, 100, false);
        assert_eq!(v, PostVerdict::Notify);
        assert!(v.is_permanent(), "we notified; it has had its chance");
    }

    #[test]
    fn authorship_beats_a_reversible_rejection() {
        // Ordering matters: an own post that is ALSO before the read position
        // must be filed under the immutable reason, not the reversible one, or
        // the producer re-evaluates the user's own posts forever.
        let v = classify_post(ME, 100, Some(ME), 200, 0, false);
        assert_eq!(v, PostVerdict::OwnPost);
        assert!(v.is_permanent());
    }

    #[test]
    fn baseline_beats_read_position() {
        // Same principle one level down: pre-baseline is immutable, read
        // position is not, so pre-baseline must win when both apply.
        let v = classify_post(
            OTHER,
            100,
            Some(ME),
            /* read */ 150,
            /* baseline */ 150,
            false,
        );
        assert_eq!(v, PostVerdict::BeforeBaseline);
        assert!(v.is_permanent());
    }

    #[test]
    fn dm_verdict_notifies_only_fresh_messages_from_others() {
        let v = dm_verdict(false, 200, 100, false);
        assert_eq!(
            v,
            DmVerdict {
                notify: true,
                burn: true
            }
        );
        assert!(!dm_verdict(true, 200, 100, false).notify, "own message");
        assert!(
            !dm_verdict(false, 100, 100, false).notify,
            "at the baseline is backlog"
        );
        assert!(
            !dm_verdict(false, 50, 100, false).notify,
            "before the baseline"
        );
        assert_eq!(
            dm_verdict(false, 200, 100, true),
            DmVerdict {
                notify: false,
                burn: false
            },
            "already announced: nothing to do"
        );
    }

    #[test]
    fn only_addressed_kinds_raise_system_alerts() {
        assert!(!system_alert_allowed(&NotificationKind::Message));
        for k in [
            NotificationKind::DM,
            NotificationKind::Mention,
            NotificationKind::JoinRequest,
            NotificationKind::JoinApproved,
            NotificationKind::EventRSVP,
            NotificationKind::System,
        ] {
            assert!(system_alert_allowed(&k), "{k:?}");
        }
    }

    #[test]
    fn future_timestamps_are_clamped_to_now() {
        assert_eq!(clamp_to_now(5_000, 1_000), 1_000, "far future");
        assert_eq!(clamp_to_now(u64::MAX, 1_000), 1_000);
        assert_eq!(clamp_to_now(900, 1_000), 900, "the past is untouched");
        assert_eq!(clamp_to_now(1_000, 1_000), 1_000);
    }

    #[test]
    fn system_text_never_carries_content_and_tags_are_distinct() {
        let kinds = [
            NotificationKind::Message,
            NotificationKind::Mention,
            NotificationKind::DM,
            NotificationKind::JoinRequest,
            NotificationKind::JoinApproved,
            NotificationKind::EventRSVP,
            NotificationKind::System,
        ];
        let tags: std::collections::HashSet<_> = kinds.iter().map(system_tag).collect();
        assert_eq!(tags.len(), kinds.len());
        for k in &kinds {
            let t = system_text(k);
            assert!(t.len() < 40 && !t.contains(':'), "{t}");
        }
    }

    #[test]
    fn a_reply_addressed_to_me_survives_a_channel_wide_read_position() {
        // THE "ingress particularly" regression. Opening a section's
        // topic-title list stamps the WHOLE channel read, so a reply to my post
        // in a topic I never opened arrives already `created_at <= read_ts`.
        // Being p-tagged means it was addressed to me by name, which a
        // channel-wide read position does not speak to.
        let suppressed = classify_post(OTHER, 100, Some(ME), /* read */ 900, 0, false);
        assert_eq!(suppressed, PostVerdict::AlreadyRead);

        let directed = classify_post(OTHER, 100, Some(ME), /* read */ 900, 0, true);
        assert_eq!(
            directed,
            PostVerdict::Notify,
            "a post addressed to me must not be suppressed by a channel-wide read position"
        );
    }

    #[test]
    fn being_addressed_does_not_defeat_the_immutable_gates() {
        // The bypass widens ingress; it must not become a backfill floodgate,
        // and it must never notify me about my own post.
        assert_eq!(
            classify_post(OTHER, 100, Some(ME), 0, /* baseline */ 500, true),
            PostVerdict::BeforeBaseline,
            "the first-sync floor still applies to a directed post"
        );
        assert_eq!(
            classify_post(ME, 900, Some(ME), 0, 0, true),
            PostVerdict::OwnPost,
            "p-tagging yourself must not notify you about your own post"
        );
    }

    #[test]
    fn classify_post_agrees_with_the_legacy_predicate() {
        // `post_is_notifiable` is now a thin wrapper. Pin the equivalence so the
        // refactor cannot silently change the suppression model that the
        // existing truth-table tests below assert.
        for author in [ME, OTHER] {
            for created_at in [0u64, 100, 200, 300] {
                for read_ts in [0u64, 150, 300] {
                    for baseline in [0u64, 150, 300] {
                        let expected = {
                            let not_mine = author != ME;
                            not_mine && created_at > read_ts && created_at > baseline
                        };
                        assert_eq!(
                            post_is_notifiable(author, created_at, Some(ME), read_ts, baseline),
                            expected,
                            "author={author} at={created_at} read={read_ts} base={baseline}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn lenient_parse_drops_corrupt_entry_keeps_valid() {
        let now = 1_000_000_000;
        // One valid entry + one with an unknown NotificationKind variant.
        let value = json!({
            "items": [
                { "id": "a", "kind": "Mention", "title": "ok", "body": "b",
                  "timestamp": now, "read": false, "link": null },
                { "id": "b", "kind": "LegacyKindThatNoLongerExists", "title": "x",
                  "body": "y", "timestamp": now, "read": true, "link": null },
            ]
        });
        let items = parse_persisted_items(&value, now);
        // The corrupt entry is dropped; the valid one survives — so a single
        // legacy notification can never blank the whole list (the count-but-not
        // -render failure mode).
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "a");
        assert_eq!(items[0].kind, NotificationKind::Mention);
    }

    #[test]
    fn cross_tab_reload_only_on_our_key_or_clear() {
        // The cross-tab `storage` handler reloads `items` only when another tab
        // wrote OUR list key or cleared all storage (logout) — never for an
        // unrelated key like the per-pubkey sync state. This is what stops a
        // stale second tab from clobbering a "mark all read" (the reset bug).
        assert!(storage_change_is_ours(Some(&items_key(ME)), ME));
        assert!(storage_change_is_ours(None, ME)); // localStorage.clear()
        assert!(!storage_change_is_ours(Some(&sync_state_key(ME)), ME));
        // another account's list, and the retired global key, are not ours
        assert!(!storage_change_is_ours(Some(&items_key(OTHER)), ME));
        assert!(!storage_change_is_ours(Some(ITEMS_KEY), ME));
        assert!(!storage_change_is_ours(Some("nostrbbs:something-else"), ME));
    }

    #[test]
    fn items_key_is_scoped_per_owner() {
        assert_eq!(items_key(ME), format!("nostrbbs:notifications:{ME}"));
        assert_ne!(items_key(ME), items_key(OTHER));
        assert_eq!(items_key(ANON_OWNER), "nostrbbs:notifications:anon");
    }

    #[test]
    fn level_rejected_notification_is_not_burned() {
        // would notify, level refuses -> leave unburned
        assert!(!should_burn(true, true, false));
        // would notify, level allows -> burn
        assert!(should_burn(true, true, true));
        // immutable non-notify verdicts burn whatever the level says
        assert!(should_burn(true, false, false));
        // reversible verdicts never burn
        assert!(!should_burn(false, false, true));
    }

    #[test]
    fn seen_ids_evict_oldest_first() {
        let mut s = SeenIds::with_cap(3);
        for id in ["a", "b", "c"] {
            assert!(s.insert(id.into()));
        }
        assert!(!s.insert("a".into()), "duplicate");
        s.insert("d".into());
        assert!(!s.contains("a"), "oldest evicted");
        assert!(s.contains("b") && s.contains("c") && s.contains("d"));
        assert_eq!(s.ids(), ["b", "c", "d"]);
        // reload keeps order and trims to the newest `cap`
        let r = SeenIds::from_ids(["w", "x", "y", "z"].map(String::from), 3);
        assert_eq!(r.ids(), ["x", "y", "z"]);
    }

    #[test]
    fn lenient_parse_evicts_old_entries() {
        let now = MAX_AGE_SECS + 100;
        let value = json!({
            "items": [
                { "id": "fresh", "kind": "DM", "title": "t", "body": "b",
                  "timestamp": now, "read": false, "link": null },
                { "id": "stale", "kind": "DM", "title": "t", "body": "b",
                  "timestamp": 0, "read": false, "link": null },
            ]
        });
        let items = parse_persisted_items(&value, now);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "fresh");
    }

    #[test]
    fn an_encrypted_post_body_never_carries_its_text() {
        for link in crate::utils::sealed_attachment::test_links("a.epub") {
            assert_eq!(post_body("bob", &link, "Lobby", false), "bob: [a.epub]");
        }
        let body = post_body("alice", "the family secret", "Family", true);
        assert!(!body.contains("family secret"), "{body}");
        assert!(
            !body.contains("alice"),
            "no author for an encrypted zone: {body}"
        );
        assert_eq!(body, "New encrypted message in Family");
        assert_eq!(
            post_body("bob", "  hi\n there ", "Lobby", false),
            "bob: hi there"
        );
    }

    #[test]
    fn a_legacy_post_preview_is_redacted_on_load() {
        let now = 1_000_000;
        let value = json!({ "items": [
            { "id": "post:1", "kind": "Message", "title": "New reply in Family",
              "body": "alice: the family secret", "timestamp": now, "read": false,
              "link": "/go/abc", "key": { "full": "aa", "display": "a…" } },
            { "id": "t", "kind": "System", "title": "x", "body": "kept",
              "timestamp": now, "read": false, "link": null },
            { "id": "post:2", "kind": "Message", "title": "New reply in Family",
              "body": "alice: new encrypted message", "timestamp": now, "read": false,
              "link": "/go/def", "preview_safe": true }
        ]});
        let items = parse_persisted_items(&value, now);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].body, LEGACY_POST_BODY);
        assert!(
            items[0].key.is_none(),
            "the author key goes with the preview"
        );
        assert_eq!(
            items[1].body, "kept",
            "only post notifications are redacted"
        );
        assert_eq!(items[2].body, "alice: new encrypted message");
        assert!(items.iter().all(|n| n.preview_safe));
    }

    #[test]
    fn lenient_parse_handles_missing_items_key() {
        assert!(parse_persisted_items(&json!({}), 0).is_empty());
        assert!(parse_persisted_items(&json!({ "items": "not-an-array" }), 0).is_empty());
        assert!(parse_persisted_items(&json!(null), 0).is_empty());
    }

    #[test]
    fn lenient_parse_missing_optional_link_is_dropped_when_required() {
        // `link` is `Option<String>` — absent should still deserialize fine.
        let now = 10;
        let value = json!({
            "items": [
                { "id": "x", "kind": "System", "title": "t", "body": "b",
                  "timestamp": now, "read": false },
            ]
        });
        let items = parse_persisted_items(&value, now);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].link, None);
    }

    // -- Producer suppression (the silent-producer fix) -----------------------

    const ME: &str = "11ed64225dd5e2c5e18f61ad43d5ad9272d08739d3a20dd25886197b0738663c";
    const OTHER: &str = "2de44d5622eef79519ac078f6e227a85aecbaefd561e4e50c5f51dfadbf916e9";

    #[test]
    fn own_posts_never_notify() {
        // Even when unread and well past the baseline, the user's own post is
        // suppressed.
        assert!(!post_is_notifiable(ME, 5_000, Some(ME), 0, 1_000));
    }

    #[test]
    fn fresh_live_foreign_post_notifies() {
        // Someone else, unread (read_ts=0), after the baseline → notify. This is
        // the "post arrives while I'm looking" case that always worked.
        assert!(post_is_notifiable(OTHER, 5_000, Some(ME), 0, 1_000));
    }

    #[test]
    fn unread_backlog_after_baseline_notifies_for_burst_reader() {
        // THE REGRESSION THIS FIXES: the operator logged in at t=1_000 (their
        // FIRST visit → baseline=1_000), left, and a foreign post landed at
        // t=2_000 while they were away. They have never opened the channel
        // (read_ts=0). On return it must notify — previously `baseline` was
        // reset to "now" on every login (e.g. 3_000), filing the 2_000 post as
        // backlog and silently dropping it.
        let baseline_from_first_visit = 1_000;
        assert!(post_is_notifiable(
            OTHER,
            2_000,
            Some(ME),
            0,
            baseline_from_first_visit
        ));
    }

    #[test]
    fn already_read_post_never_notifies() {
        // Read up to t=5_000; a post at 4_000 is below the read position → no
        // notification even though it post-dates the baseline.
        assert!(!post_is_notifiable(OTHER, 4_000, Some(ME), 5_000, 1_000));
        // Exactly at the read position is still "read".
        assert!(!post_is_notifiable(OTHER, 5_000, Some(ME), 5_000, 1_000));
        // One second newer than the read position → unread → notify.
        assert!(post_is_notifiable(OTHER, 5_001, Some(ME), 5_000, 1_000));
    }

    #[test]
    fn first_sync_history_is_suppressed_by_baseline_floor() {
        // On the very first visit (baseline just stamped at 10_000), the entire
        // pre-existing channel history (created_at < baseline) must NOT flood the
        // bell, even though it is all technically unread (read_ts=0).
        assert!(!post_is_notifiable(OTHER, 9_999, Some(ME), 0, 10_000));
        assert!(!post_is_notifiable(OTHER, 1, Some(ME), 0, 10_000));
        // Anything strictly after the floor is genuine new activity.
        assert!(post_is_notifiable(OTHER, 10_001, Some(ME), 0, 10_000));
    }

    #[test]
    fn unknown_self_pubkey_still_applies_read_and_baseline() {
        // Before auth resolves `me` is None; own-post filtering can't run, but the
        // unread + baseline gates still hold so we don't dump backlog.
        assert!(!post_is_notifiable(OTHER, 500, None, 0, 1_000));
        assert!(post_is_notifiable(OTHER, 2_000, None, 0, 1_000));
    }

    // -- Persisted sync state -------------------------------------------------

    #[test]
    fn sync_state_round_trips() {
        let state = SyncState {
            baseline: 1_700_000_000,
            notified_ids: vec!["a".into(), "b".into(), "c".into()],
            announced_channels: vec!["chan".into()],
            announced_members: vec!["member".into()],
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: SyncState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.baseline, state.baseline);
        assert_eq!(back.notified_ids, state.notified_ids);
        assert_eq!(back.announced_channels, state.announced_channels);
        assert_eq!(back.announced_members, state.announced_members);
    }

    #[test]
    fn sync_state_key_is_scoped_per_pubkey() {
        // Per-pubkey keying is what stops a recovery-key login (a different
        // account on the same device) from inheriting the prior user's baseline
        // and dedup set (#10/#12).
        assert_eq!(sync_state_key(ME), format!("nostrbbs:notif_sync:{ME}"));
        assert_ne!(sync_state_key(ME), sync_state_key(OTHER));
        assert_eq!(sync_state_key(ANON_OWNER), "nostrbbs:notif_sync:anon");
    }

    #[test]
    fn sync_state_tolerates_missing_fields() {
        // A legacy/empty blob must deserialize to the "first sync" default rather
        // than failing (mirrors load_sync_state's unwrap_or_default contract).
        let back: SyncState = serde_json::from_str("{}").unwrap();
        assert_eq!(back.baseline, 0);
        assert!(back.notified_ids.is_empty());
        // Partial blob: only baseline present.
        let back: SyncState = serde_json::from_str(r#"{"baseline":42}"#).unwrap();
        assert_eq!(back.baseline, 42);
        assert!(back.notified_ids.is_empty());
    }

    // -- Cleared section / member notices stay cleared -------------------------

    fn notice(id: &str) -> Notification {
        Notification {
            id: id.to_string(),
            kind: NotificationKind::Message,
            title: String::new(),
            body: String::new(),
            timestamp: 1,
            read: false,
            link: None,
            key: None,
            preview_safe: true,
        }
    }

    #[test]
    fn cleared_section_and_member_notices_do_not_return_after_a_reload() {
        // Session one: both notices are announced and recorded.
        let mut channels = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        let mut members = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        let mut items = vec![notice("topic:chan-1"), notice("join:member-1")];
        channels.insert("chan-1".into());
        members.insert("member-1".into());
        let stored = serde_json::to_string(&SyncState {
            baseline: 5,
            notified_ids: Vec::new(),
            announced_channels: channels.ids(),
            announced_members: members.ids(),
        })
        .unwrap();

        // The member presses "Clear" (visible list only), then reloads: the
        // list is empty and the dedup sets are rebuilt from the stored state.
        items.clear();
        let state: SyncState = serde_json::from_str(&stored).unwrap();
        let channels = SeenIds::from_ids(state.announced_channels, MAX_ANNOUNCED_IDS);
        let members = SeenIds::from_ids(state.announced_members, MAX_ANNOUNCED_IDS);

        assert!(
            !notice_due(&items, &channels, "chan-1", "topic:"),
            "a cleared section notice must stay cleared"
        );
        assert!(
            !notice_due(&items, &members, "member-1", "join:"),
            "a cleared member notice must stay cleared"
        );
        // A different section / member is still announced.
        assert!(notice_due(&items, &channels, "chan-2", "topic:"));
        assert!(notice_due(&items, &members, "member-2", "join:"));
    }

    #[test]
    fn notices_listed_before_the_upgrade_stay_cleared_too() {
        // State stored by an older build: no announced lists at all.
        let state: SyncState = serde_json::from_str(r#"{"baseline":5,"notified_ids":[]}"#).unwrap();
        let mut items = vec![notice("topic:chan-1"), notice("join:member-1")];
        let mut channels = SeenIds::from_ids(state.announced_channels, MAX_ANNOUNCED_IDS);
        let mut members = SeenIds::from_ids(state.announced_members, MAX_ANNOUNCED_IDS);
        assert!(adopt_listed_notices(&items, &mut channels, &mut members));
        // Adopting again records nothing new.
        assert!(!adopt_listed_notices(&items, &mut channels, &mut members));

        // Persist, clear, reload.
        let stored = serde_json::to_string(&SyncState {
            baseline: 5,
            notified_ids: Vec::new(),
            announced_channels: channels.ids(),
            announced_members: members.ids(),
        })
        .unwrap();
        items.clear();
        let state: SyncState = serde_json::from_str(&stored).unwrap();
        let channels = SeenIds::from_ids(state.announced_channels, MAX_ANNOUNCED_IDS);
        let members = SeenIds::from_ids(state.announced_members, MAX_ANNOUNCED_IDS);
        assert!(!notice_due(
            &items,
            &channels,
            "chan-1",
            TOPIC_NOTICE_PREFIX
        ));
        assert!(!notice_due(
            &items,
            &members,
            "member-1",
            JOIN_NOTICE_PREFIX
        ));
    }

    /// Whether the notice still has to be raised (neither announced nor listed).
    fn notice_due(
        items: &[Notification],
        announced: &SeenIds,
        subject: &str,
        prefix: &str,
    ) -> bool {
        notice_state(items, announced, subject, prefix) == NoticeState::Due
    }

    #[test]
    fn a_notice_listed_but_not_announced_is_distinguished_for_recording() {
        // A second tab received the notice through the storage listener: it is
        // listed, yet this tab never announced it.
        let items = vec![notice("topic:chan-1"), notice("join:member-1")];
        let mut channels = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        let members = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        assert_eq!(
            notice_state(&items, &channels, "chan-1", TOPIC_NOTICE_PREFIX),
            NoticeState::ListedOnly
        );
        assert_eq!(
            notice_state(&items, &members, "member-1", JOIN_NOTICE_PREFIX),
            NoticeState::ListedOnly
        );
        assert_eq!(
            notice_state(&items, &channels, "chan-2", TOPIC_NOTICE_PREFIX),
            NoticeState::Due
        );

        // Recording the id (what the effects now do) makes it Announced, and
        // the persisted state then survives Clear + reload.
        channels.insert("chan-1".into());
        assert_eq!(
            notice_state(&items, &channels, "chan-1", TOPIC_NOTICE_PREFIX),
            NoticeState::Announced
        );
        let stored = serde_json::to_string(&SyncState {
            baseline: 5,
            notified_ids: Vec::new(),
            announced_channels: channels.ids(),
            announced_members: members.ids(),
        })
        .unwrap();
        let state: SyncState = serde_json::from_str(&stored).unwrap();
        let reloaded = SeenIds::from_ids(state.announced_channels, MAX_ANNOUNCED_IDS);
        assert_eq!(
            notice_state(&[], &reloaded, "chan-1", TOPIC_NOTICE_PREFIX),
            NoticeState::Announced,
            "a cleared notice recorded from another tab must not return"
        );
    }

    fn sync(baseline: u64, notified: &[&str], channels: &[&str], members: &[&str]) -> SyncState {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        SyncState {
            baseline,
            notified_ids: own(notified),
            announced_channels: own(channels),
            announced_members: own(members),
        }
    }

    #[test]
    fn merging_keeps_ids_only_the_other_tab_recorded() {
        let stored = sync(10, &["e1", "e2"], &["c1"], &["m1"]);
        let memory = sync(20, &["e2", "e3"], &["c2"], &[]);
        let merged = merge_sync_state(Some(&stored), &memory);
        assert_eq!(merged.notified_ids, ["e1", "e2", "e3"]);
        assert_eq!(merged.announced_channels, ["c1", "c2"]);
        assert_eq!(merged.announced_members, ["m1"]);
        // The baseline is this tab's own, never the stored one.
        assert_eq!(merged.baseline, 20);
    }

    #[test]
    fn merging_respects_each_bound_and_keeps_the_newest() {
        let ids = |range: std::ops::Range<usize>| -> Vec<String> {
            range.map(|n| format!("c{n}")).collect()
        };
        let stored = SyncState {
            announced_channels: ids(0..MAX_ANNOUNCED_IDS),
            notified_ids: (0..MAX_SEEN_IDS).map(|n| format!("e{n}")).collect(),
            ..SyncState::default()
        };
        let memory = SyncState {
            announced_channels: ids(MAX_ANNOUNCED_IDS..MAX_ANNOUNCED_IDS + 5),
            notified_ids: vec!["new-event".into()],
            ..SyncState::default()
        };
        let merged = merge_sync_state(Some(&stored), &memory);
        assert_eq!(merged.announced_channels.len(), MAX_ANNOUNCED_IDS);
        assert_eq!(merged.announced_channels.first().unwrap(), "c5");
        assert_eq!(
            merged.announced_channels.last().unwrap(),
            &format!("c{}", MAX_ANNOUNCED_IDS + 4)
        );
        assert_eq!(merged.notified_ids.len(), MAX_SEEN_IDS);
        assert_eq!(merged.notified_ids.last().unwrap(), "new-event");
        assert!(!merged.notified_ids.contains(&"e0".to_string()));
    }

    #[test]
    fn an_unreadable_stored_state_falls_back_to_memory() {
        let memory = sync(7, &["e1"], &["c1"], &["m1"]);
        let merged = merge_sync_state(None, &memory);
        assert_eq!(merged.baseline, 7);
        assert_eq!(merged.notified_ids, memory.notified_ids);
        assert_eq!(merged.announced_channels, memory.announced_channels);
        assert_eq!(merged.announced_members, memory.announced_members);
        // A corrupt blob is what `LocalStorage::get(..).ok()` turns into None.
        assert!(serde_json::from_str::<SyncState>("{not json").is_err());
    }

    #[test]
    fn merging_is_idempotent() {
        let stored = sync(10, &["e1", "e2"], &["c1"], &["m1"]);
        let memory = sync(20, &["e2", "e3"], &["c2"], &["m2"]);
        let once = merge_sync_state(Some(&stored), &memory);
        let twice = merge_sync_state(Some(&once), &once);
        let again = merge_sync_state(Some(&once), &memory);
        for other in [&twice, &again] {
            assert_eq!(other.notified_ids, once.notified_ids);
            assert_eq!(other.announced_channels, once.announced_channels);
            assert_eq!(other.announced_members, once.announced_members);
        }
    }

    #[test]
    fn a_notice_in_the_visible_list_is_never_due_again() {
        let items = vec![notice("topic:chan-1")];
        let seen = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        assert!(!notice_due(&items, &seen, "chan-1", "topic:"));
    }

    #[test]
    fn announced_ids_are_bounded_oldest_first() {
        let mut seen = SeenIds::with_cap(MAX_ANNOUNCED_IDS);
        for n in 0..(MAX_ANNOUNCED_IDS + 10) {
            seen.insert(format!("c{n}"));
        }
        assert_eq!(seen.ids().len(), MAX_ANNOUNCED_IDS);
        assert!(!seen.contains("c0"));
        assert!(seen.contains(&format!("c{}", MAX_ANNOUNCED_IDS + 9)));
    }

    #[test]
    fn a_legacy_sync_state_without_announced_lists_still_loads() {
        let back: SyncState =
            serde_json::from_str(r#"{"baseline":7,"notified_ids":["x"]}"#).unwrap();
        assert_eq!(back.baseline, 7);
        assert_eq!(back.notified_ids, vec!["x".to_string()]);
        assert!(back.announced_channels.is_empty());
        assert!(back.announced_members.is_empty());
    }
}

#[cfg(test)]
mod subscribed_topic_tests {
    use super::*;
    use crate::stores::preferences::NotificationLevel;
    use std::collections::HashMap;

    const ROOT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn reply(tags: Vec<Vec<String>>) -> nostr_bbs_core::NostrEvent {
        nostr_bbs_core::NostrEvent {
            id: "f".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 10,
            kind: 42,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    fn e(v: &str, marker: &str) -> Vec<String> {
        vec!["e".into(), v.into(), String::new(), marker.into()]
    }

    #[test]
    fn mentions_only_admits_subscribed_topic_posts_but_none_admits_nothing() {
        let msg = NotificationKind::Message;
        assert!(level_admits(NotificationLevel::All, &msg, false));
        assert!(level_admits(NotificationLevel::All, &msg, true));
        assert!(!level_admits(NotificationLevel::MentionsOnly, &msg, false));
        assert!(level_admits(NotificationLevel::MentionsOnly, &msg, true));
        assert!(level_admits(
            NotificationLevel::MentionsOnly,
            &NotificationKind::Mention,
            false
        ));
        assert!(!level_admits(NotificationLevel::None, &msg, true));
        assert!(!level_admits(
            NotificationLevel::None,
            &NotificationKind::Mention,
            false
        ));
    }

    #[test]
    fn only_a_reply_to_a_subscribed_topic_uses_its_marker() {
        let followed: HashMap<String, u64> = [(ROOT.to_string(), 42)].into_iter().collect();
        let chan = "c".repeat(64);
        let r = reply(vec![e(&chan, "root"), e(&ROOT.to_uppercase(), "reply")]);
        assert_eq!(followed_marker(&r, &followed), Some(42));
        // An edit of a post in the topic is not a new post.
        let edit = reply(vec![
            e(&chan, "root"),
            e(ROOT, "reply"),
            e(&"d".repeat(64), "edit"),
        ]);
        assert_eq!(followed_marker(&edit, &followed), None);
        // The root itself, and a reply to another topic.
        assert_eq!(
            followed_marker(&reply(vec![e(&chan, "root")]), &followed),
            None
        );
        let other = reply(vec![e(&chan, "root"), e(&"2".repeat(64), "reply")]);
        assert_eq!(followed_marker(&other, &followed), None);
        assert_eq!(followed_marker(&r, &HashMap::new()), None);
    }

    #[test]
    fn a_subscribed_reply_is_judged_by_the_topic_marker_not_the_channel() {
        // The channel was marked read at 100 (the section list was opened);
        // the topic was last read at 5. A reply at 10 is unread in the topic.
        let channel_read = 100;
        let topic_read = 5;
        assert_eq!(
            classify_post(
                &"b".repeat(64),
                10,
                Some(&"a".repeat(64)),
                channel_read,
                1,
                false
            ),
            PostVerdict::AlreadyRead
        );
        assert_eq!(
            classify_post(
                &"b".repeat(64),
                10,
                Some(&"a".repeat(64)),
                topic_read,
                1,
                false
            ),
            PostVerdict::Notify
        );
        // Own posts and pre-baseline posts are still never notified.
        assert_eq!(
            classify_post(
                &"a".repeat(64),
                10,
                Some(&"a".repeat(64)),
                topic_read,
                1,
                false
            ),
            PostVerdict::OwnPost
        );
        assert_eq!(
            classify_post(
                &"b".repeat(64),
                10,
                Some(&"a".repeat(64)),
                topic_read,
                20,
                false
            ),
            PostVerdict::BeforeBaseline
        );
    }

    #[test]
    fn a_stored_list_with_an_unknown_kind_keeps_its_other_entries() {
        // The evidence for not adding a NotificationKind variant being safe
        // either way: the stored list is parsed item by item, so an unknown
        // kind drops only that item. Subscribed-topic notices reuse
        // `Message`, so an older build reads them unchanged.
        let now = 1_000_000;
        let value = serde_json::json!({ "items": [
            {"id": "post:a", "kind": "SubscribedReply", "title": "t", "body": "b",
             "timestamp": now, "read": false, "link": null},
            {"id": "post:b", "kind": "Message", "title": "t", "body": "b",
             "timestamp": now, "read": false, "link": null}
        ]});
        let items = parse_persisted_items(&value, now);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "post:b");
    }
}
