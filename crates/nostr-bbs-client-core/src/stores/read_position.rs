//! Read-position tracking per channel, persisted to localStorage.
//!
//! Provides `provide_read_positions()` / `use_read_positions()` context pair.
//! Components call `mark_read()` when the user has viewed the latest messages.
//! The canonical unread model is TIMESTAMP-based: a channel message is unread
//! when its `created_at` is newer than the channel's last-read `timestamp`
//! (see [`ReadPositionStore::read_timestamps`] /
//! [`ReadPositionStore::last_read_timestamp`]). Consumers (forum index, channel
//! cards) compute the count themselves against the live message set so the
//! badge always reflects what is actually on the relay.

use leptos::prelude::*;
use std::collections::HashMap;

const STORAGE_PREFIX: &str = "nostrbbs:read_positions:v2:";

/// Persisted per-channel read position.
///
/// Legacy caches may carry an extra `unread_count` field from the old
/// (never-wired) counter model; `serde_json` ignores unknown fields on
/// deserialize, so older data still loads cleanly.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ReadPosition {
    pub last_event_id: String,
    pub timestamp: u64,
}

/// Map of channel_id -> ReadPosition, serialized as JSON in localStorage.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ReadPositions {
    pub positions: HashMap<String, ReadPosition>,
}

impl ReadPositions {
    /// Combine sibling tabs' marks without winding any channel backwards.
    fn merge(&mut self, other: Self) {
        for (channel, mark) in other.positions {
            if self
                .positions
                .get(&channel)
                .is_none_or(|old| old.timestamp < mark.timestamp)
            {
                self.positions.insert(channel, mark);
            }
        }
    }
}

#[derive(Clone, PartialEq)]
struct AccountPositions {
    key: Option<String>,
    marks: ArcRwSignal<ReadPositions>,
}

/// Reactive wrapper around `ReadPositions` stored in Leptos context.
#[derive(Clone, Copy)]
pub struct ReadPositionStore {
    active: Memo<AccountPositions>,
}

impl ReadPositionStore {
    fn new(owner: Memo<Option<String>>) -> Self {
        let active = Memo::new(move |_| {
            let key = owner
                .get()
                .map(|pk| format!("{STORAGE_PREFIX}{}", pk.to_ascii_lowercase()));
            let positions = key
                .as_deref()
                .and_then(load_from_storage)
                .unwrap_or_default();
            AccountPositions {
                key,
                marks: ArcRwSignal::new(positions),
            }
        });
        Self { active }
    }

    /// Mark a channel as read up to the given event. Never moves back in time
    /// (as [`Self::mark_many_read`]; within one second the id may change): with paged history a view can show an older
    /// window whose newest message is behind the read position, and marking
    /// that must not bring the unread badge back.
    pub fn mark_read(&self, channel_id: &str, event_id: &str, timestamp: u64) {
        let inner = self.active.get_untracked().marks;
        let timestamp = timestamp.min(super::topic_read::now_secs());
        let newer = inner.with_untracked(|rp| {
            rp.positions.get(channel_id).is_none_or(|p| {
                timestamp > p.timestamp || (timestamp == p.timestamp && p.last_event_id != event_id)
            })
        });
        if !newer {
            return;
        }
        inner.update(|rp| {
            rp.positions.insert(
                channel_id.to_string(),
                ReadPosition {
                    last_event_id: event_id.to_string(),
                    timestamp,
                },
            );
        });
        self.persist();
    }

    /// Mark many channels read in one update + one persist.
    ///
    /// Used by the notification centre's "Mark all read" / "Clear" actions so
    /// they clear the per-channel unread badges durably, not just the visible
    /// notification list (the badges are recomputed from read positions each
    /// session — see module docs). Never moves a read position backwards, so a
    /// stale caller cannot resurrect unread counts the user has already passed.
    pub fn mark_many_read(&self, entries: &[(String, String, u64)]) {
        if entries.is_empty() {
            return;
        }
        let now = super::topic_read::now_secs();
        self.active.get_untracked().marks.update(|rp| {
            for (channel_id, event_id, timestamp) in entries {
                let timestamp = (*timestamp).min(now);
                let newer = rp
                    .positions
                    .get(channel_id)
                    .map(|p| timestamp > p.timestamp)
                    .unwrap_or(true);
                if newer {
                    rp.positions.insert(
                        channel_id.clone(),
                        ReadPosition {
                            last_event_id: event_id.clone(),
                            timestamp,
                        },
                    );
                }
            }
        });
        self.persist();
    }

    /// Return the last-read event ID for a channel (empty string if never read).
    pub fn last_read_event_id(&self, channel_id: &str) -> String {
        self.active
            .get()
            .marks
            .get()
            .positions
            .get(channel_id)
            .map(|p| p.last_event_id.clone())
            .unwrap_or_default()
    }

    /// Reactively read the whole `channel_id -> last-read timestamp` map.
    ///
    /// Used by the forum index to compute per-section unread counts: a message
    /// is unread when its `created_at` is newer than the last-read timestamp for
    /// its channel (or the channel has no read position at all). Subscribing to
    /// this signal makes the unread badges update the moment a channel is marked
    /// read (e.g. on returning from a channel view).
    pub fn read_timestamps(&self) -> HashMap<String, u64> {
        self.active.get().marks.with(|rp| {
            rp.positions
                .iter()
                .map(|(cid, pos)| (cid.clone(), pos.timestamp))
                .collect()
        })
    }

    /// Reactive last-read timestamp for a single channel (0 if never opened).
    ///
    /// This is the canonical TIMESTAMP read model (the same one
    /// [`read_timestamps`](Self::read_timestamps) and the forum index use):
    /// unread = messages whose `created_at` is strictly newer than this value.
    /// Subscribing to this signal makes a card's "N new" chip clear the instant
    /// the channel is marked read.
    pub fn last_read_timestamp(&self, channel_id: String) -> Memo<u64> {
        let active = self.active;
        Memo::new(move |_| {
            active.get().marks.with(|rp| {
                rp.positions
                    .get(&channel_id)
                    .map(|p| p.timestamp)
                    .unwrap_or(0)
            })
        })
    }

    fn persist(&self) {
        let AccountPositions {
            key: Some(key),
            marks: inner,
        } = self.active.get_untracked()
        else {
            return;
        };
        if let Some(other) = load_from_storage(&key) {
            inner.update_untracked(|rp| rp.merge(other));
        }
        #[cfg(target_arch = "wasm32")]
        if let (Some(storage), Ok(json)) = (
            browser_storage(),
            serde_json::to_string(&inner.get_untracked()),
        ) {
            let _ = storage.set_item(&key, &json);
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn browser_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

fn load_from_storage(key: &str) -> Option<ReadPositions> {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = browser_storage()?.get_item(key).ok()??;
        serde_json::from_str(&raw).ok()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = key;
        None
    }
}

/// Provide per-account channel marks. The legacy unowned key cannot be attributed
/// to a member on a shared browser and is therefore left untouched.
pub fn provide_read_positions() {
    let store = ReadPositionStore::new(crate::auth::use_auth().pubkey());
    provide_context(store);
    crate::utils::on_cross_tab_storage_prefix_write(STORAGE_PREFIX, move || {
        let AccountPositions {
            key: Some(key),
            marks: inner,
        } = store.active.get_untracked()
        else {
            return;
        };
        if let Some(other) = load_from_storage(&key) {
            inner.update(|rp| rp.merge(other));
        }
    });
}

/// Retrieve the read-position store from context.
pub fn use_read_positions() -> ReadPositionStore {
    expect_context::<ReadPositionStore>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_account_does_not_inherit_section_visits() {
        Owner::new().with(|| {
            let account = RwSignal::new(Some("alice".to_string()));
            let store = ReadPositionStore::new(Memo::new(move |_| account.get()));
            let position = store.last_read_timestamp("board".into());
            store.mark_read("board", "post", 100);
            assert_eq!(position.get_untracked(), 100);
            account.set(Some("bob".into()));
            assert_eq!(position.get_untracked(), 0);
            store.mark_many_read(&[("board".into(), "new".into(), 200)]);
            assert_eq!(position.get_untracked(), 200);
            account.set(None);
            assert_eq!(position.get_untracked(), 0);
        });
    }
}
