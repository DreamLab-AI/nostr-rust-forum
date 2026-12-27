//! Muted users and channels store, persisted to localStorage for the account
//! that muted them, and applied for no other.
//!
//! Provides `provide_mute_store()` / `use_mute_store()` context pair.

use leptos::prelude::*;

use crate::utils::web_storage::Area;

/// Start of every key; the list of mutes made before they had owners is at the
/// bare prefix.
const PREFIX: &str = "nostrbbs:mutes";

/// Another list from before mutes had owners. Nothing uses it.
const UNUSED_KEY: &str = "nostr_bbs_muted";

/// Where `owner`'s mutes are stored (`None`: nobody is signed in).
fn storage_key(owner: Option<&str>) -> String {
    let owner = owner.map_or("anon".to_string(), str::to_ascii_lowercase);
    format!("{PREFIX}:v2:{owner}")
}

/// Serializable mute list for users and channels.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MuteData {
    pub muted_users: Vec<String>,
    pub muted_channels: Vec<String>,
}

/// Reactive wrapper providing mute operations via Leptos context.
#[derive(Clone, Copy)]
pub struct MuteStore {
    inner: RwSignal<MuteData>,
    /// Whose mutes `inner` holds.
    owner: RwSignal<Option<String>>,
}

impl MuteStore {
    fn new(owner: Option<String>) -> Self {
        Self {
            inner: RwSignal::new(load(owner.as_deref())),
            owner: RwSignal::new(owner),
        }
    }

    /// Switch to `owner`'s mutes.
    fn follow(&self, owner: Option<String>) {
        if self.owner.get_untracked() == owner {
            return;
        }
        self.inner.set(load(owner.as_deref()));
        self.owner.set(owner);
    }

    // -- Channel mute ---------------------------------------------------------

    /// Reactive signal for whether a specific channel is muted.
    #[allow(dead_code)]
    pub fn channel_muted_signal(&self, channel_id: String) -> Memo<bool> {
        let inner = self.inner;
        Memo::new(move |_| inner.get().muted_channels.iter().any(|c| c == &channel_id))
    }

    // -- User mute ------------------------------------------------------------

    /// Toggle mute state for a user. Returns `true` if now muted.
    pub fn toggle_mute_user(&self, pubkey: &str) -> bool {
        let mut now_muted = false;
        self.inner.update(|d| {
            if let Some(pos) = d.muted_users.iter().position(|p| p == pubkey) {
                d.muted_users.remove(pos);
            } else {
                d.muted_users.push(pubkey.to_string());
                now_muted = true;
            }
        });
        self.persist();
        now_muted
    }

    /// Check if a user is muted.
    pub fn is_user_muted(&self, pubkey: &str) -> bool {
        self.inner.get().muted_users.iter().any(|p| p == pubkey)
    }

    /// Get list of muted user pubkeys (reactive).
    pub fn muted_user_pubkeys(&self) -> Vec<String> {
        self.inner.get().muted_users.clone()
    }

    /// Get list of muted channel IDs (reactive).
    #[allow(dead_code)]
    pub fn muted_channel_ids(&self) -> Vec<String> {
        self.inner.get().muted_channels.clone()
    }

    fn persist(&self) {
        let key = storage_key(self.owner.get_untracked().as_deref());
        self.inner
            .with_untracked(|data| Area::Local.set_json(&key, data));
    }
}

fn load(owner: Option<&str>) -> MuteData {
    Area::Local
        .get_json(&storage_key(owner))
        .unwrap_or_default()
}

/// Settle the mutes from before they had owners: they become those of `owner`,
/// the account this browser holds, whom they applied to until now. With no such
/// account they are dropped, rather than kept for whoever signs in next.
fn settle_unowned(owner: Option<&str>) {
    let unowned = Area::Local
        .get_json::<String>(PREFIX)
        .and_then(|json| serde_json::from_str::<MuteData>(&json).ok());
    if let (Some(data), Some(_)) = (unowned, owner) {
        if Area::Local.get(&storage_key(owner)).is_none() {
            Area::Local.set_json(&storage_key(owner), &data);
        }
    }
    Area::Local.remove(PREFIX);
    Area::Local.remove(UNUSED_KEY);
}

/// Provide the mute store in Leptos context. Call once at app root, after auth.
pub fn provide_mute_store() {
    let auth = use_context::<crate::auth::AuthStore>();
    let on_page = move || auth.and_then(|a| a.state().with(|s| s.pubkey.clone()));
    let owner = untrack(on_page);
    settle_unowned(owner.as_deref());
    let store = MuteStore::new(owner);
    provide_context(store);
    Effect::new(move |_| store.follow(on_page()));
    // Cross-tab sync: without it, muting someone in one tab is silently undone
    // when a stale sibling tab (same account) toggles another mute and persists
    // its whole list. Reload load-only from any sibling's write. See notifications.rs.
    crate::utils::on_cross_tab_storage_prefix_write(PREFIX, move || {
        store
            .inner
            .set(load(store.owner.get_untracked().as_deref()));
    });
}

/// Retrieve the mute store from context.
pub fn use_mute_store() -> MuteStore {
    expect_context::<MuteStore>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutes_are_the_account_s_that_made_them() {
        let reactive = Owner::new();
        reactive.set();
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let store = MuteStore::new(Some(a.clone()));
        store.toggle_mute_user("someone");
        store.follow(Some(b.clone()));
        assert!(!store.is_user_muted("someone"));
        store.toggle_mute_user("another");
        store.follow(Some(a));
        assert_eq!(store.muted_user_pubkeys(), ["someone"]);
        store.follow(None);
        assert_eq!(store.muted_user_pubkeys().len(), 0);
        assert_eq!(MuteStore::new(Some(b)).muted_user_pubkeys(), ["another"]);
    }

    #[test]
    fn mutes_without_an_owner_go_to_the_account_the_browser_holds_or_nobody() {
        let a = "aa".repeat(32);
        let old = MuteData {
            muted_users: vec!["someone".into()],
            muted_channels: vec![],
        };
        let store_old = || Area::Local.set_json(PREFIX, &serde_json::to_string(&old).unwrap());
        store_old();
        settle_unowned(Some(&a));
        assert_eq!(
            (load(Some(&a)), Area::Local.get(PREFIX)),
            (old.clone(), None)
        );
        store_old();
        settle_unowned(None);
        assert_eq!(Area::Local.get(PREFIX), None);
        assert_eq!(load(Some(&"bb".repeat(32))), MuteData::default());
        assert_eq!(load(None), MuteData::default());
    }
}
