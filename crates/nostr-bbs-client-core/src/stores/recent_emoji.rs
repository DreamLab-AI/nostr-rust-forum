//! Recently used emoji and the preferred skin tone, persisted to localStorage.
//!
//! The emoji picker's second tier, after the compiled-in quick row: whatever
//! the viewer picked lately, most recent first. It is a convenience list, so
//! the rules are the predictable ones: picking an emoji moves it to the front
//! (it is never listed twice), and past [`MAX_RECENT_EMOJI`] the least recent
//! falls off. This differs from the custom-emoji list
//! ([`crate::stores::custom_emoji`]), where re-adding must not reorder, so the
//! two share validation but not the insert rule.
//!
//! The skin tone the picker applies to the catalogue grid lives here too:
//! `0` means the default (yellow) emoji, `1..=5` light to dark.
//!
//! Persistence mirrors [`crate::stores::custom_emoji`]: a `nostrbbs:` key, a
//! serde round-trip, every entry re-validated on load (storage is
//! user-writable), a `provide_*`/`use_*` pair where `use_*` self-provisions,
//! and a cross-tab reload so a sibling tab's write is not clobbered.

use leptos::prelude::*;

use crate::emoji::SKIN_TONES;
use crate::stores::custom_emoji::normalise_custom_emoji;

/// localStorage key holding the recent emoji (JSON array, most recent first).
const RECENT_EMOJI_KEY: &str = "nostrbbs:recent-emojis";

/// localStorage key holding the preferred skin tone (`0..=5`).
const SKIN_TONE_KEY: &str = "nostrbbs:emoji-skin-tone";

/// Most recent emoji kept: three rows of the picker's eight-column grid.
pub const MAX_RECENT_EMOJI: usize = 24;

// -- Pure logic (host-testable, no web_sys) -----------------------------------

/// Record a use of `item`: move it (or add it) to the front, then cap.
///
/// - Already present → moved to the front, not duplicated.
/// - Over `cap` → the least recent (back) entries are dropped.
/// - `cap == 0` → the list is left alone.
pub fn push_recent(mut list: Vec<String>, item: String, cap: usize) -> Vec<String> {
    if cap == 0 {
        return list;
    }
    list.retain(|e| e != &item);
    list.insert(0, item);
    list.truncate(cap);
    list
}

/// Re-validate, de-duplicate (first occurrence wins, so order is kept) and cap
/// a list read back from storage.
pub fn sanitise_recent(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in list.into_iter().filter_map(|e| normalise_custom_emoji(&e)) {
        if out.len() >= MAX_RECENT_EMOJI {
            break;
        }
        if !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

/// Clamp a stored skin tone to `0..=5`; anything else is the default (0).
pub fn sanitise_tone(raw: &str) -> u8 {
    match raw.trim().parse::<u8>() {
        Ok(t) if usize::from(t) <= SKIN_TONES => t,
        _ => 0,
    }
}

// -- Store --------------------------------------------------------------------

/// Reactive, localStorage-backed recent emoji and skin-tone preference.
#[derive(Clone, Copy)]
pub struct RecentEmojiStore {
    recent: RwSignal<Vec<String>>,
    tone: RwSignal<u8>,
}

impl RecentEmojiStore {
    fn new() -> Self {
        Self {
            recent: RwSignal::new(load_recent()),
            tone: RwSignal::new(load_tone()),
        }
    }

    /// Reactive getter: recent emoji, most recent first.
    pub fn emojis(&self) -> Vec<String> {
        self.recent.get()
    }

    /// Record that the viewer picked `emoji`. Invalid input is ignored.
    pub fn record(&self, emoji: &str) {
        let Some(emoji) = normalise_custom_emoji(emoji) else {
            return;
        };
        let before = self.recent.get_untracked();
        let after = push_recent(before.clone(), emoji, MAX_RECENT_EMOJI);
        if after != before {
            self.recent.set(after);
            if let Some(storage) = get_local_storage() {
                if let Ok(json) = serde_json::to_string(&self.recent.get_untracked()) {
                    let _ = storage.set_item(RECENT_EMOJI_KEY, &json);
                }
            }
        }
    }

    /// Reactive getter: the preferred skin tone, `0` (default) to `5`.
    pub fn tone(&self) -> u8 {
        self.tone.get()
    }

    /// The preferred skin tone, untracked (for event handlers).
    pub fn tone_untracked(&self) -> u8 {
        self.tone.get_untracked()
    }

    /// Set the preferred skin tone; out-of-range values reset to the default.
    pub fn set_tone(&self, tone: u8) {
        let tone = sanitise_tone(&tone.to_string());
        self.tone.set(tone);
        if let Some(storage) = get_local_storage() {
            let _ = storage.set_item(SKIN_TONE_KEY, &tone.to_string());
        }
    }
}

/// Provide the store into Leptos context and turn on cross-tab sync. Call
/// once near the app root; [`use_recent_emoji_store`] self-provisions if not.
pub fn provide_recent_emoji_store() {
    let store = RecentEmojiStore::new();
    provide_context(store);
    let recent = store.recent;
    crate::utils::on_cross_tab_storage_write(RECENT_EMOJI_KEY, move || {
        recent.set(load_recent());
    });
    let tone = store.tone;
    crate::utils::on_cross_tab_storage_write(SKIN_TONE_KEY, move || {
        tone.set(load_tone());
    });
}

/// Retrieve the store from context, creating one if the root never provided
/// it (a cosmetic feature must not panic the runtime over a missing provider).
pub fn use_recent_emoji_store() -> RecentEmojiStore {
    if let Some(store) = use_context::<RecentEmojiStore>() {
        return store;
    }
    let store = RecentEmojiStore::new();
    provide_context(store);
    store
}

fn get_local_storage() -> Option<web_sys::Storage> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok())
        .flatten()
}

fn load_item(key: &str) -> String {
    get_local_storage()
        .and_then(|s| s.get_item(key).ok())
        .flatten()
        .unwrap_or_default()
}

fn load_recent() -> Vec<String> {
    let parsed: Vec<String> =
        serde_json::from_str(&load_item(RECENT_EMOJI_KEY)).unwrap_or_default();
    sanitise_recent(parsed)
}

fn load_tone() -> u8 {
    sanitise_tone(&load_item(SKIN_TONE_KEY))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn push_recent_puts_the_newest_first() {
        let list = push_recent(Vec::new(), "a".into(), 4);
        let list = push_recent(list, "b".into(), 4);
        assert_eq!(list, v(&["b", "a"]));
    }

    #[test]
    fn push_recent_moves_a_repeat_to_the_front_without_duplicating() {
        let list = v(&["a", "b", "c"]);
        assert_eq!(push_recent(list, "c".into(), 8), v(&["c", "a", "b"]));
    }

    #[test]
    fn push_recent_drops_the_least_recent_past_the_cap() {
        let list = v(&["c", "b", "a"]);
        assert_eq!(push_recent(list, "d".into(), 3), v(&["d", "c", "b"]));
    }

    #[test]
    fn push_recent_with_zero_cap_is_a_noop() {
        assert!(push_recent(Vec::new(), "a".into(), 0).is_empty());
    }

    #[test]
    fn push_recent_holds_the_store_cap_under_many_picks() {
        let mut list = Vec::new();
        for i in 0..100 {
            list = push_recent(list, format!("e{i}"), MAX_RECENT_EMOJI);
        }
        assert_eq!(list.len(), MAX_RECENT_EMOJI);
        assert_eq!(list[0], "e99");
    }

    #[test]
    fn sanitise_recent_drops_junk_keeps_order_and_caps() {
        let mut raw = v(&[" \u{1F44D} ", "\u{1F44D}", "", "a b", "\u{2764}\u{FE0F}"]);
        raw.push("x".repeat(40));
        raw.extend((0..MAX_RECENT_EMOJI).map(|i| format!("e{i}")));
        let out = sanitise_recent(raw);
        assert_eq!(out.len(), MAX_RECENT_EMOJI);
        assert_eq!(out[0], "\u{1F44D}");
        assert_eq!(out[1], "\u{2764}\u{FE0F}");
        // Most recent first: the tail of an over-long stored list is what goes.
        assert_eq!(out.last().unwrap(), &format!("e{}", MAX_RECENT_EMOJI - 3));
    }

    #[test]
    fn sanitise_tone_clamps_to_the_five_tones() {
        assert_eq!(sanitise_tone(""), 0);
        assert_eq!(sanitise_tone("3"), 3);
        assert_eq!(sanitise_tone("5"), 5);
        assert_eq!(sanitise_tone("6"), 0);
        assert_eq!(sanitise_tone("-1"), 0);
        assert_eq!(sanitise_tone("dark"), 0);
    }
}
