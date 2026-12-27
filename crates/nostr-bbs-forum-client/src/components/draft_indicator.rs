//! Small "Draft saved" pill that appears when a draft exists for a channel.

use std::cell::Cell;

use gloo::storage::Storage as _;
use leptos::prelude::*;

use crate::utils::{host, set_timeout_once};
use crate::zone_crypto::key_owner::Owner;

/// Tiny amber pill indicating a draft is saved in localStorage.
#[component]
pub fn DraftIndicator(
    /// The channel ID to check for a stored draft.
    #[prop(into)]
    channel_id: String,
    /// Reactive flag — `true` when a non-empty draft exists.
    has_draft: Memo<bool>,
) -> impl IntoView {
    let _ = channel_id; // reserved for future multi-draft UI

    view! {
        <Show when=move || has_draft.get()>
            <span class="inline-flex items-center gap-1 text-xs text-amber-400 bg-amber-500/10 border border-amber-500/20 rounded-full px-2 py-0.5">
                <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7"
                        stroke-linecap="round" stroke-linejoin="round"/>
                    <path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z"
                        stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
                "Draft saved"
            </span>
        </Show>
    }
}

// -- Draft storage -------------------------------------------------------------
//
// Drafts are kept per signed-in identity: unsent text, including text typed
// into an encrypted zone, must never be offered to the next account that opens
// the channel on this browser. Drafts written before this (`draft:<channel>`)
// cannot be attributed to an account and are dropped once, at start-up
// ([`drop_legacy_drafts`]); keeping them would hand one account's unsent text
// to whoever opened the channel next, which is worse than losing a draft.

/// Prefix of every draft key, old and new.
const DRAFT_PREFIX: &str = "draft:";
/// Prefix of an owner-scoped draft key.
const DRAFT_PREFIX_V2: &str = "draft:v2:";

/// The localStorage key of `owner`'s draft for a channel.
pub fn draft_key(owner: &Owner, channel_id: &str) -> String {
    format!("{DRAFT_PREFIX_V2}{owner}:{channel_id}")
}

/// Whether `key` is a draft written before drafts had owners.
pub fn is_legacy_draft_key(key: &str) -> bool {
    key.starts_with(DRAFT_PREFIX) && !key.starts_with(DRAFT_PREFIX_V2)
}

/// Load `owner`'s stored draft for a channel. `None` if absent or empty.
pub fn load_draft(owner: &Owner, channel_id: &str) -> Option<String> {
    let val: String = gloo::storage::LocalStorage::get(draft_key(owner, channel_id)).ok()?;
    if val.trim().is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Save `owner`'s draft for a channel. Removes the key if content is empty.
/// An encrypted attachment is kept by name only: local storage outlives the
/// session, and the key belongs nowhere but in the encrypted message.
pub fn save_draft(owner: &Owner, channel_id: &str, content: &str) {
    let key = draft_key(owner, channel_id);
    if content.trim().is_empty() {
        gloo::storage::LocalStorage::delete(&key);
    } else {
        let _ = gloo::storage::LocalStorage::set(&key, draft_text(content));
    }
}

thread_local! {
    /// The key and text of the last post handed back by [`return_unsent`].
    static RETURNED: ArcRwSignal<Option<(String, String)>> = ArcRwSignal::new(None);
}

/// Put `unsent`, which could not be sent and whose page has gone, into
/// `owner`'s draft for `scope`, above anything written there since. A composer
/// open on that draft shows it at once ([`follow_returned`]).
pub fn return_unsent(owner: &Owner, scope: &str, unsent: String) {
    let now = load_draft(owner, scope).unwrap_or_default();
    save_draft(owner, scope, &with_unsent(&now, "", unsent.clone()));
    RETURNED.with(|r| r.set(Some((draft_key(owner, scope), unsent))));
}

/// Run `show` with each text handed back to `owner`'s draft for `scope` from
/// now on, for the current component.
pub fn follow_returned(owner: &Owner, scope: &str, show: impl Fn(String) + 'static) {
    let key = draft_key(owner, scope);
    let returned = RETURNED.with(Clone::clone);
    Effect::new(move |seen: Option<()>| {
        let now = returned.get();
        if let (Some(()), Some((_, unsent))) = (seen, now.filter(|(k, _)| *k == key)) {
            show(unsent);
        }
    });
}

/// A composer's text once `unsent`, which could not be sent, is back in it.
/// `now` is what it holds, and `untouched` what it opened with: anything
/// written since stays, below.
pub fn with_unsent(now: &str, untouched: &str, unsent: String) -> String {
    if now.trim().is_empty() || now == untouched || now.trim() == unsent.trim() {
        unsent
    } else {
        format!("{unsent}\n\n{now}")
    }
}

/// How long after the last answer a reload still waits, milliseconds: a text
/// that came back is in its draft by then, which is saved after two seconds.
const RELOAD_PAUSE_MS: i32 = 3_000;

thread_local! {
    /// Replies whose box is empty and whose outcome is not known yet, and when
    /// (epoch milliseconds) the last outcome was known.
    static UNSETTLED: Cell<(usize, f64)> = const { Cell::new((0, 0.0)) };
}

/// A reply on its way, whose text is only in the page's memory. Drop it once
/// the text is published or put back.
pub struct Unsettled(());

/// Hold a reload of the page ([`once_settled`]) while a reply is on its way.
pub fn unsettled() -> Unsettled {
    UNSETTLED.with(|u| u.set((u.get().0 + 1, u.get().1)));
    Unsettled(())
}

impl Drop for Unsettled {
    fn drop(&mut self) {
        UNSETTLED.with(|u| u.set((u.get().0 - 1, host::now_ms())));
    }
}

/// Run `reload` when no text would be lost by it: at once, or when no reply is
/// on its way and one that came back is in its draft.
pub fn once_settled(reload: impl FnOnce() + 'static) {
    let (waiting, last) = UNSETTLED.with(Cell::get);
    if waiting == 0 && host::now_ms() - last >= f64::from(RELOAD_PAUSE_MS) {
        reload();
    } else {
        set_timeout_once(move || once_settled(reload), 500);
    }
}

/// The text of a draft as it is stored.
fn draft_text(content: &str) -> String {
    crate::utils::sealed_attachment::name_sealed_links(content)
}

/// Clear `owner`'s stored draft for a channel.
pub fn clear_draft(owner: &Owner, channel_id: &str) {
    gloo::storage::LocalStorage::delete(draft_key(owner, channel_id));
}

/// Delete every draft written before drafts had owners. Call once at start-up.
pub fn drop_legacy_drafts() {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return;
    };
    let len = storage.length().unwrap_or(0);
    let legacy: Vec<String> = (0..len)
        .filter_map(|i| storage.key(i).ok().flatten())
        .filter(|k| is_legacy_draft_key(k))
        .collect();
    for k in legacy {
        let _ = storage.remove_item(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsent_text_comes_back_without_costing_what_was_written_since() {
        let back = |now: &str, untouched: &str| with_unsent(now, untouched, "no".into());
        assert_eq!(back("", ""), "no");
        assert_eq!(back(" \n", ""), "no");
        assert_eq!(back("the post", "the post"), "no", "an edit opened again");
        assert_eq!(back("more", ""), "no\n\nmore");
        assert_eq!(back("no ", ""), "no", "it is there already");
        assert_eq!(back("I know the answer", ""), "no\n\nI know the answer");
        assert_eq!(back("no, but", ""), "no\n\nno, but");
    }

    #[test]
    fn a_reload_waits_for_every_reply_on_its_way_and_its_draft() {
        use nostr_bbs_client_core::utils::host::virtual_time::advance;
        let ran = std::rc::Rc::new(Cell::new(0));
        let reload = |ran: &std::rc::Rc<Cell<i32>>| {
            let ran = ran.clone();
            once_settled(move || ran.set(ran.get() + 1));
        };
        advance(60_000);
        reload(&ran);
        assert_eq!(ran.get(), 1, "nothing is on its way");
        let (one, two) = (unsettled(), unsettled());
        reload(&ran);
        advance(600_000);
        drop(one);
        advance(60_000);
        assert_eq!(ran.get(), 1);
        drop(two);
        advance(RELOAD_PAUSE_MS as u64 - 1_000);
        assert_eq!(ran.get(), 1, "the draft is not saved yet");
        let three = unsettled();
        advance(60_000);
        assert_eq!(ran.get(), 1, "sent again meanwhile");
        drop(three);
        advance(RELOAD_PAUSE_MS as u64 + 500);
        assert_eq!(ran.get(), 2);
        advance(60_000);
        assert_eq!(ran.get(), 2, "once");
    }

    #[test]
    fn a_stored_draft_holds_no_attachment_key() {
        for link in crate::utils::sealed_attachment::test_links("a book.epub") {
            assert_eq!(draft_text(&format!("Read\n{link}")), "Read\n[a book.epub]");
        }
        assert_eq!(draft_text("Read this "), "Read this ");
    }

    #[test]
    fn draft_keys_are_per_owner_and_legacy_ones_are_recognised() {
        let a = Owner::parse(&"a".repeat(64)).expect("hex");
        let b = Owner::parse(&"b".repeat(64)).expect("hex");
        let chan = "c".repeat(64);
        assert_ne!(draft_key(&a, &chan), draft_key(&b, &chan));
        assert!(!is_legacy_draft_key(&draft_key(&a, &chan)));
        assert!(is_legacy_draft_key(&format!("draft:{chan}")));
        assert!(!is_legacy_draft_key("nostrbbs_bookmarks"));
        assert!(!is_legacy_draft_key("drafts-other"));
    }
}
