//! The way to a missing key, in the post that needs it: with a signing
//! extension the key may be in a message the extension has not opened yet
//! (see `nostr_bbs_client_core::zone_crypto::key_check`).

use leptos::prelude::*;

use crate::zone_crypto::key_check::{use_key_check_line, IN_POST};
use crate::zone_crypto::PLACEHOLDER_MISSING_KEY;

/// Shown under a closed post; nothing when there is nothing to open.
#[component]
pub fn KeyOffer() -> impl IntoView {
    let keys = use_key_check_line();
    let can_check = move || keys.shown.with(|s| s.as_ref().is_some_and(|s| s.can_ask));
    view! {
        <Show when=move || keys.shown.with(Option::is_some)>
            <div class="mt-2 flex flex-wrap items-center gap-3 text-sm not-italic" data-testid="key-offer">
                <span class="text-amber-200">{IN_POST}</span>
                <button
                    type="button"
                    class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                    class:opacity-60=move || !can_check()
                    aria-disabled=move || (!can_check()).then_some("true")
                    on:click=move |_| keys.check()
                >
                    {move || keys.shown.get().map(|s| s.button)}
                </button>
            </div>
        </Show>
    }
}

/// [`KeyOffer`] when `content` is what stands in for a post without its key.
pub fn key_offer_for(content: &str) -> Option<impl IntoView> {
    (content == PLACEHOLDER_MISSING_KEY).then(|| view! { <KeyOffer /> })
}
