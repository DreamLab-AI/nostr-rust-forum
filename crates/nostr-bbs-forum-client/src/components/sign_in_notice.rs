//! Says why members-only content is not loading while the relay sign-in is
//! waiting for a signing extension or has failed, and offers to ask again.
//!
//! Without it a silent extension (an approval window behind the browser, a
//! locked vault) only ever showed as "did not finish loading. Check your
//! connection", which sent people to look at the wrong thing.

use leptos::prelude::*;

use crate::relay::sign_in_line::use_sign_in_line;

/// The notice, in the page flow above the content. Nothing is rendered while
/// sign-in is going well.
#[component]
pub fn SignInNotice() -> impl IntoView {
    let sign_in = use_sign_in_line();

    view! {
        <div role="status" aria-live="polite">
            {move || sign_in.line.get().map(|line| view! {
                <div class="max-w-5xl mx-auto mt-4 px-4">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">{line}</p>
                        <button
                            type="button"
                            class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                            on:click=move |_| sign_in.ask_again()
                        >
                            "Ask again"
                        </button>
                    </div>
                </div>
            })}
        </div>
    }
}
