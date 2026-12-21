//! Says why members-only content is not loading while the relay sign-in is
//! waiting for a signing extension or has failed, and offers to ask again.
//!
//! Without it a silent extension (an approval window behind the browser, a
//! locked vault) only ever showed as "did not finish loading. Check your
//! connection", which sent people to look at the wrong thing.

use leptos::prelude::*;

use crate::auth::use_auth;
use crate::relay::sign_in::{SignIn, SIGNER_NOTICE_DELAY_MS};
use crate::relay::RelayConnection;

/// The notice, in the page flow above the content. Nothing is rendered while
/// sign-in is going well; a wait is only shown once it has outlasted
/// [`SIGNER_NOTICE_DELAY_MS`], a failure at once.
#[component]
pub fn SignInNotice() -> impl IntoView {
    let relay = expect_context::<RelayConnection>();
    let auth = use_auth();
    let state = relay.sign_in();
    // Counts the waits, so a timer armed for an earlier one shows nothing.
    let wait = StoredValue::new(0u64);
    let waited = RwSignal::new(false);
    let start_wait = move || {
        waited.set(false);
        wait.update_value(|w| *w += 1);
        let this = wait.get_value();
        crate::utils::set_timeout_once(
            move || {
                if wait.try_get_value() == Some(this) {
                    let _ = waited.try_set(true);
                }
            },
            SIGNER_NOTICE_DELAY_MS,
        );
    };
    Effect::new(move |_| {
        if state.get() == SignIn::AwaitingSigner {
            start_wait();
        }
    });
    let line = Memo::new(move |_| {
        let state = state.get();
        if state == SignIn::AwaitingSigner && !waited.get() {
            return None;
        }
        auth.is_authenticated()
            .get()
            .then(|| state.notice(auth.get().is_nip07))
            .flatten()
    });
    let relay = StoredValue::new(relay);

    view! {
        <div role="status" aria-live="polite">
            {move || line.get().map(|line| view! {
                <div class="max-w-5xl mx-auto mt-4 px-4">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">{line}</p>
                        <button
                            type="button"
                            class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                            on:click=move |_| {
                                // The state may not change (still waiting), so
                                // the wait is restarted here as well.
                                start_wait();
                                relay.with_value(RelayConnection::retry_sign_in);
                            }
                        >
                            "Ask again"
                        </button>
                    </div>
                </div>
            })}
        </div>
    }
}
