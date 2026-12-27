//! Says why members-only content is not loading while the relay sign-in is
//! waiting for a signing extension or has failed, and offers to ask again.
//!
//! Without it a silent extension (an approval window behind the browser, a
//! locked vault) only ever showed as "did not finish loading. Check your
//! connection", which sent people to look at the wrong thing.
//!
//! Below it, the offer to look for a missing zone key among messages the
//! extension would have to open.

use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::base_href;
use crate::auth::use_auth;
use crate::relay::sign_in_line::{use_sign_in_line, Shown};
use crate::zone_crypto::key_check::use_key_check_line;

/// The notice, in the page flow above the content. Its outer element is always
/// there (a live region, and where keyboard focus goes when the button goes);
/// it is empty while sign-in is going well.
#[component]
pub fn SignInNotice() -> impl IntoView {
    let sign_in = use_sign_in_line();
    let can_ask = move || sign_in.shown.get().is_some_and(|s| s.can_ask);
    let signed_out = use_auth().signed_out_notice();
    let keys = use_key_check_line();
    let name_wanted = expect_context::<crate::app::NameWanted>().of(&use_auth());
    let can_check = move || keys.shown.with(|s| s.as_ref().is_some_and(|s| s.can_ask));

    view! {
        <div node_ref=sign_in.root tabindex="-1" class="outline-none" role="status" aria-live="polite">
            <Show when=move || sign_in.shown.with(Option::is_some)>
                <div class="max-w-5xl mx-auto mt-4 px-4">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">
                            {move || sign_in.shown.get().map(|s| s.text)}
                        </p>
                        // `aria-disabled`, not `disabled`: a disabled button
                        // would drop keyboard focus.
                        <button
                            type="button"
                            class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                            class:opacity-60=move || !can_ask()
                            aria-disabled=move || (!can_ask()).then_some("true")
                            on:focus=move |_| sign_in.focus_taken()
                            on:click=move |_| sign_in.ask_again()
                        >
                            {move || sign_in.shown.get().map(Shown::button)}
                        </button>
                    </div>
                </div>
            </Show>
            <Show when=move || keys.shown.with(Option::is_some)>
                <div class="max-w-5xl mx-auto mt-4 px-4" data-testid="key-check">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">
                            {move || keys.shown.get().map(|s| s.text)}
                        </p>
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
                </div>
            </Show>
            <Show when=move || name_wanted.get()>
                <div class="max-w-5xl mx-auto mt-4 px-4" data-testid="name-wanted">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">
                            "You have no name here yet, so others see a shortened key. You may not be able to post before you have saved a profile with a name."
                        </p>
                        <A
                            href=base_href("/settings")
                            attr:class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                        >
                            "Choose a name"
                        </A>
                    </div>
                </div>
            </Show>
            <Show when=move || signed_out.with(Option::is_some)>
                <div class="max-w-5xl mx-auto mt-4 px-4" data-testid="signed-out-notice">
                    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[16rem]">{move || signed_out.get()}</p>
                        <A
                            href=base_href("/login")
                            attr:class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                        >
                            "Sign in"
                        </A>
                    </div>
                </div>
            </Show>
        </div>
    }
}
