//! `/connect`: sign in from a sheet QR, a tapped link or the in-app scanner
//! (ADR-098), then the one-screen onboarding.
//!
//! A sign-in sheet's QR encodes the root-form link `{origin}{FORUM_BASE}/#k=…`
//! (`utils::connect_link`). The `index.html` capture script scrubs the
//! fragment from the address bar before the WASM loads; `App()` takes the key
//! (only on `<base>/` or `<base>/connect`), parks it in a zeroising one-shot
//! slot and points the router here. The in-app "Scan your sheet" scanner
//! parks a scanned key in the same slot and navigates here too.
//!
//! ## Hard security invariants
//!
//! * **Fragment only, never a server.** The key only ever travels in a URL
//!   fragment or in memory. Nothing here logs it.
//! * **Never replace an account silently.** Before importing, the page checks
//!   for ANY identity already on this device (live session, persisted session
//!   of any kind, stored key, installed-app bake; see
//!   `AuthStore::prior_identity`). If one belongs to another account, the
//!   member must confirm the switch; the question does not say whose it is. A scan usually opens a fresh tab whose
//!   sessionStorage is empty, so a live-session check alone would miss it.
//! * **Import through the existing path.** `login_with_local_key` does the
//!   NIP-19 decode and curve checks; nothing is hand-rolled here.
//! * **Bearer credential.** The welcome screen says plainly that whoever has
//!   the sheet can sign in as this member.

use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_navigate;
use leptos_router::NavigateOptions;
use zeroize::Zeroizing;

use crate::app::base_href;
use crate::auth::{use_auth, Agreed, PriorIdentity, CANCEL, CONTINUE, REMOVE_QUESTION};
use crate::components::welcome_onboarding::WelcomeOnboarding;
use crate::utils::connect_link;

/// Page state.
#[derive(Clone, PartialEq)]
enum ConnectState {
    /// Checking the device and importing.
    Working,
    /// Another account is on this device: ask first.
    Confirm {
        /// Short form of the npub the code signs in as.
        incoming: String,
        /// What going on removes.
        agreed: Agreed,
    },
    /// Signed in: the onboarding screen.
    Welcome,
    /// No usable key, or the import failed.
    Error(String),
}

/// `npub1abcd…wxyz` for a hex pubkey (public data only).
fn short_npub(pubkey_hex: &str) -> String {
    match nostr_bbs_core::encode_npub(pubkey_hex) {
        Ok(n) if n.len() > 20 => format!("{}…{}", &n[..12], &n[n.len() - 6..]),
        Ok(n) => n,
        Err(_) => crate::utils::shorten_pubkey(pubkey_hex),
    }
}

/// Hold main.rs's one-shot service-worker reload for the life of this page:
/// the confirmation and welcome screens live in component state, and a reload
/// would drop the member at the forum index without them. Setting the
/// reload's own sentinel means "already reloaded"; the page is on the newest
/// build anyway (the HTML is network-first).
fn hold_sw_reload() {
    if let Some(w) = web_sys::window() {
        let _ = js_sys::Reflect::set(
            &w,
            &wasm_bindgen::JsValue::from_str("__sw_reloaded__"),
            &wasm_bindgen::JsValue::TRUE,
        );
    }
}

/// Shown when there is no key left to sign in with.
const CODE_EXPIRED: &str = "The sign-in code has expired. Scan it again.";

#[component]
pub fn ConnectPage() -> impl IntoView {
    let auth = use_auth();
    let navigate = StoredValue::new(use_navigate());
    let state = RwSignal::new(ConnectState::Working);
    // The key waiting for the member's confirmation. Zeroised on drop.
    let pending: StoredValue<Option<Zeroizing<String>>> = StoredValue::new(None);

    let go = move |path: &str| {
        let path = path.to_string();
        navigate.with_value(|n| n(&path, NavigateOptions::default()));
    };

    let welcome = move || {
        // Leave the /connect URL (a reload must not land here again); the
        // welcome screen stays mounted.
        if let Some(h) = web_sys::window().and_then(|w| w.history().ok()) {
            let _ =
                h.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&base_href("/")));
        }
        state.set(ConnectState::Welcome);
    };

    // Import the pending key and show the welcome screen.
    let import = move || {
        let Some(key) = pending.try_update_value(Option::take).flatten() else {
            state.set(ConnectState::Error(CODE_EXPIRED.into()));
            return;
        };
        state.set(ConnectState::Working);
        auth.clear_error();
        leptos::task::spawn_local(async move {
            match auth.login_with_local_key(&key).await {
                Ok(()) => welcome(),
                Err(e) => state.set(ConnectState::Error(e)),
            }
        });
    };

    // Over an account that is only locked, sign in as any other sign-in does.
    // One that is signed in is signed out, and this one opens on a fresh page
    // (see `on mount`). Nothing more is said about the other account.
    let sign_out = crate::zone_crypto::sign_out::use_sign_out();
    let switch = move |agreed: Agreed| {
        let Some(key) = pending.try_update_value(Option::take).flatten() else {
            state.set(ConnectState::Error(CODE_EXPIRED.into()));
            return;
        };
        state.set(ConnectState::Working);
        if !auth.is_authenticated().get_untracked() {
            leptos::task::spawn_local(async move {
                match auth.login_as_agreed(&key, agreed).await {
                    Ok(()) => welcome(),
                    Err(e) => state.set(ConnectState::Error(e)),
                }
            });
            return;
        }
        sign_out.switch_to(key, agreed, base_href("/connect"), move |went| match went {
            Ok(()) => connect_link::mark_switched(),
            Err(e) => state.set(ConnectState::Error(e)),
        });
    };

    // On mount: take the key once, compare with what is on the device.
    Effect::new(move |prev: Option<()>| {
        if prev.is_some() {
            return;
        }
        hold_sw_reload();
        let key =
            connect_link::take_stashed().or_else(|| connect_link::take_pending_key(&base_href("")));
        let switched = connect_link::take_switched();
        let Some(key) = key else {
            if switched && auth.is_authenticated().get_untracked() {
                welcome();
            } else if auth.is_authenticated().get_untracked() {
                go("/forums");
            } else {
                state.set(ConnectState::Error(
                    "No sign-in code found. Scan the code on your sign-in sheet, or sign in another way."
                        .into(),
                ));
            }
            return;
        };
        let Some(incoming) = connect_link::pubkey_for_key(&key) else {
            state.set(ConnectState::Error(
                "That sign-in code isn't valid. Try scanning it again.".into(),
            ));
            return;
        };
        pending.set_value(Some(key));
        leptos::task::spawn_local(async move {
            match auth.prior_identity(&incoming).await {
                PriorIdentity::None | PriorIdentity::Same => import(),
                PriorIdentity::Other(agreed) => state.set(ConnectState::Confirm {
                    incoming: short_npub(&incoming),
                    agreed,
                }),
            }
        });
    });

    let keep_current = move |_: web_sys::MouseEvent| {
        pending.set_value(None);
        if auth.is_authenticated().get_untracked() {
            go("/forums");
        } else {
            go("/login");
        }
    };

    view! {
        <div class="min-h-[80vh] flex items-center justify-center px-4 py-8">
            <div class="w-full max-w-md">
                {move || match state.get() {
                    ConnectState::Working => view! {
                        <div class="bg-gray-800/30 border border-gray-700/50 rounded-2xl p-8 text-center space-y-4">
                            <div class="animate-spin w-8 h-8 mx-auto border-2 border-amber-400 border-t-transparent rounded-full"></div>
                            <p class="text-gray-400 text-sm">"Signing you in…"</p>
                        </div>
                    }.into_any(),

                    ConnectState::Confirm { incoming, agreed } => view! {
                        <div class="bg-gray-800/30 border border-amber-600/60 rounded-2xl p-6 space-y-5" data-testid="connect-confirm">
                            <h1 class="text-xl font-bold text-white">{REMOVE_QUESTION.title}</h1>
                            <p class="text-sm text-gray-300">
                                "The code you used signs in as "
                                <span class="font-mono text-amber-300">{incoming}</span>"."
                            </p>
                            {REMOVE_QUESTION.text.iter().map(|t| view! {
                                <p class="text-sm text-gray-300">{*t}</p>
                            }).collect_view()}
                            <div class="flex flex-col gap-3">
                                <button
                                    on:click=keep_current
                                    class="w-full bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold py-3 rounded-xl text-sm"
                                    data-testid="connect-keep"
                                >{CANCEL}</button>
                                <button
                                    on:click=move |_| switch(agreed.clone())
                                    class="w-full border border-gray-600 text-gray-200 hover:bg-gray-700/50 py-3 rounded-xl text-sm"
                                    data-testid="connect-switch"
                                >{CONTINUE}</button>
                            </div>
                        </div>
                    }.into_any(),

                    ConnectState::Welcome => view! { <WelcomeOnboarding /> }.into_any(),

                    ConnectState::Error(msg) => view! {
                        <div class="bg-gray-800/30 border border-gray-700/50 rounded-2xl p-8 space-y-5 text-center">
                            <h1 class="text-2xl font-bold text-white">"Couldn\u{2019}t sign in"</h1>
                            <div class="bg-red-900/30 border border-red-700 rounded-lg p-3 text-red-300 text-sm text-left">
                                {msg}
                            </div>
                            <A
                                href=base_href("/login")
                                attr:class="inline-block w-full bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold py-3 rounded-xl transition-colors text-sm"
                            >
                                "Go to sign-in"
                            </A>
                        </div>
                    }.into_any(),
                }}
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_npub_is_public_and_short() {
        let pk = nostr_bbs_core::keys::pubkey_hex(&[1u8; 32]).unwrap();
        let s = short_npub(&pk);
        assert!(s.starts_with("npub1") && s.contains('…') && s.chars().count() < 25);
    }
}
