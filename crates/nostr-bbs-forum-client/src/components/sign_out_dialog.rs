//! The dialog signing out may need: what stays on this device, and what
//! checking would ask of a signing extension (see
//! `nostr_bbs_client_core::zone_crypto::sign_out`).

use leptos::prelude::*;

use super::modal::Modal;
use crate::utils::set_timeout_once;
use crate::zone_crypto::sign_out::{show_what_stayed, use_sign_out, Choice};

/// Mounted once, for every sign-out button.
#[component]
pub fn SignOutDialog() -> impl IntoView {
    let sign_out = use_sign_out();
    show_what_stayed();
    let open = RwSignal::new(false);
    Effect::new(move |_| open.set(sign_out.dialog.with(Option::is_some)));
    // Once the click is over: the choice takes the dialog away, and the click is
    // still on its way through the elements around the button.
    let choose = move |choice| set_timeout_once(move || sign_out.choose(choice), 0);
    let stay = Callback::new(move |()| choose(Choice::Stay));
    let title = Memo::new(move |_| sign_out.dialog.get().map(|d| d.title));
    move || {
        title.get().map(|title| {
            view! {
                <Modal is_open=open title=title.to_string() max_width="480px".to_string() on_close=stay>
                    <div class="space-y-4" data-testid="sign-out-dialog" aria-live="polite">
                        {move || sign_out.dialog.get().map(|d| view! {
                            {d.text.into_iter().map(|t| view! {
                                <p class="text-sm text-gray-300 leading-relaxed">{t}</p>
                            }).collect_view()}
                            <div class="flex flex-col gap-2 pt-2">
                                {d.buttons.into_iter().map(|(choice, label)| view! {
                                    <button
                                        type="button"
                                        class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-4 py-2 rounded-lg transition-colors"
                                        on:click=move |_| choose(choice)
                                    >
                                        {label}
                                    </button>
                                }).collect_view()}
                            </div>
                        })}
                    </div>
                </Modal>
            }
        })
    }
}
