//! The question before another account's stored key is removed from this device
//! (see `nostr_bbs_client_core::auth::use_question`).

use leptos::prelude::*;

use super::modal::Modal;
use crate::auth::{answer_question, use_question, CANCEL, CONTINUE};
use crate::utils::set_timeout_once;

/// Give the answer once the click is over: it takes the dialog away, and the
/// click is still on its way through the elements around the button.
fn answer(go_on: bool) {
    set_timeout_once(move || answer_question(go_on), 0);
}

/// Mounted once, for every way to sign in. Escape, the backdrop and the close
/// button cancel, and Cancel has the focus.
#[component]
pub fn ReplaceDialog() -> impl IntoView {
    let question = use_question();
    let open = RwSignal::new(false);
    let first = NodeRef::<leptos::html::Button>::new();
    Effect::new(move |_| {
        let asking = question.with(Option::is_some);
        open.set(asking);
        if asking {
            // Once it is shown: a hidden button takes no focus.
            let focus = move || {
                if let Some(button) = first.try_get_untracked().flatten() {
                    let _ = button.focus();
                }
            };
            set_timeout_once(focus, 0);
        }
    });
    let cancel = Callback::new(move |()| answer(false));
    move || {
        question.get().map(|q| {
            view! {
                <Modal is_open=open title=q.title.to_string() max_width="480px".to_string() on_close=cancel>
                    <div class="space-y-4" data-testid="replace-dialog">
                        {q.text.iter().map(|t| view! {
                            <p class="text-sm text-gray-300 leading-relaxed">{*t}</p>
                        }).collect_view()}
                        <div class="flex flex-col gap-2 pt-2">
                            <button
                                type="button"
                                node_ref=first
                                class="bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold text-sm px-4 py-2 rounded-lg transition-colors"
                                on:click=move |_| answer(false)
                            >
                                {CANCEL}
                            </button>
                            <button
                                type="button"
                                class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-4 py-2 rounded-lg transition-colors"
                                on:click=move |_| answer(true)
                            >
                                {CONTINUE}
                            </button>
                        </div>
                    </div>
                </Modal>
            }
        })
    }
}
