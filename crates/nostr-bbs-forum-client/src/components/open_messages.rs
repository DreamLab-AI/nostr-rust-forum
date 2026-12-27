//! Private messages waiting for a signing extension to open them: how many,
//! the button that opens them, and the choice to open new ones as they arrive
//! (see `nostr_bbs_client_core::dm::opening`). Renders nothing when the page
//! holds the member's key.

use leptos::prelude::*;

use crate::dm::opening::{use_open_messages_line, AUTO_LABEL, AUTO_NOTE};

/// The line for the message pages and the coach panel.
#[component]
pub fn OpenMessages(
    /// Said above the line, while there is one.
    #[prop(optional)]
    note: Option<&'static str>,
) -> impl IntoView {
    let mail = use_open_messages_line();
    let text = move || mail.shown.get().map(|s| s.text).unwrap_or_default();
    let button = Memo::new(move |_| mail.shown.get().and_then(|s| s.button));
    let can_ask = move || button.get().is_some_and(|b| b.can_ask);
    view! {
        <Show when=move || mail.shown.with(Option::is_some)>
            <div class="max-w-2xl mx-auto my-3 w-full" data-testid="open-messages">
                <div class="glass-card p-4 space-y-3">
                    {note.map(|n| view! { <p class="text-sm text-gray-300">{n}</p> })}
                    <div class="flex flex-wrap items-center justify-between gap-3">
                        <p class="text-sm text-amber-200 flex-1 min-w-[14rem]" role="status">{text}</p>
                        <Show when=move || button.with(Option::is_some)>
                            <button
                                type="button"
                                class="border border-gray-600 hover:border-gray-400 text-gray-200 hover:text-white text-sm px-3 py-1.5 rounded transition-colors"
                                class:opacity-60=move || !can_ask()
                                aria-disabled=move || (!can_ask()).then_some("true")
                                on:click=move |_| mail.open()
                            >
                                {move || button.get().map(|b| b.label)}
                            </button>
                        </Show>
                    </div>
                    <label class="flex items-center gap-2 text-sm text-gray-300">
                        <input
                            type="checkbox"
                            prop:checked=move || mail.shown.get().is_some_and(|s| s.auto)
                            on:change=move |ev| mail.set_auto(event_target_checked(&ev))
                        />
                        {AUTO_LABEL}
                    </label>
                    <p class="text-xs text-gray-400">{AUTO_NOTE}</p>
                </div>
            </div>
        </Show>
    }
}
