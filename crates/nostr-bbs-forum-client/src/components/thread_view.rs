//! Threaded reply view for NIP-22 kind-1111 comment events.
//!
//! Displays replies indented under a parent message with a connecting line.
//! Includes a collapsible toggle and an inline reply composer. Reply events
//! are kind-1111 with `E` (root) and `e` (parent) tags per NIP-22.

use leptos::prelude::*;

use crate::auth::use_auth;
use crate::components::agent_badge::AgentBadge;
use crate::components::avatar::{Avatar, AvatarSize};
use crate::components::copy_key::KeyName;
use crate::components::mention_text::MentionText;
use crate::components::reaction_bar::ReactionBar;
use crate::components::tip_button::TipControl;
use crate::components::toast::{use_toasts, ToastVariant};
use crate::relay::RelayConnection;
use crate::utils::format_relative_time;

/// Data for a single thread reply.
#[derive(Clone, Debug)]
pub struct ThreadReply {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at: u64,
}

/// Collapsible threaded reply view for a parent message.
///
/// Shows a count of replies with expand/collapse. When expanded, renders
/// each reply indented with a vertical connecting line. Includes an inline
/// reply composer at the bottom.
#[component]
pub fn ThreadView(
    /// The root channel event ID (for the `E` tag on kind-1111).
    #[prop(into)]
    root_event_id: String,
    /// The parent message event ID (for the `e` tag on kind-1111).
    #[prop(into)]
    parent_event_id: String,
    /// The parent message author pubkey (for the `p` tag).
    #[prop(into)]
    parent_pubkey: String,
    /// Reactive list of replies to this message.
    replies: RwSignal<Vec<ThreadReply>>,
    /// Whether this message may be replied to. Threading is one level deep: a
    /// message that is itself a reply does NOT offer a reply affordance (the
    /// caller passes `false`), so users can't start an unsupported second-level
    /// thread. Existing replies still render; only the "Reply" button is gated.
    #[prop(default = true)]
    allow_reply: bool,
) -> impl IntoView {
    let expanded = RwSignal::new(false);
    let show_composer = RwSignal::new(false);
    let reply_text = RwSignal::new(String::new());
    let sending = RwSignal::new(false);

    let reply_count = move || replies.get().len();
    let has_replies = move || reply_count() > 0;

    let root_eid = StoredValue::new(root_event_id);
    let parent_eid = StoredValue::new(parent_event_id);
    let parent_pk = StoredValue::new(parent_pubkey);

    let auth = use_auth();
    let is_authed = auth.is_authenticated();

    // Resolve contexts at component construction. Calling expect_context() /
    // use_auth() / use_toasts() inside the click handler or spawn_local panics
    // ("expected context of type RelayConnection") because the reactive owner
    // is gone by event time, killing the whole WASM runtime. AuthStore/Toast
    // store are Copy; RelayConnection is parked in a StoredValue (Copy) and
    // cloned from there inside the handler.
    let relay_stored = StoredValue::new(expect_context::<RelayConnection>());
    let toasts = use_toasts();

    // Submit a kind-1111 reply
    let on_send_reply = move |_: leptos::ev::MouseEvent| {
        let content = reply_text.get_untracked();
        if content.trim().is_empty() || sending.get_untracked() {
            return;
        }

        let relay = relay_stored.get_value();
        let pubkey = auth.pubkey().get_untracked().unwrap_or_default();
        if pubkey.is_empty() {
            return;
        }

        sending.set(true);

        let root = root_eid.get_value();
        let parent = parent_eid.get_value();
        let ppk = parent_pk.get_value();
        let now = (js_sys::Date::now() / 1000.0) as u64;

        // NIP-22 kind 1111 comment event
        let unsigned = nostr_bbs_core::UnsignedEvent {
            pubkey: pubkey.clone(),
            created_at: now,
            kind: 1111,
            tags: vec![
                // Root reference (uppercase E per NIP-22)
                vec!["E".to_string(), root, String::new(), "root".to_string()],
                // Parent reference (lowercase e per NIP-22)
                vec!["e".to_string(), parent, String::new(), "reply".to_string()],
                // Root kind
                vec!["K".to_string(), "42".to_string()],
                // Parent kind
                vec!["k".to_string(), "42".to_string()],
                // Notify parent author
                vec!["p".to_string(), ppk],
            ],
            content,
        };

        let reply_text_sig = reply_text;
        let show_composer_sig = show_composer;
        let sending_sig = sending;
        wasm_bindgen_futures::spawn_local(async move {
            match auth.sign_event_async(unsigned).await {
                // The text stays in the box until the relay has it.
                Ok(signed) => match relay.publish_and_wait(&signed).await {
                    Ok(()) => {
                        let _ = reply_text_sig.try_set(String::new());
                        let _ = show_composer_sig.try_set(false);
                        toasts.show("Reply sent", ToastVariant::Success);
                    }
                    Err(why) => toasts.show(
                        crate::relay::not_done("Reply not sent", &why),
                        ToastVariant::Error,
                    ),
                },
                Err(e) => {
                    web_sys::console::error_1(&format!("[ThreadView] Sign failed: {}", e).into());
                    toasts.show("Failed to send reply", ToastVariant::Error);
                }
            }
            let _ = sending_sig.try_set(false);
        });
    };

    view! {
        <div class="mt-1">
            // Thread toggle / reply button row
            <div class="flex items-center gap-2">
                // Show/hide replies toggle
                <Show when=has_replies>
                    <button
                        class="flex items-center gap-1 text-xs text-gray-500 hover:text-amber-400 transition-colors"
                        on:click=move |_| expanded.update(|v| *v = !*v)
                    >
                        <svg
                            class=move || if expanded.get() {
                                "w-3 h-3 transition-transform"
                            } else {
                                "w-3 h-3 transition-transform -rotate-90"
                            }
                            viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                        >
                            <polyline points="6 9 12 15 18 9" stroke-linecap="round" stroke-linejoin="round"/>
                        </svg>
                        <span>
                            {move || {
                                let n = reply_count();
                                format!("{} repl{}", n, if n == 1 { "y" } else { "ies" })
                            }}
                        </span>
                    </button>
                </Show>

                // Reply button — only on a top-level message; threading is one
                // level deep, so a message that is itself a reply offers no
                // reply affordance (`allow_reply = false`).
                <Show when=move || is_authed.get() && allow_reply>
                    <button
                        class="opacity-0 group-hover:opacity-100 flex items-center gap-1 text-xs text-gray-500 hover:text-amber-400 transition-all"
                        on:click=move |_| {
                            show_composer.set(true);
                            expanded.set(true);
                        }
                    >
                        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z" stroke-linecap="round" stroke-linejoin="round"/>
                        </svg>
                        "Reply"
                    </button>
                </Show>

                // Tips (ADR-2015, ADR-2021): at the far right of the reply
                // row, away from the emoji reactions above it.
                <div class="ml-auto pl-2">
                    <TipControl event_id=parent_eid.get_value() author_pubkey=parent_pk.get_value() />
                </div>
            </div>

            // Expanded thread replies
            <Show when=move || expanded.get() && has_replies()>
                <div class="ml-4 mt-1 border-l-2 border-gray-700/50 pl-3 space-y-1">
                    {move || {
                        replies.get().into_iter().map(|reply| {
                            let pk = reply.pubkey.clone();
                            // Disclosure badge (COM-13/F2): marks this reply's
                            // author as an agent and names its authorising principal.
                            let pk_for_agent_badge = reply.pubkey.clone();
                            let time = format_relative_time(reply.created_at);
                            let content = reply.content.clone();
                            let eid = reply.id.clone();
                            let author_pk = reply.pubkey.clone();

                            let name_pk = pk.clone();

                            view! {
                                <div class="flex gap-2 py-1.5 hover:bg-gray-800/20 rounded-lg px-1 transition-colors group">
                                    <div class="flex-shrink-0 mt-0.5">
                                        <Avatar pubkey=pk size=AvatarSize::Sm />
                                    </div>
                                    <div class="flex-1 min-w-0">
                                        <div class="flex items-baseline gap-2">
                                            <span class="font-semibold text-xs text-amber-400">
                                                <KeyName pubkey=name_pk key_class="font-mono" />
                                            </span>
                                            <AgentBadge pubkey=pk_for_agent_badge compact=true />
                                            <span class="text-xs text-gray-600">{time.clone()}</span>
                                        </div>
                                        <div class="text-xs text-gray-300 leading-relaxed">
                                            <MentionText content=content />
                                        </div>
                                        // a reply has no reply box: its tips sit at
                                        // the far right of its footer
                                        <div class="flex items-start gap-2">
                                            <div class="min-w-0">
                                                <ReactionBar event_id=eid.clone() author_pubkey=author_pk.clone() />
                                            </div>
                                            <div class="ml-auto pl-2 mt-1">
                                                <TipControl event_id=eid author_pubkey=author_pk />
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            }
                        }).collect_view()
                    }}
                </div>
            </Show>

            // Inline reply composer
            <Show when=move || show_composer.get()>
                <div class="ml-4 mt-2 border-l-2 border-amber-500/30 pl-3">
                    <div class="flex gap-2">
                        <textarea
                            class="flex-1 bg-gray-800/50 border border-gray-700 rounded-lg p-2 text-sm text-gray-200 placeholder-gray-500 focus:border-amber-500/50 focus:outline-none resize-none"
                            rows="2"
                            placeholder="Write a reply..."
                            prop:value=move || reply_text.get()
                            on:input=move |ev| {
                                let val = event_target_value(&ev);
                                reply_text.set(val);
                            }
                            on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                                if ev.key() == "Escape" {
                                    show_composer.set(false);
                                }
                            }
                        />
                    </div>
                    <div class="flex justify-end gap-2 mt-1.5">
                        <button
                            class="px-3 py-1 text-xs text-gray-400 hover:text-white transition-colors rounded hover:bg-gray-800"
                            on:click=move |_| show_composer.set(false)
                        >
                            "Cancel"
                        </button>
                        <button
                            class=move || {
                                let has_text = !reply_text.get().trim().is_empty();
                                if has_text && !sending.get() {
                                    "px-3 py-1 text-xs font-medium bg-amber-600 hover:bg-amber-500 text-white rounded transition-colors"
                                } else {
                                    "px-3 py-1 text-xs font-medium bg-gray-700 text-gray-500 rounded cursor-not-allowed"
                                }
                            }
                            disabled=move || reply_text.get().trim().is_empty() || sending.get()
                            on:click=on_send_reply
                        >
                            {move || if sending.get() { "Sending..." } else { "Reply" }}
                        </button>
                    </div>
                </div>
            </Show>
        </div>
    }
}
