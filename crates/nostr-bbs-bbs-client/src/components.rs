//! Shared retro TUI UI primitives: toast bar, copy-key buttons, author badges,
//! phosphor Markdown renderer, and QR SVG helper.

use leptos::prelude::*;
use nostr_bbs_client_core::agent_disclosure::{
    badge_state, now_secs, try_use_agent_disclosure, BadgeState, DISCLOSURE_TTL_SECS,
};
use nostr_bbs_client_core::name_cache::use_display_name_tracked;
use nostr_bbs_client_core::toast::{use_toasts, ToastVariant};
use nostr_bbs_client_core::utils::{clipboard, sanitize, set_timeout_once, shorten_pubkey};

use crate::router::{use_router, Route};

/// Fixed terminal toast bar (wired to shared `nostr_bbs_client_core::toast::ToastStore`).
#[component]
pub fn BbsToastBar() -> impl IntoView {
    let store = use_toasts();
    let toasts = store.toasts();

    view! {
        <div class="bbs-toasts" role="status" aria-live="polite">
            <For
                each=move || toasts.get()
                key=|t| t.id
                let:toast
            >
                {
                    let cls = match toast.variant {
                        ToastVariant::Success => "bbs-toast bbs-toast-ok",
                        ToastVariant::Error => "bbs-toast bbs-toast-err",
                        ToastVariant::Warning => "bbs-toast bbs-toast-warn",
                        ToastVariant::Info => "bbs-toast bbs-toast-info",
                    };
                    let glyph = match toast.variant {
                        ToastVariant::Success => "[OK]",
                        ToastVariant::Error => "[ERR]",
                        ToastVariant::Warning => "[WARN]",
                        ToastVariant::Info => "[INFO]",
                    };
                    let id = toast.id;
                    view! {
                        <div class=cls>
                            <span class="bbs-toast-glyph">{glyph}</span>
                            <span class="bbs-toast-msg">{toast.message.clone()}</span>
                            <button
                                type="button"
                                class="bbs-icon-btn"
                                aria-label="Dismiss"
                                on:click=move |_| store.dismiss(id)
                            >"×"</button>
                        </div>
                    }
                }
            </For>
        </div>
    }
}

/// A member's WebID, resolved from their pod's DID document so it follows the
/// layout recorded for that pod (never guessed from the public key). Shows
/// `…` while loading and `unavailable` if the pod cannot say.
#[component]
pub fn WebIdRow(
    /// Pod API base URL.
    #[prop(into)]
    pod_api: String,
    /// Member's hex public key.
    #[prop(into)]
    pubkey: String,
    /// Text before the WebID.
    #[prop(into)]
    prefix: String,
) -> impl IntoView {
    let webid = RwSignal::new(Option::<Result<String, String>>::None);
    // The fetch is wasm-only; a native build (tests) never resolves one.
    #[cfg(target_arch = "wasm32")]
    {
        let (pod_api, pubkey) = (pod_api.clone(), pubkey.clone());
        wasm_bindgen_futures::spawn_local(async move {
            let r = crate::pod::fetch_webid(&pod_api, &pubkey).await;
            let _ = webid.try_set(Some(r));
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (&pod_api, &pubkey);
        webid.set(Some(Err("no fetch outside the browser".into())));
    }
    view! {
        <div class="tui-row-between">
            <span>
                <strong>{prefix}</strong>
                {move || match webid.get() {
                    None => "…".to_string(),
                    Some(Ok(w)) => w,
                    Some(Err(_)) => "unavailable".to_string(),
                }}
            </span>
            {move || webid.get().and_then(|r| r.ok()).map(|w| view! {
                <CopyKeyBtn full=w label="copy WebID" />
            })}
        </div>
    }
}

/// Click-to-copy button for a public key / npub / address.
#[component]
pub fn CopyKeyBtn(
    #[prop(into)] full: String,
    #[prop(optional, into)] label: Option<String>,
) -> impl IntoView {
    let copied = RwSignal::new(false);
    let shown = label.unwrap_or_else(|| shorten_pubkey(&full));
    let full_for_click = full.clone();
    view! {
        <button
            type="button"
            class="bbs-copy-btn"
            title=format!("Copy {full}")
            on:click=move |ev| {
                ev.stop_propagation();
                let f = full_for_click.clone();
                clipboard::copy_text_then(&f, move |ok| {
                    if ok {
                        copied.set(true);
                        nostr_bbs_client_core::utils::set_timeout_once(
                            move || { let _ = copied.try_set(false); },
                            1400,
                        );
                    }
                });
            }
        >
            {move || if copied.get() { "✓ copied".to_string() } else { format!("{shown} ⧉") }}
        </button>
    }
}

/// Author display chip: resolved display name (links to `#/profile/<pk>`) +
/// honest agent disclosure pill (when the registry marks them as an agent).
#[component]
pub fn AuthorChip(#[prop(into)] pubkey: String) -> impl IntoView {
    let router = use_router();
    let pk_name = pubkey.clone();
    let pk_nav = pubkey.clone();
    let pk_agent = pubkey.clone();

    view! {
        <span class="bbs-author-chip">
            <button
                type="button"
                class="bbs-author-btn"
                on:click=move |ev| {
                    ev.stop_propagation();
                    router.go(Route::Profile { pubkey: pk_nav.clone() });
                }
            >
                {move || use_display_name_tracked(&pk_name)}
            </button>
            {move || {
                let cache = try_use_agent_disclosure()?;
                let entry = cache.lookup(&pk_agent);
                let st = badge_state(&cache.status(), entry.as_ref(), now_secs(), DISCLOSURE_TTL_SECS);
                match st {
                    BadgeState::Agent { registered_by, .. } => {
                        let owner = use_display_name_tracked(&registered_by);
                        Some(view! {
                            <span class="bbs-badge bbs-badge-info" title=format!("Agent authorised by {owner}")>
                                "AGENT"
                            </span>
                        }.into_any())
                    }
                    _ => None,
                }
            }}
        </span>
    }
}

/// Render user-authored Markdown safely in phosphor terminal styling using
/// `nostr_bbs_client_core::utils::sanitize::render_markdown`.
#[component]
pub fn MarkdownBody(#[prop(into)] content: String) -> impl IntoView {
    let html = sanitize::sanitize_markdown(&content);
    view! { <div class="bbs-md" inner_html=html></div> }
}

/// Render an SVG QR code completely in-WASM (never exposes secrets to JS).
pub fn qr_svg(payload: &str) -> Option<String> {
    use qrcode::render::svg;
    use qrcode::{EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(180, 180)
            .dark_color(svg::Color("#0a0a0a"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

/// Launch the UA 571-C Aliens Sentry Gun overlay defined in `index.html`.
pub fn launch_sentry() {
    #[cfg(target_arch = "wasm32")]
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        if let Ok(ev) = web_sys::CustomEvent::new("bbs:sentry") {
            let _ = doc.dispatch_event(&ev);
        }
    }
}

/// Why members-only boards are not loading while the relay sign-in waits for
/// a signing extension or has failed, with a way to ask again. Its outer
/// element is always there (a live region, and where keyboard focus goes when
/// the button goes); it is empty while sign-in is going well.
#[component]
pub fn SignInNotice() -> impl IntoView {
    use nostr_bbs_client_core::relay::sign_in_line::{use_sign_in_line, Shown};
    let sign_in = use_sign_in_line();
    let can_ask = move || sign_in.shown.get().is_some_and(|s| s.can_ask);
    let signed_out = nostr_bbs_client_core::auth::use_auth().signed_out_notice();
    let keys = nostr_bbs_client_core::zone_crypto::key_check::use_key_check_line();
    let can_check = move || keys.shown.with(|s| s.as_ref().is_some_and(|s| s.can_ask));
    view! {
        <div node_ref=sign_in.root tabindex="-1" style="outline:none" role="status" aria-live="polite">
            <Show when=move || sign_in.shown.with(Option::is_some)>
                <div class="tui-card">
                    <p class="tui-muted">{move || sign_in.shown.get().map(|s| s.text)}</p>
                    // `aria-disabled`, not `disabled`: a disabled button would
                    // drop keyboard focus.
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm"
                        style:opacity=move || if can_ask() { "1" } else { "0.6" }
                        aria-disabled=move || (!can_ask()).then_some("true")
                        on:focus=move |_| sign_in.focus_taken()
                        on:click=move |_| sign_in.ask_again()
                    >"[ "{move || sign_in.shown.get().map(Shown::button)}" ]"</button>
                </div>
            </Show>
            // A missing zone key may be in messages the extension has to open.
            <Show when=move || keys.shown.with(Option::is_some)>
                <div class="tui-card" data-testid="key-check">
                    <p class="tui-muted">{move || keys.shown.get().map(|s| s.text)}</p>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm"
                        style:opacity=move || if can_check() { "1" } else { "0.6" }
                        aria-disabled=move || (!can_check()).then_some("true")
                        on:click=move |_| keys.check()
                    >"[ "{move || keys.shown.get().map(|s| s.button)}" ]"</button>
                </div>
            </Show>
            <Show when=move || signed_out.with(Option::is_some)>
                <div class="tui-card" data-testid="signed-out-notice">
                    <p class="tui-muted">{move || signed_out.get()}</p>
                    <a class="bbs-btn bbs-btn-sm" href="#/settings">"[ Sign in ]"</a>
                </div>
            </Show>
        </div>
    }
}

/// The way to a missing key, in the post that needs it: with a signing
/// extension the key may be in a message the extension has not opened yet.
/// Nothing when there is nothing to open.
#[component]
pub fn KeyOffer() -> impl IntoView {
    use nostr_bbs_client_core::zone_crypto::key_check::{use_key_check_line, IN_POST};
    let keys = use_key_check_line();
    let can_check = move || keys.shown.with(|s| s.as_ref().is_some_and(|s| s.can_ask));
    view! {
        <Show when=move || keys.shown.with(Option::is_some)>
            <div class="tui-stack" data-testid="key-offer">
                <span class="tui-muted">{IN_POST}</span>
                <button
                    type="button"
                    class="bbs-btn bbs-btn-sm"
                    style:opacity=move || if can_check() { "1" } else { "0.6" }
                    aria-disabled=move || (!can_check()).then_some("true")
                    on:click=move |_| keys.check()
                >"[ "{move || keys.shown.get().map(|s| s.button)}" ]"</button>
            </div>
        </Show>
    }
}

/// Shared empty-state card with optional action hint.
#[component]
pub fn EmptyCard(#[prop(into)] title: String, #[prop(into)] body: String) -> impl IntoView {
    view! {
        <div class="tui-card tui-empty">
            <div class="tui-empty-title">{title}</div>
            <p class="tui-muted">{body}</p>
        </div>
    }
}

/// The dialog signing out may need: what stays on this device, and what
/// checking would ask of a signing extension. Mounted once.
#[component]
pub fn SignOutDialog() -> impl IntoView {
    use nostr_bbs_client_core::zone_crypto::sign_out::{show_what_stayed, use_sign_out, Choice};
    let sign_out = use_sign_out();
    show_what_stayed();
    // Focus goes in with each step, so that Escape and Tab work and the
    // page's own shortcuts do not act behind the dialog.
    let frame = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if sign_out.dialog.with(Option::is_some) {
            if let Some(el) = frame.get() {
                let _ = el.focus();
            }
        }
    });
    view! {
        <Show when=move || sign_out.dialog.with(Option::is_some)>
            <div
                node_ref=frame
                tabindex="-1"
                class="bbs-overlay"
                role="dialog"
                aria-modal="true"
                aria-label=move || sign_out.dialog.get().map(|d| d.title)
                data-testid="sign-out-dialog"
                on:keydown=move |ev| {
                    ev.stop_propagation();
                    if ev.key() == "Escape" {
                        sign_out.choose(Choice::Stay);
                    }
                }
            >
                <div class="bbs-modal">
                    <div class="bbs-modal-body tui-stack" style="padding:1rem" aria-live="polite">
                        {move || sign_out.dialog.get().map(|d| view! {
                            <strong>{d.title}</strong>
                            {d.text.into_iter().map(|t| view! { <p class="tui-muted">{t}</p> }).collect_view()}
                            {d.buttons.into_iter().map(|(choice, label)| view! {
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-sm"
                                    on:click=move |_| sign_out.choose(choice)
                                >"[ "{label}" ]"</button>
                            }).collect_view()}
                        })}
                    </div>
                </div>
            </div>
        </Show>
    }
}

/// Give the answer once the click is over: it takes the dialog away, and the
/// click is still on its way through the elements around the button.
fn answer(go_on: bool) {
    set_timeout_once(
        move || nostr_bbs_client_core::auth::answer_question(go_on),
        0,
    );
}

/// The question before another account's stored key is removed from this device.
/// Mounted once, for every way to sign in. Escape and a click outside cancel.
#[component]
pub fn ReplaceDialog() -> impl IntoView {
    use nostr_bbs_client_core::auth::{use_question, CANCEL, CONTINUE};
    let question = use_question();
    let first = NodeRef::<leptos::html::Button>::new();
    Effect::new(move |_| {
        if question.with(Option::is_some) {
            if let Some(el) = first.get() {
                let _ = el.focus();
            }
        }
    });
    view! {
        <Show when=move || question.with(Option::is_some)>
            <div
                tabindex="-1"
                class="bbs-overlay"
                role="dialog"
                aria-modal="true"
                aria-label=move || question.get().map(|q| q.title)
                data-testid="replace-dialog"
                on:click=move |_| answer(false)
                on:keydown=move |ev| {
                    ev.stop_propagation();
                    if ev.key() == "Escape" {
                        answer(false);
                    }
                }
            >
                <div class="bbs-modal" on:click=|ev| ev.stop_propagation()>
                    <div class="bbs-modal-body tui-stack" style="padding:1rem">
                        {move || question.get().map(|q| view! {
                            <strong>{q.title}</strong>
                            {q.text.iter().map(|t| view! { <p class="tui-muted">{*t}</p> }).collect_view()}
                        })}
                        <button
                            node_ref=first
                            type="button"
                            class="bbs-btn bbs-btn-sm"
                            on:click=move |_| answer(false)
                        >"[ "{CANCEL}" ]"</button>
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-sm"
                            on:click=move |_| answer(true)
                        >"[ "{CONTINUE}" ]"</button>
                    </div>
                </div>
            </div>
        </Show>
    }
}

/// Private messages waiting for a signing extension to open them: how many,
/// the button that opens them, and the choice to open new ones as they arrive.
/// Renders nothing when the page holds the member's key.
#[component]
pub fn OpenMessages(
    /// Said above the line, while there is one.
    #[prop(optional)]
    note: Option<&'static str>,
) -> impl IntoView {
    let mail = nostr_bbs_client_core::dm::opening::use_open_messages_line();
    let button = Memo::new(move |_| mail.shown.get().and_then(|s| s.button));
    let can_ask = move || button.get().is_some_and(|b| b.can_ask);
    view! {
        <Show when=move || mail.shown.with(Option::is_some)>
            <div class="tui-card tui-stack" data-testid="open-messages">
                {note.map(|n| view! { <p class="tui-muted">{n}</p> })}
                <p class="tui-muted" role="status">
                    {move || mail.shown.get().map(|s| s.text)}
                </p>
                <Show when=move || button.with(Option::is_some)>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm"
                        style:opacity=move || if can_ask() { "1" } else { "0.6" }
                        aria-disabled=move || (!can_ask()).then_some("true")
                        on:click=move |_| mail.open()
                    >"[ "{move || button.get().map(|b| b.label)}" ]"</button>
                </Show>
                <label class="tui-row tui-muted">
                    <input
                        type="checkbox"
                        prop:checked=move || mail.shown.get().is_some_and(|s| s.auto)
                        on:change=move |ev| mail.set_auto(event_target_checked(&ev))
                    />
                    {nostr_bbs_client_core::dm::opening::AUTO_LABEL}
                </label>
                <p class="tui-muted">{nostr_bbs_client_core::dm::opening::AUTO_NOTE}</p>
            </div>
        </Show>
    }
}
