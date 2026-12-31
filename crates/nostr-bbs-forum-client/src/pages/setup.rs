//! Nickname setup page — shown after first-time registration.
//!
//! Publishes a kind 0 (metadata) event to the relay with the chosen nickname
//! and optional bio, then updates the auth store and navigates to `/forums`.

use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_query_map};
use leptos_router::NavigateOptions;
use nostr_bbs_core::{NostrEvent, UnsignedEvent};

use crate::app::safe_return_to;
use crate::auth::use_auth;
use crate::components::copy_key::CopyKey;
use crate::relay::RelayConnection;
use crate::replaceable::{read_current, Carried};

// -- Validation ---------------------------------------------------------------

fn validate_nickname(name: &str) -> Result<String, String> {
    let trimmed = name.trim().to_string();
    if trimmed.is_empty() {
        return Err("Nickname cannot be empty".into());
    }
    if trimmed.len() < 2 {
        return Err("Nickname must be at least 2 characters".into());
    }
    if trimmed.len() > 50 {
        return Err("Nickname must be 50 characters or fewer".into());
    }
    if trimmed != name {
        return Err("Nickname must not have leading or trailing whitespace".into());
    }
    Ok(trimmed)
}

/// The profile to publish for `name` and `about` (left as it is when empty):
/// `current` with those changed. `None` when `current` is not a JSON object,
/// so there is nothing to start from.
fn named_profile(current: Option<&str>, name: &str, about: &str) -> Option<String> {
    let mut profile: serde_json::Map<String, serde_json::Value> = match current {
        Some(held) => serde_json::from_str(held).ok()?,
        None => serde_json::Map::new(),
    };
    profile.insert("display_name".into(), name.into());
    // Beside a NIP-05 name this field is the username, not the display name.
    if !profile.contains_key("nip05") {
        profile.insert("name".into(), name.into());
    }
    if !about.is_empty() {
        profile.insert("about".into(), about.into());
    }
    Some(serde_json::Value::Object(profile).to_string())
}

/// The event that sets this name over `current`, the profile the relay holds.
fn named_event(
    author: &str,
    current: Option<&NostrEvent>,
    name: &str,
    about: &str,
) -> Option<UnsignedEvent> {
    let content = named_profile(current.map(|e| e.content.as_str()), name, about)?;
    let carried = current.map(Carried::from).unwrap_or_default();
    Some(carried.into_event(author, 0, content))
}

// -- Component ----------------------------------------------------------------

#[component]
pub fn SetupPage() -> impl IntoView {
    let auth = use_auth();
    let navigate = StoredValue::new(use_navigate());
    // Capture relay at component level — reactive context is unavailable
    // inside event handler closures and spawn_local in Leptos 0.7.
    let relay = expect_context::<RelayConnection>();

    let nickname = RwSignal::new(String::new());
    let about = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let is_submitting = RwSignal::new(false);
    let nick_valid = RwSignal::new(false);

    // Read returnTo query parameter — default to /forums.
    //
    // Same hostile-input validation as login.rs (ADR-090 closeout): only
    // app-internal relative paths survive, the `FORUM_BASE` prefix is stripped
    // on a segment boundary so `use_navigate` cannot double it, and the auth
    // routes (/login, /signup, /setup) are refused to avoid redirect loops.
    let query = use_query_map();
    let return_to = move || safe_return_to(&query.read().get("returnTo").unwrap_or_default());

    // Validate nickname on every keystroke
    let on_nick_input = move |ev: leptos::ev::Event| {
        let val = event_target_value(&ev);
        nickname.set(val.clone());
        match validate_nickname(&val) {
            Ok(_) => {
                nick_valid.set(true);
                error.set(None);
            }
            Err(e) => {
                nick_valid.set(false);
                // Only show error if user has typed something
                if !val.is_empty() {
                    error.set(Some(e));
                } else {
                    error.set(None);
                }
            }
        }
    };

    let on_about_input = move |ev: leptos::ev::Event| {
        let val = event_target_value(&ev);
        if val.len() <= 256 {
            about.set(val);
        }
    };

    let on_submit = move |_| {
        let name = nickname.get_untracked();
        let trimmed = match validate_nickname(&name) {
            Ok(n) => n,
            Err(e) => {
                error.set(Some(e));
                return;
            }
        };

        let bio = about.get_untracked().trim().to_string();
        let pubkey_hex = match auth.pubkey().get_untracked() {
            Some(pk) => pk,
            None => {
                error.set(Some("No pubkey available — please log in again".into()));
                return;
            }
        };

        is_submitting.set(true);
        error.set(None);

        let trimmed_for_ack = trimmed.clone();
        let relay = relay.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let current = match read_current(&relay, &pubkey_hex, 0, None).await {
                Ok(current) => current,
                Err(e) => {
                    let _ = is_submitting.try_set(false);
                    let _ = error.try_set(Some(format!(
                        "Not saved: your current profile could not be read ({e}). Please try again."
                    )));
                    return;
                }
            };
            let event = named_event(&pubkey_hex, current.as_ref(), &trimmed, &bio);
            let Some(unsigned) = event else {
                let _ = is_submitting.try_set(false);
                let _ = error.try_set(Some(
                    "Not saved: your current profile on the relay cannot be read, and saving would replace it."
                        .into(),
                ));
                return;
            };
            match auth.sign_event_async(unsigned).await {
                Ok(signed) => {
                    relay.publish(&signed);

                    auth.set_profile(&signed.pubkey, Some(trimmed_for_ack), None);
                    auth.complete_signup();

                    let dest = return_to();
                    navigate.with_value(|nav| {
                        nav(&dest, NavigateOptions::default());
                    });
                }
                Err(e) => {
                    is_submitting.set(false);
                    error.set(Some(format!("Failed to sign event: {}", e)));
                }
            }
        });
    };

    let about_chars = Memo::new(move |_| about.get().len());

    view! {
        <div class="min-h-[80vh] flex items-center justify-center px-4 relative overflow-hidden">
            // Ambient orbs
            <div class="ambient-orb ambient-orb-1" aria-hidden="true"></div>
            <div class="ambient-orb ambient-orb-2" aria-hidden="true"></div>
            <div class="ambient-orb ambient-orb-3" aria-hidden="true"></div>

            <div class="w-full max-w-md relative z-10">
                <div class="glass-card p-8 space-y-6">
                    // Header
                    <div class="text-center space-y-2">
                        <h1 class="text-3xl font-bold candy-gradient">
                            "Welcome"
                        </h1>
                        <p class="text-gray-400 text-sm">
                            "Set up your profile to join the community"
                        </p>
                        <div class="inline-flex items-center gap-1.5 bg-gray-800/60 rounded-full px-3 py-1 text-xs text-gray-500 mt-2">
                            {pubkey_icon_svg()}
                            <span class="font-mono">
                                {move || match auth.pubkey().get() {
                                    Some(pk) => view! { <CopyKey full=pk /> }.into_any(),
                                    None => "unknown".into_any(),
                                }}
                            </span>
                        </div>
                    </div>

                    // Error display
                    <Show when=move || error.get().is_some()>
                        <div class="bg-red-900/30 border border-red-700 rounded-lg p-3 text-red-300 text-sm">
                            {move || error.get().unwrap_or_default()}
                        </div>
                    </Show>

                    // Nickname field
                    <div class="space-y-2">
                        <label for="nickname" class="block text-sm font-medium text-gray-300">
                            "Nickname"
                            <span class="text-red-400 ml-0.5">"*"</span>
                        </label>
                        <input
                            id="nickname"
                            type="text"
                            placeholder="Choose a nickname (2-50 characters)"
                            on:input=on_nick_input
                            prop:value=move || nickname.get()
                            maxlength="50"
                            class="w-full bg-gray-800 border border-gray-600 focus:border-amber-500 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-1 focus:ring-amber-500"
                        />
                        <div class="flex justify-between text-xs">
                            <Show when=move || nick_valid.get()>
                                <span class="text-green-400">"Looks good!"</span>
                            </Show>
                            <Show when=move || !nick_valid.get()>
                                <span></span>
                            </Show>
                            <span class="text-gray-600">
                                {move || format!("{}/50", nickname.get().len())}
                            </span>
                        </div>
                    </div>

                    // Bio / About field (optional)
                    <div class="space-y-2">
                        <label for="about" class="block text-sm font-medium text-gray-300">
                            "About "
                            <span class="text-gray-600 font-normal">"(optional)"</span>
                        </label>
                        <textarea
                            id="about"
                            placeholder="Tell people a bit about yourself"
                            on:input=on_about_input
                            prop:value=move || about.get()
                            rows="3"
                            maxlength="256"
                            class="w-full bg-gray-800 border border-gray-600 focus:border-amber-500 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-1 focus:ring-amber-500 resize-none"
                        />
                        <div class="text-right text-xs text-gray-600">
                            {move || format!("{}/256", about_chars.get())}
                        </div>
                    </div>

                    // Submit button
                    <button
                        on:click=on_submit
                        disabled=move || !nick_valid.get() || is_submitting.get()
                        class="w-full bg-amber-500 hover:bg-amber-400 disabled:bg-amber-700 disabled:cursor-not-allowed text-gray-900 font-semibold py-3 px-4 rounded-xl transition-colors flex items-center justify-center gap-2"
                    >
                        <Show
                            when=move || is_submitting.get()
                            fallback=|| view! {
                                {arrow_right_icon_svg()}
                                <span>"Continue"</span>
                            }
                        >
                            <span class="animate-spin inline-block w-5 h-5 border-2 border-gray-900 border-t-transparent rounded-full"></span>
                            <span>"Publishing profile..."</span>
                        </Show>
                    </button>

                    // Security note
                    <div class="flex items-center justify-center gap-2 text-xs text-gray-500 pt-1">
                        {shield_icon_svg()}
                        <span>"Your nickname and bio are visible to other community members"</span>
                    </div>
                </div>
            </div>
        </div>
    }
}

// -- SVG icons ----------------------------------------------------------------

fn pubkey_icon_svg() -> impl IntoView {
    view! {
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z"
                stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}

fn arrow_right_icon_svg() -> impl IntoView {
    view! {
        <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M13.5 4.5L21 12m0 0l-7.5 7.5M21 12H3"
                stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}

fn shield_icon_svg() -> impl IntoView {
    view! {
        <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"/>
        </svg>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_str, json, Value};

    #[test]
    fn a_name_is_set_over_the_profile_that_is_there() {
        let is = |held: Option<&str>, about: &str| -> Option<Value> {
            named_profile(held, "Mem", about).map(|p| from_str(&p).unwrap())
        };
        assert_eq!(
            is(None, ""),
            Some(json!({"name": "Mem", "display_name": "Mem"}))
        );
        assert_eq!(
            is(
                Some(r#"{"name":"old","about":"me","picture":"p","lud16":"a@b"}"#),
                ""
            ),
            Some(
                json!({"name": "Mem", "display_name": "Mem", "about": "me", "picture": "p", "lud16": "a@b"})
            )
        );
        assert_eq!(
            is(Some(r#"{"name":"mem","nip05":"mem@host"}"#), "new"),
            Some(
                json!({"name": "mem", "nip05": "mem@host", "display_name": "Mem", "about": "new"})
            )
        );
        assert_eq!(is(Some("not json"), ""), None);
    }

    #[test]
    fn the_name_is_set_with_every_tag_of_the_profile_and_a_later_time() {
        let tag = |t: &[&str]| t.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let mut held = NostrEvent {
            id: String::new(),
            pubkey: "me".into(),
            created_at: 9_000_000_000,
            kind: 0,
            tags: vec![
                tag(&["x", "1", "2"]),
                tag(&["i", "a"]),
                tag(&["x", "1", "2"]),
            ],
            content: r#"{"name":"old","lud16":"a@b"}"#.into(),
            sig: String::new(),
        };
        let event = named_event("me", Some(&held), "Mem", "").unwrap();
        assert_eq!((event.kind, event.pubkey.as_str()), (0, "me"));
        assert_eq!(event.tags, held.tags);
        assert_eq!(event.created_at, held.created_at + 1);
        assert_eq!(
            from_str::<Value>(&event.content).unwrap()["lud16"],
            json!("a@b")
        );
        let first = named_event("me", None, "Mem", "").unwrap();
        assert!(first.tags.is_empty() && first.created_at < held.created_at);
        held.content = "not json".into();
        assert!(named_event("me", Some(&held), "Mem", "").is_none());
    }
}
