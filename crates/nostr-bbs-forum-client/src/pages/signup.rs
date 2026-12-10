//! Signup wizard — 3 phases:
//!
//! 1. **Identity**: display name (the public screen name, required) + an
//!    OPTIONAL, admin-only real name (stored server-side in D1 via
//!    `POST /api/profile/real-name`, never published). No NIP-05 handle is
//!    claimed here — the federated `@host` handle is an advanced opt-in that
//!    users can claim later from Settings, so onboarding stays to the two
//!    fields a newcomer actually needs.
//! 2. **Profile**: a short, reassuring confirmation that the account exists and
//!    lives on the user's device. The raw technical identifiers (public key,
//!    Solid WebID, git-pod clone command — per ADR-089) are kept behind an
//!    "Advanced details" disclosure so they stay AVAILABLE without dominating
//!    the page; the real safety net is the key backup in the next step. The
//!    keypair is still generated on-device and the pod is still provisioned
//!    eagerly (`POST {POD_API}/.provision`) — only the copy/layout changed.
//! 3. **Backup**: a single printable recovery sheet that folds in the recovery
//!    key, sign-in QR and plain-English notes — one download keeps access.
//!    Required before exit (ADR-095).
//!
//! UX note (operator guidance): users don't care about Nostr, relays, pods,
//! keypairs or NIP-XX — but "private" is good. The primary reading path leads
//! with plain-English benefits; protocol terms are de-emphasised behind
//! disclosures or wrapped in `InfoTerm` explainers. No functionality is
//! removed — only the cognitive load.
//!
//! Uses the JSS-derived primitives shipped in solid-pod-rs 0.5: provision-keys
//! (pod is provisioned on first authed request), JSON-LD WebID export
//! (`<pod_url>/profile/card.jsonld` for a new pod; a pod created before that
//! keeps `profile/card`), and git-auto-init (`git clone <pod_url>`).

use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_query_map};
use leptos_router::NavigateOptions;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};

use solid_pod_rs::webid::{pod_git_clone_url, webid_jsonld_url};

use crate::app::{base_href, safe_return_to};
use crate::auth::use_auth;
use crate::components::copy_key::CopyKey;
use crate::components::info_term::InfoTerm;
use crate::components::recovery_sheet::RecoverySheet;
use crate::components::toast::{use_toasts, ToastVariant};
use crate::utils::relay_url::relay_url;
use crate::utils::shorten_pubkey;

const POD_API: &str = match option_env!("VITE_POD_API_URL") {
    Some(u) => u,
    None => "https://pod.example.com",
};
const AUTH_API: &str = match option_env!("VITE_AUTH_API_URL") {
    Some(u) => u,
    None => "https://auth.example.com",
};

/// Write `text` to the system clipboard and pop a toast labelled
/// "{what} copied" (or the shared failure toast). Kept as a named helper to
/// keep all on:click handlers `FnMut` for Leptos.
fn clipboard_copy(text: &str, what: &str, toasts: crate::components::toast::ToastStore) {
    crate::utils::clipboard::copy_with_toast(
        text,
        format!("{what} copied"),
        ToastVariant::Success,
        toasts,
    );
}

/// Signup wizard phases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Identity,
    Profile,
    Backup,
}

/// Slugify a display name into a candidate NIP-05 handle, with a short pubkey
/// suffix so it is unique WITHOUT an availability round-trip and always valid
/// (`^[a-z0-9][a-z0-9_-]{2,29}$`). The user never types this — it is derived so
/// every new account still gets a federated handle AND, crucially, an admin
/// registration record: the auth-worker keys the admin registrations / auth
/// queue and the admin-only real name off the `username_reservations` row that
/// the claim creates. (A real-name-only POST cannot create that row — the table
/// requires a username PK — which is why a username-less signup left new joiners
/// invisible to the admin queue and silently dropped their real name.)
fn derive_username(display: &str, pubkey: &str) -> String {
    let mut slug: String = display
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    // First char must be [a-z0-9]; trim any leading separators.
    while slug
        .chars()
        .next()
        .map(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .unwrap_or(false)
    {
        slug.remove(0);
    }
    if slug.is_empty() {
        slug = "user".to_string();
    }
    slug.truncate(22);
    let suffix: String = pubkey.chars().take(6).collect();
    let suffix = if suffix.len() == 6 {
        suffix
    } else {
        "000000".to_string()
    };
    format!("{slug}-{suffix}")
}

/// Claim the (auto-derived) NIP-05 handle for the caller, attaching the OPTIONAL
/// admin-only real name. `POST {AUTH_API}/api/username/claim` (NIP-98). The claim
/// creates the `username_reservations` row the admin registrations / auth queue
/// reads AND stores the admin-only real name (which is NEVER published to kind-0
/// / the relay). Best-effort: a failure is non-fatal (logged, signup continues).
async fn claim_username(
    name: &str,
    real_name: Option<&str>,
    auth: crate::auth::AuthStore,
) -> Result<(), String> {
    let url = format!("{}/api/username/claim", AUTH_API);
    let signer = auth.get_signer().ok_or("no signer")?;
    let body = match real_name {
        Some(r) if !r.trim().is_empty() => {
            serde_json::json!({ "username": name, "real_name": r.trim() }).to_string()
        }
        _ => serde_json::json!({ "username": name }).to_string(),
    };
    let token = crate::auth::nip98::create_nip98_token_with_signer(
        &*signer,
        &url,
        "POST",
        Some(body.as_bytes()),
    )
    .await
    .map_err(|e| format!("nip98: {e}"))?;

    let win = web_sys::window().ok_or("no window")?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    let headers = web_sys::Headers::new().map_err(|e| format!("{e:?}"))?;
    headers
        .set("Authorization", &format!("Nostr {token}"))
        .map_err(|e| format!("{e:?}"))?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| format!("{e:?}"))?;
    init.set_headers(&headers);
    init.set_body(&body.into());
    let req = web_sys::Request::new_with_str_and_init(&url, &init).map_err(|e| format!("{e:?}"))?;
    let resp_val = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| "bad response".to_string())?;
    if !resp.ok() {
        return Err(format!("claim failed: HTTP {}", resp.status()));
    }
    Ok(())
}

/// Eagerly provision the caller's Solid pod at signup (`POST {POD_API}/.provision`,
/// NIP-98 authed — the pod owner is the authed pubkey). Previously the pod was
/// only created lazily on first pod access; provisioning here means every new
/// account gets its WebID/TypeIndex/inbox/media containers immediately. 201 =
/// created, 409 = already exists; both are success. Fire-and-forget — a failure
/// is non-fatal because the lazy first-access path still provisions later.
///
/// Returns the WebID the pod worker reports for the pod, which follows the
/// layout it RECORDED for the pod: the 201 body names it, and after a 409 (a pod
/// that already existed) the pod's DID document does. `None` when the worker
/// named none; the page then shows the WebID a new pod gets.
async fn provision_pod(auth: crate::auth::AuthStore) -> Result<Option<String>, String> {
    // The pod-worker provisions per-pod at POST /pods/{pubkey}/.provision (a bare
    // /.provision is 404, which left the pod unprovisioned → uploads 403'd).
    let pubkey = auth.pubkey().get_untracked().ok_or("no pubkey")?;
    let url = format!("{}/pods/{}/.provision", POD_API, pubkey);
    let signer = auth.get_signer().ok_or("no signer")?;
    let token = crate::auth::nip98::create_nip98_token_with_signer(&*signer, &url, "POST", None)
        .await
        .map_err(|e| format!("nip98: {e}"))?;
    let win = web_sys::window().ok_or("no window")?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    let headers = web_sys::Headers::new().map_err(|e| format!("{e:?}"))?;
    headers
        .set("Authorization", &format!("Nostr {token}"))
        .map_err(|e| format!("{e:?}"))?;
    init.set_headers(&headers);
    let req = web_sys::Request::new_with_str_and_init(&url, &init).map_err(|e| format!("{e:?}"))?;
    let resp_val = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| "bad response".to_string())?;
    match resp.status() {
        201 => {
            let text = JsFuture::from(resp.text().map_err(|e| format!("{e:?}"))?)
                .await
                .map_err(|e| format!("{e:?}"))?
                .as_string()
                .unwrap_or_default();
            Ok(webid_from_provision_body(&text, &pubkey))
        }
        409 => Ok(resolve_webid_from_did_document(&pubkey).await),
        s => Err(format!("HTTP {s}")),
    }
}

/// True when `webid` is an `http(s)` WebID of exactly this member's pod
/// (`…/pods/<hex>/profile/card#me` or `…/profile/card.jsonld#me`). The host is
/// not compared: the pod worker names itself by the request origin or its
/// configured public base, which need not equal `POD_API` character for
/// character; the member and the card are what must match.
fn is_pod_webid(webid: &str, pubkey: &str) -> bool {
    let Some(rest) = webid
        .strip_prefix("https://")
        .or_else(|| webid.strip_prefix("http://"))
    else {
        return false;
    };
    [
        format!("/pods/{pubkey}/profile/card#me"),
        format!("/pods/{pubkey}/profile/card.jsonld#me"),
    ]
    .iter()
    .any(|tail| {
        rest.strip_suffix(tail.as_str())
            .is_some_and(|host| !host.is_empty() && !host.contains(['#', '?', ' ']))
    })
}

/// The `webId` of a `.provision` 201 body, accepted only if it is this pod's.
fn webid_from_provision_body(body: &str, pubkey: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let webid = v.get("webId")?.as_str()?;
    is_pod_webid(webid, pubkey).then(|| webid.to_string())
}

/// The WebID the pod's DID document names (the document carries the layout the
/// pod worker recorded), accepted only if it is one of this pod's two possible
/// WebIDs.
async fn resolve_webid_from_did_document(pubkey: &str) -> Option<String> {
    let url = format!("{}/.well-known/did/nostr/{}.json", POD_API, pubkey);
    let win = web_sys::window()?;
    let resp: web_sys::Response = JsFuture::from(win.fetch_with_str(&url))
        .await
        .ok()?
        .dyn_into()
        .ok()?;
    if !resp.ok() {
        return None;
    }
    let text = JsFuture::from(resp.text().ok()?).await.ok()?.as_string()?;
    let doc: serde_json::Value = serde_json::from_str(&text).ok()?;
    doc.get("alsoKnownAs")?
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .find(|w| is_pod_webid(w, pubkey))
        .map(str::to_string)
}

#[component]
pub fn SignupPage() -> impl IntoView {
    let auth = use_auth();
    let zone_access = crate::stores::zone_access::use_zone_access();
    let pubkey = auth.pubkey();
    let is_authed = auth.is_authenticated();
    let error = auth.error();
    let navigate = StoredValue::new(use_navigate());
    let toasts = use_toasts();
    // The WebID the pod worker reported once it provisioned (or found) the pod.
    let confirmed_webid = RwSignal::new(Option::<String>::None);

    let display_name = RwSignal::new(String::new());
    let real_name = RwSignal::new(String::new());
    let phase = RwSignal::new(Phase::Identity);
    let privkey_hex = RwSignal::new(String::new());
    let is_busy = RwSignal::new(false);
    // ADR-095 gate: the finish/exit control in the Backup phase stays disabled
    // until the recovery sheet has been printed AND confirmed (`sheet_ready`),
    // unless the user takes the explicit advanced override.
    let sheet_ready = RwSignal::new(false);
    let advanced_override = RwSignal::new(false);
    // At the finish step: store the generated key in this browser and stay
    // signed in. On by default (operator decision 2026-11-28); untick on a
    // shared device.
    let remember = RwSignal::new(true);
    // Phase 2: the raw technical identifiers (public key / WebID / git clone)
    // are collapsed by default — they are informational, not the safety net.
    let show_advanced = RwSignal::new(false);

    // returnTo: same hostile-input validation as login.rs (ADR-090 closeout) —
    // app-internal relative paths only, everything else falls back to /forums.
    let query = use_query_map();
    let return_to = move || safe_return_to(&query.read().get("returnTo").unwrap_or_default());

    // Phase 1 → 2: create identity (generate key, publish kind-0, store the
    // optional admin-only real name, provision the pod).
    let do_create = move || {
        let display = display_name.get_untracked().trim().to_string();
        if display.is_empty() || display.len() < 2 {
            auth.set_error("Display name must be at least 2 characters");
            return;
        }
        if display.len() > 50 {
            auth.set_error("Display name must be 50 characters or fewer");
            return;
        }
        auth.clear_error();
        is_busy.set(true);

        // The OPTIONAL real name is admin-only — it goes to the auth-worker D1
        // and is NEVER published to kind-0 / the relay.
        let real = real_name.get_untracked().trim().to_string();
        let real_opt = if real.is_empty() { None } else { Some(real) };

        // Generate key + register. This also installs a Signer (see auth/mod.rs).
        match auth.register_with_generated_key(&display) {
            Ok(hex) => {
                privkey_hex.set(hex);
                let auth_for_pod = auth;
                let display_for_handle = display.clone();
                spawn_local(async move {
                    // Auto-derive a federated handle from the display name (no
                    // prompt) and claim it. The claim creates the auth-worker
                    // registration row that the admin auth queue reads AND stores
                    // the optional admin-only real name. Without a claim there is
                    // no registration row, so new joiners were invisible to the
                    // admin and their real name was silently dropped.
                    let pubkey = auth.pubkey().get_untracked().unwrap_or_default();
                    if !pubkey.is_empty() {
                        let handle = derive_username(&display_for_handle, &pubkey);
                        match claim_username(&handle, real_opt.as_deref(), auth).await {
                            Ok(()) => {
                                // The claim just granted this joiner their cohorts
                                // server-side (auto-approval). Re-fetch zone access
                                // so the client learns them now — without this a
                                // new joiner keeps the empty cohorts read before
                                // the grant and is never landed in their zone.
                                zone_access.refresh();
                            }
                            Err(e) => web_sys::console::warn_1(
                                &format!("[signup] handle claim deferred: {e}").into(),
                            ),
                        }
                    }
                    // Eagerly provision the Solid pod (non-blocking; lazy path
                    // still covers any failure on first pod access).
                    match provision_pod(auth_for_pod).await {
                        Ok(reported) => {
                            confirmed_webid.set(reported);
                            web_sys::console::log_1(&"[signup] pod provisioned".into());
                        }
                        Err(e) => web_sys::console::warn_1(
                            &format!("[signup] pod provision deferred: {e}").into(),
                        ),
                    }
                    is_busy.set(false);
                    phase.set(Phase::Profile);
                });
            }
            Err(e) => {
                auth.set_error(&e);
                is_busy.set(false);
            }
        }
    };

    // The real exit: confirm backup + navigate away. Performs no gating itself
    // so it can be reused by both the gated finish button and the override.
    let finish_signup = Callback::new(move |()| {
        // Honour the "keep me signed in" opt-in: on = move the generated key to
        // durable localStorage; off (default) = leave it session-scoped.
        auth.set_remember_me(remember.get_untracked());
        auth.confirm_nsec_backup();
        let dest = return_to();
        navigate.with_value(|nav| nav(&dest, NavigateOptions::default()));
    });

    // Redirect if already authenticated AND not in the middle of the new
    // wizard. Crucially we hold the user inside Phases 2 and 3 (profile +
    // backup) — they only flow to `/forums` via the explicit finish control.
    // Pre-existing returning users (no signup in flight, is_busy never set)
    // still get the redirect.
    Effect::new(move |_| {
        if is_authed.get() && phase.get() == Phase::Identity && !is_busy.get() {
            let dest = return_to();
            navigate.with_value(|nav| nav(&dest, NavigateOptions::default()));
        }
    });

    // Derived identity bundle (Phase 2 reveal).
    // NOTE: this is the user being shown THEIR OWN freshly-minted pubkey during
    // signup. There is no kind-0 profile to resolve against yet, and a name would
    // be meaningless — the shortened hex *is* the correct, canonical thing to
    // display. The full key is exposed via the copy affordance below (the reveal
    // card renders a copy button next to this value), so we intentionally do NOT
    // route this through use_display_name_memo.
    let pubkey_short = Memo::new(move |_| {
        pubkey
            .get()
            .map(|pk| shorten_pubkey(&pk))
            .unwrap_or_default()
    });
    // Per-user pod / WebID / git-clone URLs are built upstream
    // (solid-pod-rs::webid). The forum-client inherits these helpers via
    // the `solid-pod-rs` workspace dep so we never hand-roll
    // `format!("{base}/pods/{pk}/…")` in the UI.
    //
    // Signup generates a fresh key, so its pod is a NEW pod and gets the JSON-LD
    // card: `webid_jsonld_url` is the WebID a new pod will have. Once the pod
    // worker has answered, its own report (`confirmed_webid`, which follows the
    // layout it recorded) replaces that expectation.
    let webid = Memo::new(move |_| {
        confirmed_webid.get().unwrap_or_else(|| {
            pubkey
                .get()
                .map(|pk| webid_jsonld_url(POD_API, &pk))
                .unwrap_or_default()
        })
    });
    let git_clone = Memo::new(move |_| {
        pubkey
            .get()
            .map(|pk| format!("git clone {}", pod_git_clone_url(POD_API, &pk)))
            .unwrap_or_default()
    });

    view! {
        <div class="min-h-[80vh] flex items-center justify-center px-4 py-8">
            <div class="w-full max-w-xl">
                <div class="bg-gray-800/30 border border-gray-700/50 rounded-2xl p-8 space-y-6">

                    // Step indicator
                    <div class="flex items-center justify-center gap-2 text-xs" data-testid="signup-stepper">
                        {[("Your name", Phase::Identity), ("Your account", Phase::Profile), ("Save access", Phase::Backup)]
                            .iter().enumerate().map(|(i, &(label, p))| {
                                view! {
                                    <span class=move || {
                                        let active = phase.get() == p;
                                        let done = (phase.get() as u8) > (p as u8);
                                        if active { "text-amber-400 font-semibold".to_string() }
                                        else if done { "text-green-400".to_string() }
                                        else { "text-gray-500".to_string() }
                                    }>
                                        {if i > 0 { Some(view! { <span class="text-gray-600 mx-1">"→"</span> }) } else { None }}
                                        {format!("{}. {}", i + 1, label)}
                                    </span>
                                }
                            }).collect_view()}
                    </div>

                    // ── Phase 1: Identity ─────────────────────────────
                    <Show when=move || phase.get() == Phase::Identity>
                        <div class="text-center">
                            <h1 class="text-3xl font-bold text-white" data-testid="signup-h1">"Create your account"</h1>
                            <p class="mt-2 text-gray-400 text-sm">
                                "Your account is created right here on your device — nothing to install, no email or password needed. You stay in control, and your private details never leave this browser."
                            </p>
                        </div>

                        <Show when=move || error.get().is_some()>
                            <div class="bg-red-900/30 border border-red-700 rounded-lg p-3 text-red-300 text-sm">
                                {move || error.get().unwrap_or_default()}
                            </div>
                        </Show>

                        <div class="space-y-4">
                            <div class="space-y-2">
                                <label for="display-name" class="block text-sm font-medium text-gray-300">
                                    "Display Name"
                                </label>
                                <p class="text-xs text-gray-500 -mt-1">
                                    "Your public screen name — this is what everyone sees, and it can be anonymous."
                                </p>
                                <input
                                    id="display-name"
                                    data-testid="signup-display-name"
                                    type="text"
                                    placeholder="Your display name"
                                    on:input=move |ev| display_name.set(event_target_value(&ev))
                                    prop:value=move || display_name.get()
                                    maxlength="50"
                                    class="w-full bg-gray-800 border border-gray-600 focus:border-amber-500 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-1 focus:ring-amber-500"
                                />
                            </div>

                            <div class="space-y-2">
                                <label for="real-name" class="block text-sm font-medium text-gray-300">
                                    "Real name "
                                    <span class="text-xs text-gray-500">"(optional)"</span>
                                </label>
                                <input
                                    id="real-name"
                                    data-testid="signup-real-name"
                                    type="text"
                                    placeholder="e.g. Ada Lovelace"
                                    on:input=move |ev| real_name.set(event_target_value(&ev))
                                    prop:value=move || real_name.get()
                                    maxlength="200"
                                    class="w-full bg-gray-800 border border-gray-600 focus:border-amber-500 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-1 focus:ring-amber-500"
                                />
                                <p class="text-xs text-gray-500">
                                    "Optional. Visible only to administrators and used to provision your access — it is never published, never shown publicly, and never written to the relay. Your display name above is what everyone sees."
                                </p>
                            </div>

                            <button
                                data-testid="signup-submit"
                                on:click=move |_: web_sys::MouseEvent| do_create()
                                disabled=move || is_busy.get()
                                class="w-full bg-amber-500 hover:bg-amber-400 disabled:opacity-50 disabled:cursor-not-allowed text-gray-900 font-semibold py-3 px-4 rounded-xl transition-colors flex items-center justify-center gap-2"
                            >
                                {move || if is_busy.get() { "Creating…" } else { "Create my account" }}
                            </button>
                            <p class="text-xs text-gray-500 text-center">
                                "You can choose a shareable @-handle later in Settings."
                            </p>

                            // Advanced tier, kept behind a disclosure so it never
                            // raises the floor for the ordinary in-browser signup
                            // above. Framed for the audience it is actually for:
                            // people running agents or working under compliance
                            // rules, consistent with the Podkey advanced-identity
                            // copy and the dreamlab-ai sovereign-identity section.
                            <details class="text-center">
                                <summary class="text-xs text-gray-500 cursor-pointer hover:text-gray-400 select-none">
                                    "Managing AI agents, or working under compliance rules?"
                                </summary>
                                <p class="text-xs text-gray-500 mt-2 leading-relaxed text-left">
                                    "The account above creates a key in this browser — the right choice for most people. "
                                    "If you operate agents or need auditable, phishing-resistant custody, sign in with a "
                                    <A href=base_href("/login") attr:class="text-amber-400 hover:text-amber-300 underline">
                                        "passkey or the Podkey browser extension"
                                    </A>
                                    " instead: your key is hardware-backed, never exported, and unlocked with biometrics or a security key."
                                </p>
                            </details>
                        </div>
                    </Show>

                    // ── Phase 2: account confirmation ─────────────────
                    // Reassuring, plain-English confirmation. The raw technical
                    // identifiers are kept AVAILABLE behind an "Advanced details"
                    // disclosure — they are informational; the real safety net is
                    // the recovery sheet in the next step.
                    <Show when=move || phase.get() == Phase::Profile>
                        <div class="text-center">
                            <div class="mx-auto w-12 h-12 rounded-full bg-green-500/15 flex items-center justify-center mb-1">
                                <svg class="w-6 h-6 text-green-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <polyline points="20 6 9 17 4 12" stroke-linecap="round" stroke-linejoin="round"/>
                                </svg>
                            </div>
                            <h1 class="text-3xl font-bold text-white">"You\u{2019}re all set"</h1>
                            <p class="mt-2 text-gray-400 text-sm">
                                {move || {
                                    let name = display_name.get_untracked();
                                    if name.trim().is_empty() {
                                        "Your account is ready and lives on this device. Next, let\u{2019}s save a backup so you never lose access.".to_string()
                                    } else {
                                        format!("Your account is ready, {}. It lives on this device — next, let\u{2019}s save a backup so you never lose access.", name.trim())
                                    }
                                }}
                            </p>
                        </div>

                        <div class="bg-gray-900/50 border border-gray-700/40 rounded-xl p-4 text-sm text-gray-300 space-y-2" data-testid="signup-account-summary">
                            <p class="flex items-start gap-2">
                                <span class="text-green-400 mt-0.5">"\u{2713}"</span>
                                <span>"Created privately on your device — no email or password to remember."</span>
                            </p>
                            <p class="flex items-start gap-2">
                                <span class="text-green-400 mt-0.5">"\u{2713}"</span>
                                <span>"Your own private space for posts and files is ready to use."</span>
                            </p>
                            <p class="flex items-start gap-2">
                                <span class="text-amber-400 mt-0.5">"!"</span>
                                <span>"There\u{2019}s no \u{201c}forgot password\u{201d} — the next step saves your way back in. Don\u{2019}t skip it."</span>
                            </p>
                        </div>

                        <button
                            data-testid="signup-continue-backup"
                            on:click=move |_: web_sys::MouseEvent| phase.set(Phase::Backup)
                            class="w-full bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold py-3 px-4 rounded-xl transition-colors"
                        >
                            "Continue \u{2192} save my access"
                        </button>

                        // Advanced: the raw technical identifiers, collapsed by
                        // default. Functionality (Copy) is unchanged — only the
                        // emphasis. Toggled via a plain disclosure button.
                        <div class="border-t border-gray-700/40 pt-3">
                            <button
                                data-testid="signup-advanced-toggle"
                                on:click=move |_: web_sys::MouseEvent| show_advanced.update(|v| *v = !*v)
                                class="flex items-center gap-1.5 text-xs text-gray-500 hover:text-gray-300 transition-colors"
                                aria-expanded=move || if show_advanced.get() { "true" } else { "false" }
                            >
                                <span class=move || if show_advanced.get() { "rotate-90 transition-transform" } else { "transition-transform" }>"\u{25B8}"</span>
                                "Advanced details (technical identifiers)"
                            </button>

                            <Show when=move || show_advanced.get()>
                                <div class="space-y-3 mt-3" data-testid="signup-identity-bundle">
                                    <p class="text-xs text-gray-500">
                                        "These are the technical identifiers behind your account. You don\u{2019}t need them to use the forum — they\u{2019}re here if you want to connect another app."
                                    </p>

                                    // Public key
                                    <div class="bg-gray-900/80 border border-gray-700/50 rounded-lg p-3">
                                        <div class="flex items-center justify-between gap-2">
                                            <div class="flex-1 min-w-0">
                                                <p class="text-xs uppercase tracking-wide text-gray-500">"Your public ID"</p>
                                                <p class="text-sm text-amber-300 font-mono truncate" data-testid="signup-pubkey">
                                                    {move || pubkey.get().map(|pk| {
                                                        let short = pubkey_short.get();
                                                        view! { <CopyKey full=pk display=short /> }
                                                    })}
                                                </p>
                                            </div>
                                            <button
                                                on:click=move |_| {
                                                    let pk = pubkey.get_untracked().unwrap_or_default();
                                                    clipboard_copy(&pk, "Public ID", toasts);
                                                }
                                                class="text-xs bg-gray-700 hover:bg-gray-600 text-gray-100 px-3 py-1.5 rounded-md transition-colors"
                                            >
                                                "Copy"
                                            </button>
                                        </div>
                                        <p class="text-xs text-gray-500 mt-2">
                                            "Safe to share — it\u{2019}s how others find your posts. It can\u{2019}t be used to sign in as you."
                                        </p>
                                    </div>

                                    // WebID
                                    <div class="bg-gray-900/80 border border-gray-700/50 rounded-lg p-3">
                                        <div class="flex items-center justify-between gap-2">
                                            <div class="flex-1 min-w-0">
                                                <p class="text-xs uppercase tracking-wide text-gray-500">
                                                    "Your space address "
                                                    <InfoTerm
                                                        term="(WebID)"
                                                        explainer="A web link to your personal space — your portable online profile and storage."
                                                        slug="pod"
                                                    />
                                                </p>
                                                <p class="text-xs text-amber-300 font-mono truncate" data-testid="signup-webid">
                                                    {move || webid.get()}
                                                </p>
                                            </div>
                                            <button
                                                on:click=move |_| {
                                                    let url = webid.get_untracked();
                                                    crate::utils::clipboard::copy_with_toast(&url, "Space address copied", ToastVariant::Success, toasts);
                                                }
                                                class="text-xs bg-gray-700 hover:bg-gray-600 text-gray-100 px-3 py-1.5 rounded-md transition-colors"
                                            >
                                                "Copy"
                                            </button>
                                        </div>
                                    </div>

                                    // Git clone
                                    <div class="bg-gray-900/80 border border-gray-700/50 rounded-lg p-3">
                                        <div class="flex items-center justify-between gap-2">
                                            <div class="flex-1 min-w-0">
                                                <p class="text-xs uppercase tracking-wide text-gray-500">"Copy your space to your computer"</p>
                                                <p class="text-xs text-amber-300 font-mono truncate" data-testid="signup-git-clone">
                                                    {move || git_clone.get()}
                                                </p>
                                            </div>
                                            <button
                                                on:click=move |_| {
                                                    let cmd = git_clone.get_untracked();
                                                    crate::utils::clipboard::copy_with_toast(&cmd, "Command copied", ToastVariant::Success, toasts);
                                                }
                                                class="text-xs bg-gray-700 hover:bg-gray-600 text-gray-100 px-3 py-1.5 rounded-md transition-colors"
                                            >
                                                "Copy"
                                            </button>
                                        </div>
                                        <p class="text-xs text-gray-500 mt-2">
                                            "For developers — keep an offline copy of your space. Available where this feature is enabled."
                                        </p>
                                    </div>
                                </div>
                            </Show>
                        </div>
                    </Show>

                    // ── Phase 3: save access (one recovery sheet, ADR-095) ──
                    // One download is the whole story: the printable sheet folds
                    // in the recovery key, the phone sign-in QR and plain-English
                    // notes. We no longer also render a separate key card — that
                    // was the "preview of everything" that overwhelmed people.
                    // Client-side only: the recovery key never leaves the browser.
                    <Show when=move || phase.get() == Phase::Backup>
                        <div class="space-y-6">
                            <div class="text-center">
                                <h1 class="text-3xl font-bold text-white">"Save your way back in"</h1>
                                <p class="mt-2 text-gray-400 text-sm">
                                    "There\u{2019}s no password to reset, so this one sheet is how you get back into your account — on a new phone, a new computer, or if this browser is cleared. Save it as a PDF and keep it somewhere safe."
                                </p>
                            </div>

                            // Printable recovery & device-onboarding sheet — the
                            // single download. Keep your private details on it.
                            <RecoverySheet
                                privkey_hex=privkey_hex.get_untracked()
                                pubkey_hex=pubkey.get_untracked().unwrap_or_default()
                                relay_url=relay_url()
                                display_name=display_name.get_untracked()
                                nip05=None
                                on_ready=Callback::new(move |()| sheet_ready.set(true))
                            />

                            // Gated finish control + advanced override.
                            <div class="rs-screen-controls space-y-3">
                                // Store the key locally and stay signed in.
                                // Default ON, with an explicit caveat that this
                                // is a personal-use convenience, not an org / agent
                                // collaboration flow (those want managed keys).
                                <label class="flex items-start gap-2 cursor-pointer select-none rounded-xl border border-gray-700/60 bg-gray-800/40 p-3">
                                    <input
                                        type="checkbox"
                                        data-testid="signup-remember"
                                        prop:checked=move || remember.get()
                                        on:change=move |ev| remember.set(event_target_checked(&ev))
                                        class="mt-0.5 h-4 w-4 shrink-0 rounded border-gray-600 bg-gray-900 text-amber-500 focus:ring-amber-500 focus:ring-offset-0"
                                    />
                                    <span class="text-xs text-gray-400 leading-snug">
                                        <span class="text-gray-300 font-medium">"Keep me signed in on this device"</span>
                                        " — stores your key in this browser so you won\u{2019}t need your recovery sheet next time. "
                                        "Convenient for personal use on your own device. "
                                        <span class="text-amber-400/90">"Not suitable for organisation or agent collaboration"</span>
                                        " — those should use a passkey or managed keys, not a browser-stored key. Untick this on a shared or public computer."
                                    </span>
                                </label>
                                <button
                                    data-testid="signup-finish"
                                    prop:disabled=move || {
                                        finish_blocker(sheet_ready.get(), advanced_override.get()).is_some()
                                    }
                                    aria-describedby="signup-finish-hint"
                                    on:click=move |_: web_sys::MouseEvent| finish_signup.run(())
                                    class="w-full bg-amber-500 hover:bg-amber-400 disabled:opacity-40 \
                                           disabled:cursor-not-allowed text-gray-900 font-semibold \
                                           py-3 px-4 rounded-xl transition-colors"
                                >
                                    "Done — take me to the forum"
                                </button>
                                // Say what the disabled button is waiting for.
                                {move || finish_blocker(sheet_ready.get(), advanced_override.get()).map(|why| view! {
                                    <p id="signup-finish-hint" class="text-xs text-gray-400 text-center" data-testid="signup-finish-hint">
                                        {why}
                                    </p>
                                })}
                                <Show
                                    when=move || !(sheet_ready.get() || advanced_override.get())
                                >
                                    <button
                                        data-testid="signup-advanced-override"
                                        on:click=move |_: web_sys::MouseEvent| {
                                            advanced_override.set(true);
                                        }
                                        class="block w-full text-center text-xs text-gray-500 \
                                               hover:text-gray-300 underline"
                                    >
                                        "I\u{2019}ve already saved it elsewhere (skip)"
                                    </button>
                                </Show>
                            </div>
                        </div>
                    </Show>

                </div>

                <p class="text-center text-gray-500 text-sm mt-6">
                    "Already have an account? "
                    <A href=base_href("/login") attr:class="text-amber-400 hover:text-amber-300 underline">
                        "Sign in"
                    </A>
                </p>
            </div>
        </div>
    }
}

/// Read a checkbox's `checked` state from a DOM `change` event.
fn event_target_checked(ev: &leptos::ev::Event) -> bool {
    use wasm_bindgen::JsCast;
    ev.target()
        .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
        .map(|el| el.checked())
        .unwrap_or(false)
}

/// Why the Backup phase's finish button is still disabled, or `None` once it
/// may be used: a copy of the recovery sheet made (downloaded or printed) and
/// the "saved" box ticked (`sheet_ready`, ADR-095), or the explicit skip.
fn finish_blocker(sheet_ready: bool, advanced_override: bool) -> Option<&'static str> {
    (!(sheet_ready || advanced_override)).then_some(
        "To finish, use \u{201c}Download recovery file\u{201d} or \u{201c}Print a paper copy \
         instead\u{201d}, and tick \u{201c}I\u{2019}ve saved this somewhere safe\u{201d}.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_is_blocked_with_a_reason_until_a_copy_is_made_and_ticked() {
        let why = finish_blocker(false, false).expect("blocked");
        assert!(why.contains("Download recovery file"), "{why}");
        assert!(why.contains("Print a paper copy"), "{why}");
        assert!(why.contains("saved this somewhere safe"), "{why}");
        assert_eq!(finish_blocker(true, false), None);
        assert_eq!(finish_blocker(false, true), None, "the explicit skip");
        assert_eq!(finish_blocker(true, true), None);
    }

    const PK: &str = "00000000000000000000000000000000000000000000000000000000000000a1";

    #[test]
    fn a_new_pods_expected_webid_is_the_json_ld_card() {
        assert_eq!(
            webid_jsonld_url(POD_API, PK),
            format!(
                "{}/pods/{PK}/profile/card.jsonld#me",
                POD_API.trim_end_matches('/')
            )
        );
    }

    #[test]
    fn the_provision_answer_is_taken_only_if_it_names_this_pods_webid() {
        for w in [
            format!("https://pods.example.com/pods/{PK}/profile/card#me"),
            format!("https://pods.example.com/pods/{PK}/profile/card.jsonld#me"),
            format!("http://localhost:8787/pods/{PK}/profile/card.jsonld#me"),
        ] {
            let body = serde_json::json!({"status": "provisioned", "webId": w}).to_string();
            assert_eq!(webid_from_provision_body(&body, PK), Some(w));
        }
        for foreign in [
            "https://evil.example/x#me".to_string(),
            format!(
                "https://pods.example.com/pods/{}/profile/card#me",
                "ab".repeat(32)
            ),
            format!("https://pods.example.com/pods/{PK}/profile/other#me"),
            format!("ftp://pods.example.com/pods/{PK}/profile/card#me"),
        ] {
            let body = serde_json::json!({ "webId": foreign }).to_string();
            assert_eq!(webid_from_provision_body(&body, PK), None, "{foreign}");
        }
        assert_eq!(webid_from_provision_body("not json", PK), None);
        assert_eq!(webid_from_provision_body("{}", PK), None);
    }
}
