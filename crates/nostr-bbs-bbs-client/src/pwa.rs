//! Zone-bound one-shot PWA — the BBS-side install surface + baked-key adoption
//! (ADR-109). The forum client *bakes* a device-resident key (WebCrypto AES-GCM
//! wrap of the 32-byte secret under a non-extractable `CryptoKey` in IndexedDB,
//! plus a non-secret [`BootProfile`] in localStorage); this module is the
//! *reader*: on an installed home-screen launch it unwraps that key and installs
//! the signer, or — on iOS's isolated installed-app storage, where nothing is
//! baked — routes to a one-time rebind and then re-bakes locally so subsequent
//! launches are one-shot.
//!
//! Reading and writing the key itself is shared with the forum client
//! (`nostr_bbs_client_core::utils::bake`).
//!
//! Pure, unit-tested helpers ([`rebind_path`], [`resolve_boot_zone_index`], and
//! the manifest-invariant tests) live alongside the wasm-only ceremony so the
//! boot logic is testable on the native target.

use nostr_bbs_client_core::boot_profile::BootProfile;
use nostr_bbs_config::schema::Zone;

#[cfg(target_arch = "wasm32")]
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

#[cfg(target_arch = "wasm32")]
use nostr_bbs_client_core::auth::AuthStore;

// ── Pure helpers (unit-tested on the native target) ─────────────────────────

/// Which one-time rebind flow the isolated iOS first launch offers.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RebindPath {
    /// The account has a usable passkey — a single WebAuthn PRF tap re-derives the
    /// SAME identity (no secret crosses the Safari→app boundary).
    Passkey,
    /// No passkey usable here — paste the nsec / recovery key once; it is then
    /// baked into this app's isolated storage so later launches are one-shot.
    PasteRecoveryKey,
}

/// Choose the rebind flow. `has_passkey` is computed at the call site as
/// "passkey support present AND a pubkey is known to authenticate against"
/// (`passkey_authenticate` needs the pubkey — there is no discovery oracle).
pub fn rebind_path(has_passkey: bool) -> RebindPath {
    if has_passkey {
        RebindPath::Passkey
    } else {
        RebindPath::PasteRecoveryKey
    }
}

/// Resolve the `cfg.zones` index a PWA boot should pin to.
///
/// - With a [`BootProfile`] (Android/desktop carry-in, or a prior local re-bake):
///   resolve its bound zone id exactly via
///   [`nostr_bbs_client_core::boot_profile::resolve_pinned_zone_index`]. `None` when that zone was
///   renamed/removed since the bake → the caller falls back to an unpinned boot
///   (never a widened one; the relay stays the boundary).
/// - Without one (iOS first launch, before the local re-bake — the BootProfile
///   sits in the isolated Safari bucket): fall back to the **sole locked zone**
///   (exactly one zone with non-empty `required_cohorts`), or the sole zone when
///   the deployment has just one. This is the single-locked-zone operator the
///   feature targets; ambiguous multi-zone deployments resolve to `None`.
pub fn resolve_boot_zone_index(
    boot_profile: &Option<BootProfile>,
    zones: &[Zone],
) -> Option<usize> {
    if let Some(bp) = boot_profile {
        let ids: Vec<String> = zones.iter().map(|z| z.id.clone()).collect();
        return nostr_bbs_client_core::boot_profile::resolve_pinned_zone_index(&bp.zone, &ids);
    }
    let locked: Vec<usize> = zones
        .iter()
        .enumerate()
        .filter(|(_, z)| !z.required_cohorts.is_empty())
        .map(|(i, _)| i)
        .collect();
    if locked.len() == 1 {
        return Some(locked[0]);
    }
    if zones.len() == 1 {
        return Some(0);
    }
    None
}

// ── Opening the installed app (wasm) ────────────────────────────────────────

/// One-shot adoption: unwrap the baked key, sign into [`AuthStore`] and enter
/// PWA mode on `zone_slug`, or route to [`crate::router::Route::Rebind`] when
/// nothing is baked (no valid boot profile, as the forum's `is_baked`).
///
/// The key is held in memory only (ADR-2036): the bake is the installed app's
/// durable copy, so it is never copied into web storage as plain hex.
#[cfg(target_arch = "wasm32")]
pub async fn adopt_baked_or_rebind(
    auth: &AuthStore,
    router: crate::router::Router,
    zone_slug: String,
) {
    use nostr_bbs_client_core::auth::{AppOpened, KeyPersistence};
    match auth.open_installed_app(KeyPersistence::MemoryOnly).await {
        AppOpened::Yes => router.enter_pwa(zone_slug),
        // iOS isolated storage, not baked, unreadable, or the member left it.
        AppOpened::NoKey | AppOpened::No(_) => router.go(crate::router::Route::Rebind),
    }
}

// ── beforeinstallprompt capture (wasm) ──────────────────────────────────────
//
// This page carries the manifest + SW, so it is the authoritative surface for
// the deferred install prompt. `beforeinstallprompt` fires only after a prior
// user gesture, so the install affordance appears reactively once `installable`
// flips — never on first paint.

#[cfg(target_arch = "wasm32")]
thread_local! {
    static DEFERRED_PROMPT: std::cell::RefCell<Option<send_wrapper::SendWrapper<JsValue>>> =
        const { std::cell::RefCell::new(None) };
    static INSTALLABLE: std::cell::Cell<Option<RwSignal<bool>>> = const { std::cell::Cell::new(None) };
}

/// The reactive "an install prompt is available" signal. The BBS install
/// affordance gates on this so it only appears after the deferred prompt lands.
#[cfg(target_arch = "wasm32")]
pub fn installable() -> RwSignal<bool> {
    INSTALLABLE.with(|c| {
        if let Some(sig) = c.get() {
            sig
        } else {
            let sig = RwSignal::new(false);
            c.set(Some(sig));
            sig
        }
    })
}

/// Register the `beforeinstallprompt` listener: prevent the mini-infobar, stash
/// the event, and flip [`installable`] so a gated button can later fire it.
#[cfg(target_arch = "wasm32")]
pub fn init_install_capture() {
    let sig = installable();
    let win = match web_sys::window() {
        Some(w) => w,
        None => return,
    };
    let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
        ev.prevent_default();
        DEFERRED_PROMPT.with(|d| {
            *d.borrow_mut() = Some(send_wrapper::SendWrapper::new(JsValue::from(ev)));
        });
        sig.set(true);
    });
    let _ =
        win.add_event_listener_with_callback("beforeinstallprompt", cb.as_ref().unchecked_ref());
    cb.forget();
}

/// Whether a deferred install prompt is currently stashed (untracked read for
/// event handlers). Prefer the reactive [`installable`] signal in views.
#[cfg(target_arch = "wasm32")]
pub fn deferred_prompt_available() -> bool {
    DEFERRED_PROMPT.with(|d| d.borrow().is_some())
}

/// Fire the stashed `beforeinstallprompt` event's `prompt()`. Returns `false`
/// when no event is stashed (nothing to prompt). One-shot — the deferred event is
/// consumed and [`installable`] is reset after firing.
#[cfg(target_arch = "wasm32")]
pub async fn prompt_install() -> bool {
    let evt = DEFERRED_PROMPT.with(|d| d.borrow().as_ref().map(|w| (**w).clone()));
    let evt = match evt {
        Some(e) => e,
        None => return false,
    };
    let prompt_fn = match js_sys::Reflect::get(&evt, &"prompt".into()) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let func: js_sys::Function = match prompt_fn.dyn_into() {
        Ok(f) => f,
        Err(_) => return false,
    };
    match func.call0(&evt) {
        Ok(ret) => {
            if let Ok(promise) = ret.dyn_into::<js_sys::Promise>() {
                let _ = JsFuture::from(promise).await;
            }
        }
        Err(_) => return false,
    }
    DEFERRED_PROMPT.with(|d| *d.borrow_mut() = None);
    installable().set(false);
    true
}

// ── Service worker registration (wasm) ──────────────────────────────────────

/// Register the network-first BBS service worker. The script is requested
/// relative to the page (served under `/community/bbs/`), so the SW lives at
/// `/community/bbs/bbs-sw.js` and its default max scope is `/community/bbs/` —
/// no explicit scope option and no `Service-Worker-Allowed` header are needed,
/// and longest-scope-wins means it (not the forum `/community/` SW) controls BBS
/// fetches. Call only when the feature flag is on.
#[cfg(target_arch = "wasm32")]
pub fn register_sw() {
    let win = match web_sys::window() {
        Some(w) => w,
        None => return,
    };
    let container = win.navigator().service_worker();
    let promise = container.register("bbs-sw.js");
    wasm_bindgen_futures::spawn_local(async move {
        if let Err(e) = JsFuture::from(promise).await {
            web_sys::console::warn_1(
                &format!("[bbs-pwa] service worker registration failed: {e:?}").into(),
            );
        }
    });
}

// ── Tests (native, pure) ────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(id: &str, required: &[&str]) -> Zone {
        Zone {
            id: id.to_string(),
            // issue #45: `slug` added to the shared config schema; this test
            // helper doesn't exercise slugs, so it stays `None`.
            slug: None,
            display_name: id.to_string(),
            required_cohorts: required.iter().map(|s| s.to_string()).collect(),
            write_cohorts: None,
            banner_image_url: None,
            accent_hex: None,
            visibility: Default::default(),
            encrypted: false,
            group_pubkey: None,
            agent_keys: false,
            history_from_epoch: None,
            auto_approve: false,
            kanban: false,
            search: None,
            channels: Vec::new(),
            rotate_on_removal: Default::default(),
            rotate_freeze_grace_secs: nostr_bbs_config::schema::DEFAULT_ROTATE_FREEZE_GRACE_SECS,
        }
    }

    #[test]
    fn rebind_path_truth_table() {
        assert_eq!(rebind_path(true), RebindPath::Passkey);
        assert_eq!(rebind_path(false), RebindPath::PasteRecoveryKey);
    }

    #[test]
    fn resolve_boot_zone_exact_from_profile() {
        let zones = vec![zone("public", &[]), zone("minimoonoir", &["members"])];
        let bp = Some(BootProfile::new("minimoonoir".into(), 1));
        assert_eq!(resolve_boot_zone_index(&bp, &zones), Some(1));
        // A bound zone that no longer exists → None (falls back to unpinned).
        let gone = Some(BootProfile::new("gone".into(), 1));
        assert_eq!(resolve_boot_zone_index(&gone, &zones), None);
    }

    #[test]
    fn resolve_boot_zone_ios_sole_locked_zone() {
        // No profile (iOS first launch): the sole locked zone is the pin.
        let zones = vec![zone("public", &[]), zone("minimoonoir", &["members"])];
        assert_eq!(resolve_boot_zone_index(&None, &zones), Some(1));
    }

    #[test]
    fn resolve_boot_zone_ios_single_zone() {
        let zones = vec![zone("only", &[])];
        assert_eq!(resolve_boot_zone_index(&None, &zones), Some(0));
    }

    #[test]
    fn resolve_boot_zone_ios_ambiguous_is_none() {
        // Two locked zones, no profile → cannot pick, stay unpinned.
        let zones = vec![zone("a", &["x"]), zone("b", &["y"]), zone("pub", &[])];
        assert_eq!(resolve_boot_zone_index(&None, &zones), None);
        assert_eq!(resolve_boot_zone_index(&None, &[]), None);
    }
}

// ── Manifest install-invariant tests (static-asset validity, no browser) ────
//
// (Step-20 follow-up: distinct concern from the boot logic above — asserts the
// manifest's install invariants at `cargo test` time via `include_str!`.)

#[cfg(test)]
mod manifest_tests {
    use serde_json::Value;

    const MANIFEST: &str = include_str!("../manifest.webmanifest");

    fn manifest() -> Value {
        serde_json::from_str(MANIFEST).expect("manifest.webmanifest is valid JSON")
    }

    #[test]
    fn scope_has_trailing_slash() {
        let m = manifest();
        let scope = m["scope"].as_str().expect("scope");
        assert!(scope.ends_with('/'), "scope must end with '/': {scope}");
    }

    #[test]
    fn start_url_is_within_scope_and_carries_pwa_flag() {
        let m = manifest();
        let scope = m["scope"].as_str().expect("scope");
        let start = m["start_url"].as_str().expect("start_url");
        // Containment: else the browser derives scope from start_url and silently
        // ignores the declared scope (SW control + link-capture break).
        assert!(
            start.starts_with(scope),
            "start_url {start} must be path-contained by scope {scope}"
        );
        // The one-shot boot flag must be present.
        assert!(
            start.contains("pwa=1"),
            "start_url must carry ?pwa=1: {start}"
        );
    }

    #[test]
    fn id_is_present_and_equals_scope() {
        let m = manifest();
        let id = m["id"].as_str().expect("id present");
        let scope = m["scope"].as_str().expect("scope");
        // An explicit, query-independent id so ?pwa=1 does not fork the installed
        // identity across deploys.
        assert_eq!(id, scope, "id must be the explicit stable scope string");
    }

    #[test]
    fn display_is_standalone() {
        assert_eq!(manifest()["display"].as_str(), Some("standalone"));
    }

    #[test]
    fn colours_present() {
        let m = manifest();
        assert!(m["theme_color"].as_str().is_some(), "theme_color required");
        assert!(
            m["background_color"].as_str().is_some(),
            "background_color required"
        );
    }

    #[test]
    fn icons_cover_192_any_512_any_512_maskable_without_combined_purpose() {
        let m = manifest();
        let icons = m["icons"].as_array().expect("icons array");
        let mut has_192_any = false;
        let mut has_512_any = false;
        let mut has_512_maskable = false;
        for icon in icons {
            let sizes = icon["sizes"].as_str().unwrap_or_default();
            let purpose = icon["purpose"].as_str().unwrap_or("any");
            // No file may combine any + maskable — some launchers reject/mis-crop.
            let purposes: Vec<&str> = purpose.split_whitespace().collect();
            assert!(
                !(purposes.contains(&"any") && purposes.contains(&"maskable")),
                "an icon combines 'any maskable' — must be separate files: {icon}"
            );
            match (sizes, purpose) {
                ("192x192", "any") => has_192_any = true,
                ("512x512", "any") => has_512_any = true,
                ("512x512", "maskable") => has_512_maskable = true,
                _ => {}
            }
        }
        assert!(has_192_any, "missing 192x192 purpose=any icon");
        assert!(has_512_any, "missing 512x512 purpose=any icon");
        assert!(has_512_maskable, "missing 512x512 purpose=maskable icon");
    }
}
