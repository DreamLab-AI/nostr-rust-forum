//! 3-flag zone access model: home, members, private.
//!
//! Provides reactive zone access context that maps user flags to visibility.
//! Zone enforcement is client-side (UX optimization); the relay is the
//! source of truth per ADR-022.
//!
//! On authentication, fetches the user's whitelist entry (including the
//! `access` object) from the relay's `/api/check-whitelist?pubkey=` endpoint.

use leptos::prelude::*;

use crate::auth::use_auth;
use crate::stores::zones::{load_zones, Zone};
#[cfg(not(feature = "dev-auth"))]
use crate::toast::ToastVariant;
#[cfg(not(feature = "dev-auth"))]
use crate::utils::check_whitelist::{check_whitelist, wait_ms, Unheard, CLOCK_WARNING};
#[cfg(not(feature = "dev-auth"))]
use crate::utils::host;

/// Friendly copy shown to the user when the whitelist/access lookup fails.
///
/// Raw `JsValue` / fetch errors are logged to the browser console for
/// debugging; the user only ever sees this reassuring message.
#[cfg(not(feature = "dev-auth"))]
const ACCESS_LOAD_ERROR: &str =
    "Could not load your access details — check your connection and try again.";

/// Long enough to read [`CLOCK_WARNING`].
#[cfg(not(feature = "dev-auth"))]
const CLOCK_WARNING_MS: i32 = 15_000;

/// Reactive zone access state provided via Leptos context.
///
/// `Copy`: every field is a copyable reactive handle (`Memo`/`Signal`/
/// `RwSignal`), so `ZoneAccess` copies freely into the `move ||` reactive
/// closures that read `home_zone()` for zone-first nav/breadcrumbs (ADR-107)
/// without turning their enclosing `view!` children into `FnOnce`.
#[derive(Clone, Copy, Debug)]
pub struct ZoneAccess {
    /// Whether the user has Home access.
    pub home: Memo<bool>,
    /// Whether the user has Members access.
    pub members: Memo<bool>,
    /// Whether the user has Minimoonoir access.
    pub private: Memo<bool>,
    /// Whether the user is on the whitelist (any flag true).
    #[allow(dead_code)]
    pub is_whitelisted: Signal<bool>,
    /// Whether the user has admin privileges (from D1 whitelist).
    pub is_admin: RwSignal<bool>,
    /// Whether the zone access fetch has completed (success or error).
    pub loaded: RwSignal<bool>,
    /// Raw flags signal (set from relay response).
    #[allow(dead_code)]
    flags: RwSignal<(bool, bool, bool)>,
    /// Raw cohort list for the authenticated user (from the relay's
    /// check-whitelist response). Drives config-driven zone membership so the
    /// tile renderer is no longer coupled to the legacy 3-flag model.
    pub cohorts: RwSignal<Vec<String>>,
    /// Key whose latest whitelist request succeeded. Cleared while pending.
    resolved_key: RwSignal<Option<String>>,
    /// Master toggle for the cross-federation Stratum interface (defaults to
    /// `true`; admins can toggle `stratum_federation_enabled` in Settings).
    pub stratum_federation_enabled: RwSignal<bool>,
    /// Bumped to force a re-fetch of the whitelist. Signup grants the user's
    /// cohorts server-side AFTER the client's initial fetch (username-claim
    /// creates the whitelist row), so a brand-new joiner would otherwise be
    /// stuck with the empty cohorts read before the grant landed. `refresh()`
    /// bumps this; the fetch effect tracks it and re-reads.
    refresh_trigger: RwSignal<u32>,
}

impl ZoneAccess {
    /// Force a re-fetch of the whitelist/cohorts from the relay. Call after an
    /// action that changes the user's server-side access (e.g. a new joiner's
    /// username-claim grants their cohorts) so the client picks up the grant
    /// without a full reload — driving the zone-first landing and tile gating.
    pub fn refresh(&self) {
        self.refresh_trigger.update(|n| *n = n.wrapping_add(1));
    }

    /// Config-driven membership check for an arbitrary zone.
    ///
    /// A zone is "entered" (rendered as a normal, openable tile) when the user
    /// is an admin, OR the zone requires no cohorts, OR the user holds one of
    /// the zone's `required_cohorts`. This mirrors the relay's read gate; the
    /// relay remains the security boundary (ADR-022).
    pub fn is_member_of(&self, zone: &crate::stores::zones::Zone) -> bool {
        if self.is_admin.get() {
            return true;
        }
        zone.is_member(&self.cohorts.get())
    }

    /// Reactively resolve the caller's home zone (ADR-107 — zone-first landing).
    ///
    /// Returns the single LOCKED zone the member is authorised for, or `None`
    /// for admins, multi-zone members, and until the whitelist/access fetch has
    /// completed (`loaded`). Reads `loaded`, `is_admin` and `cohorts` so callers
    /// re-run when any of them change. Only meaningful once `loaded` is true.
    pub fn home_zone(&self) -> Option<Zone> {
        // Read all three signals unconditionally so every caller is reactive on
        // each, regardless of the `loaded` early-return below.
        let loaded = self.loaded.get();
        let is_admin = self.is_admin.get();
        let cohorts = self.cohorts.get();
        if !loaded {
            return None;
        }
        home_zone_for(&load_zones(), &cohorts, is_admin)
    }
}

/// Pure home-zone derivation (ADR-107 — zone-first landing).
///
/// The "home zone" is the single LOCKED zone a member is authorised for. It is
/// `None` when:
/// - the user is an admin (admins see every zone, so there is no single home);
/// - no accessible locked zone exists; or
/// - more than one accessible locked zone exists (a genuine multi-zone member).
///
/// A zone counts only when it has non-empty `required_cohorts` (an open/public
/// landing zone, with empty `required_cohorts`, is never a home zone) AND the
/// user's cohorts satisfy [`Zone::is_member`].
pub fn home_zone_for(zones: &[Zone], cohorts: &[String], is_admin: bool) -> Option<Zone> {
    if is_admin {
        return None;
    }
    let mut locked_accessible = zones
        .iter()
        .filter(|z| !z.required_cohorts.is_empty() && z.is_member(cohorts));
    let first = locked_accessible.next()?;
    // Exactly one accessible locked zone → that is the home zone; two or more
    // means a genuine multi-zone member with no single landing target.
    match locked_accessible.next() {
        Some(_) => None,
        None => Some(first.clone()),
    }
}

/// First accessible locked zone — for PWA bake (ADR-109 amendment).
///
/// Unlike [`home_zone_for`] this does NOT require exactly one locked zone: it
/// returns the first match, allowing multi-zone members and admins to install.
/// Admins bypass the cohort check (they have access to every zone); non-admins
/// must satisfy the zone's cohort requirement.
pub fn first_accessible_zone_for(
    zones: &[Zone],
    cohorts: &[String],
    is_admin: bool,
) -> Option<Zone> {
    zones
        .iter()
        .find(|z| !z.required_cohorts.is_empty() && (is_admin || z.is_member(cohorts)))
        .cloned()
}

impl ZoneAccess {
    /// First accessible locked zone (reactive). Used by PWA install to pick a
    /// bake target when `home_zone()` returns `None` (admin / multi-zone).
    pub fn first_accessible_zone(&self) -> Option<Zone> {
        let loaded = self.loaded.get();
        let is_admin = self.is_admin.get();
        let cohorts = self.cohorts.get();
        if !loaded {
            return None;
        }
        first_accessible_zone_for(&load_zones(), &cohorts, is_admin)
    }

    /// Check access for a zone by its string ID.
    #[allow(dead_code)]
    pub fn has_access(&self, zone_id: &str) -> bool {
        match zone_id {
            "home" | "home-lobby" => self.home.get_untracked(),
            "members" => self.members.get_untracked(),
            "private" => self.private.get_untracked(),
            _ => false,
        }
    }

    /// Reactively checks whether `pubkey` is delegated access to the
    /// cross-federation Stratum terminal, voice and graphical telemetry
    /// interface (D28 / ADR-2046).
    ///
    /// Enabled by default for pubkeys in `STRATUM_DELEGATED_PUBKEYS` (the
    /// operator's pubkey) and for any member granted the `stratum-mesh` cohort
    /// via the Admin Users checkbox, unless disabled via the global
    /// `stratum_federation_enabled` checkbox or explicitly revoked.
    pub fn can_access_stratum_mesh(&self, pubkey: Option<&str>) -> bool {
        let master = self.stratum_federation_enabled.get();
        let cohorts = self.cohorts.get();
        let Some(pk) = pubkey else {
            return false;
        };
        if !has_current_lookup(self.loaded.get(), self.resolved_key.get().as_deref(), pk) {
            return false;
        }
        let defaults = crate::stratum::mesh::configured_default_delegated_pubkeys();
        crate::stratum::mesh::is_stratum_mesh_delegated(pk, &cohorts, &defaults, master)
    }

    /// Update the master Stratum federation toggle and mirror it into
    /// `localStorage` so reloads and the sibling BBS PWA stay consistent.
    pub fn set_stratum_federation_enabled(&self, enabled: bool) {
        self.stratum_federation_enabled.set(enabled);
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(storage) = web_sys::window()
                .and_then(|w| w.local_storage().ok())
                .flatten()
            {
                let _ = storage.set_item(
                    crate::stratum::mesh::STRATUM_FEDERATION_SETTING_KEY,
                    if enabled { "true" } else { "false" },
                );
            }
        }
    }
}

fn has_current_lookup(loaded: bool, resolved: Option<&str>, active: &str) -> bool {
    loaded && resolved == Some(active)
}

fn initial_stratum_federation_enabled() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window()
            .and_then(|w| w.local_storage().ok())
            .flatten()
        {
            if let Ok(Some(val)) =
                storage.get_item(crate::stratum::mesh::STRATUM_FEDERATION_SETTING_KEY)
            {
                return val.trim() != "false";
            }
        }
    }
    true
}

/// Create and provide the zone access store into Leptos context.
///
/// Must be called after `provide_auth()`. When the user authenticates, fetches
/// their access flags from the relay's `/api/check-whitelist` endpoint.
pub fn provide_zone_access() {
    let auth = use_auth();
    let is_authed = auth.is_authenticated();
    let pubkey = auth.pubkey();
    let flags = RwSignal::new((false, false, false));
    let is_admin_sig = RwSignal::new(false);
    let loaded = RwSignal::new(false);
    let cohorts_sig = RwSignal::new(Vec::<String>::new());
    let stratum_federation_enabled = RwSignal::new(initial_stratum_federation_enabled());
    let resolved_key = RwSignal::new(None::<String>);
    #[cfg(not(feature = "dev-auth"))]
    let request_id = RwSignal::new(0_u64);
    #[cfg(not(feature = "dev-auth"))]
    let clock_warned = StoredValue::new(clock_warned_before());
    let refresh_trigger = RwSignal::new(0u32);

    let home = Memo::new(move |_| flags.get().0);
    let members = Memo::new(move |_| flags.get().1);
    let private = Memo::new(move |_| flags.get().2);
    let is_whitelisted = Signal::derive(move || {
        let (h, d, m) = flags.get();
        h || d || m || is_authed.get()
    });

    let access = ZoneAccess {
        home,
        members,
        private,
        is_whitelisted,
        is_admin: is_admin_sig,
        loaded,
        flags,
        cohorts: cohorts_sig,
        resolved_key,
        stratum_federation_enabled,
        refresh_trigger,
    };
    provide_context(access);

    // Fetch access flags from relay when user authenticates. Also re-runs when
    // `refresh_trigger` is bumped (e.g. by signup after the username-claim grants
    // the new joiner's cohorts server-side).
    Effect::new(move |_| {
        refresh_trigger.track();
        let authed = is_authed.get();
        let pk = pubkey.get();
        resolved_key.set(None);
        #[cfg(not(feature = "dev-auth"))]
        let request = {
            let next = request_id.get_untracked().wrapping_add(1);
            request_id.set(next);
            next
        };
        if let (true, Some(pk)) = (authed, pk) {
            let flags_sig = flags;
            let admin_sig = is_admin_sig;
            let loaded_sig = loaded;
            let cohorts_set = cohorts_sig;
            loaded_sig.set(false);

            // Dev-auth: bypass the relay API and apply local flags
            #[cfg(feature = "dev-auth")]
            {
                crate::auth::dev::dev_apply_zone_access(
                    admin_sig,
                    flags_sig,
                    loaded_sig,
                    cohorts_set,
                    &pk,
                );
                resolved_key.set(Some(pk));
            }

            #[cfg(not(feature = "dev-auth"))]
            let toasts = crate::toast::try_use_toasts();
            #[cfg(not(feature = "dev-auth"))]
            leptos::task::spawn_local(async move {
                // An older request may finish after refresh, logout or a key switch.
                let stale = || {
                    request_id.try_get_untracked() != Some(request)
                        || is_authed.try_get_untracked() != Some(true)
                        || pubkey.try_get_untracked().flatten().as_ref() != Some(&pk)
                };
                let mut last = None;
                for failed in 0.. {
                    let response = fetch_user_access(&pk, auth.get_signer()).await;
                    if stale() {
                        return;
                    }
                    let ask_again = match response {
                        Ok(found) => {
                            if found.unheard == Some(Unheard::Refused) && !clock_warned.get_value()
                            {
                                if let Some(toasts) = toasts {
                                    clock_warned.set_value(true);
                                    note_clock_warned();
                                    toasts.show_for(
                                        CLOCK_WARNING,
                                        ToastVariant::Warning,
                                        CLOCK_WARNING_MS,
                                    );
                                }
                            }
                            // The same answer again must not wake what reads it.
                            if last.as_ref() != Some(&found.access) {
                                let (h, d, m, admin, cohorts) = found.access.clone();
                                host::log(&format!(
                                    "[zone_access] flags for {}: home={}, members={}, private={}, admin={}, cohorts={:?}",
                                    crate::utils::Abbrev::Name.apply(&pk), h, d, m, admin, cohorts
                                ));
                                flags_sig.set((h, d, m));
                                admin_sig.set(admin);
                                cohorts_set.set(cohorts);
                                resolved_key.set(Some(pk.clone()));
                                last = Some(found.access);
                            }
                            found.unheard.filter(|_| found.ask_again)
                        }
                        Err(e) => {
                            host::error(&format!("[zone_access] failed to fetch access: {e}"));
                            Some(Unheard::Failed)
                        }
                    };
                    if !loaded_sig.get_untracked() {
                        loaded_sig.set(true);
                    }
                    let Some(why) = ask_again else {
                        return;
                    };
                    host::sleep(wait_ms(failed, why)).await;
                    if stale() {
                        return;
                    }
                }
            });
        } else {
            flags.set((false, false, false));
            is_admin_sig.set(false);
            cohorts_sig.set(Vec::new());
            loaded.set(false);
        }
    });
}

/// `(home, members, private, is_admin, cohorts)`.
#[cfg(not(feature = "dev-auth"))]
type AccessFlags = (bool, bool, bool, bool, Vec<String>);

/// What the relay said of the user, and whether the signed question is still open.
#[cfg(not(feature = "dev-auth"))]
struct FoundAccess {
    access: AccessFlags,
    unheard: Option<Unheard>,
    ask_again: bool,
}

/// Set in the browser's session storage once [`CLOCK_WARNING`] was shown, so that a page
/// loaded again does not repeat it.
#[cfg(all(target_arch = "wasm32", not(feature = "dev-auth")))]
const CLOCK_WARNED_KEY: &str = "nostr_bbs_clock_warned";

#[cfg(all(target_arch = "wasm32", not(feature = "dev-auth")))]
fn session_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.session_storage().ok().flatten()
}

#[cfg(not(feature = "dev-auth"))]
fn clock_warned_before() -> bool {
    #[cfg(target_arch = "wasm32")]
    return session_storage().is_some_and(|s| matches!(s.get_item(CLOCK_WARNED_KEY), Ok(Some(_))));
    #[cfg(not(target_arch = "wasm32"))]
    false
}

#[cfg(not(feature = "dev-auth"))]
fn note_clock_warned() {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = session_storage() {
        let _ = storage.set_item(CLOCK_WARNED_KEY, "1");
    }
}

/// Fetch the user's access flags from the relay's check-whitelist endpoint.
///
/// Parses the `access` object first (new format). Falls back to normalizing
/// the `cohorts` array for backwards compatibility with old relay versions.
/// The raw `cohorts` array is always surfaced (when present) so config-driven
/// zones can compute membership without the legacy 3-flag mapping.
#[cfg(not(feature = "dev-auth"))]
async fn fetch_user_access(
    pubkey: &str,
    signer: Option<std::rc::Rc<dyn nostr_bbs_core::signer::Signer>>,
) -> Result<FoundAccess, String> {
    let answer = check_whitelist(pubkey, signer.as_deref())
        .await
        .map_err(|e| {
            host::error(&format!("[zone_access] check-whitelist: {e}"));
            ACCESS_LOAD_ERROR.to_string()
        })?;
    Ok(FoundAccess {
        access: access_of(&answer.body),
        unheard: answer.unheard,
        ask_again: answer.ask_again(),
    })
}

/// The access flags in a check-whitelist body.
#[cfg(not(feature = "dev-auth"))]
fn access_of(val: &serde_json::Value) -> AccessFlags {
    let is_admin = val
        .get("isAdmin")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Raw cohort list — surfaced for config-driven zone membership regardless
    // of which access representation the relay returned.
    let cohorts: Vec<String> = val["cohorts"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // New format: { access: { home, members, private } }
    if let Some(access) = val.get("access") {
        let home = access
            .get("home")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let members = access
            .get("members")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let private = access
            .get("private")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        return (home, members, private, is_admin, cohorts);
    }

    // Fallback: normalize from cohorts array
    if is_admin {
        return (true, true, true, true, cohorts);
    }

    let home = cohorts
        .iter()
        .any(|c| matches!(c.as_str(), "home" | "lobby" | "approved" | "cross-access"));
    let members = cohorts.iter().any(|c| {
        matches!(
            c.as_str(),
            "members"
                | "business"
                | "business-only"
                | "trainers"
                | "trainees"
                | "ai-agents"
                | "agent"
                | "visionflow-full"
                | "cross-access"
        )
    });
    let private = cohorts.iter().any(|c| {
        matches!(
            c.as_str(),
            "private" | "private-only" | "private-business" | "cross-access"
        )
    });

    (home, members, private, false, cohorts)
}

/// Render state for a zone-access gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessGate {
    /// Access confirmed — render the zone.
    Granted,
    /// Access still resolving (initial fetch or the one-shot self-heal retry).
    /// Show a neutral "checking" state, never "Access Restricted".
    Checking,
    /// Settled non-member — safe to show "Access Restricted".
    Restricted,
}

/// Resolve the gate state for a zone page, with a ONE-SHOT self-heal refresh.
///
/// `has_access` is the page's own membership check (public zone OR
/// [`ZoneAccess::is_member_of`]). A freshly-granted member — e.g. immediately
/// after redeeming a zone invite — can momentarily read stale cohorts and look
/// like a non-member, which previously flashed "Access Restricted" until the
/// user retried by hand. This gate instead:
/// - returns `Granted` as soon as access is present;
/// - while an authed user looks like a non-member, fires **one** `refresh()` to
///   re-read cohorts (catching a just-landed grant) and reports `Checking` until
///   that settles;
/// - only reports `Restricted` once loaded AND the retry has run (or for
///   anonymous users, who cannot gain access by refreshing).
pub fn zone_access_gate(
    access: ZoneAccess,
    is_authed: Signal<bool>,
    has_access: Signal<bool>,
) -> Memo<AccessGate> {
    let za_loaded = access.loaded;
    let retried = RwSignal::new(false);

    Effect::new(move |_| {
        if is_authed.get() && za_loaded.get() && !has_access.get() && !retried.get_untracked() {
            retried.set(true);
            access.refresh();
        }
    });

    Memo::new(move |_| {
        if has_access.get() {
            AccessGate::Granted
        } else if !is_authed.get() {
            // Anonymous users cannot gain access by refreshing.
            AccessGate::Restricted
        } else if za_loaded.get() && retried.get() {
            AccessGate::Restricted
        } else {
            AccessGate::Checking
        }
    })
}

/// Retrieve the zone access store from context.
pub fn use_zone_access() -> ZoneAccess {
    expect_context::<ZoneAccess>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stores::zones::ZoneVisibility;

    #[test]
    fn mesh_requires_successful_lookup_for_current_identity() {
        assert!(has_current_lookup(true, Some("a"), "a"));
        assert!(!has_current_lookup(false, Some("a"), "a"));
        assert!(!has_current_lookup(true, Some("a"), "b"));
        assert!(!has_current_lookup(true, None, "a"));
    }

    /// The loading as a page runs it, on a clock the test moves.
    #[cfg(not(feature = "dev-auth"))]
    mod loading {
        use super::*;
        use crate::toast::{provide_toasts, use_toasts};
        use crate::utils::check_whitelist::test_relay::{admin, asked, says};
        use crate::utils::host::virtual_time as clock;

        fn page(test: impl FnOnce(ZoneAccess)) {
            clock::install();
            Owner::new().with(|| {
                provide_context(crate::auth::AuthStore::signed_in_for_tests(false));
                provide_toasts();
                provide_zone_access();
                clock::settle();
                test(use_zone_access());
            });
        }

        fn times() -> Vec<u64> {
            asked().1
        }

        #[test]
        fn a_failed_load_is_put_again_until_it_is_answered() {
            says(Err("away".into()));
            page(|access| {
                assert!(
                    access.loaded.get_untracked(),
                    "the page does not wait for it"
                );
                assert_eq!(access.flags.get_untracked(), (false, false, false));
                clock::advance(1_500_000);
                assert_eq!(times(), [0, 5, 35, 155, 755, 1355]);
                says(admin(true, None));
                clock::advance(600_000);
                assert!(access.home.get_untracked() && access.is_admin.get_untracked());
                assert_eq!(times().len(), 1);
                clock::advance(7_200_000);
                assert!(times().is_empty(), "answered: not asked again");
            });
        }

        #[test]
        fn an_open_admin_question_does_not_hold_up_access() {
            says(admin(false, Some(Unheard::Failed)));
            page(|access| {
                assert!(access.loaded.get_untracked() && access.home.get_untracked());
                says(admin(true, None));
                clock::advance(5_000);
                assert!(access.is_admin.get_untracked());
            });
        }

        #[test]
        fn a_refused_signature_is_said_once_and_asked_about_ever_less_often() {
            says(admin(false, Some(Unheard::Refused)));
            page(|access| {
                let warnings = || {
                    let toasts = use_toasts().toasts();
                    toasts
                        .with_untracked(|l| l.iter().filter(|t| t.message == CLOCK_WARNING).count())
                };
                assert_eq!(warnings(), 1);
                clock::advance(7_400_000);
                assert_eq!(times(), [0, 5, 35, 155, 3755, 7355]);
                assert_eq!(warnings(), 0, "shown and gone");
                access.refresh();
                clock::settle();
                assert_eq!(times().len(), 1);
                assert_eq!(warnings(), 0, "not again for another load");
            });
        }

        #[test]
        fn a_refused_signature_is_said_to_a_known_admin_too() {
            says(admin(true, Some(Unheard::Refused)));
            page(|_| {
                let toasts = use_toasts().toasts();
                assert!(toasts.with_untracked(|l| l.iter().any(|t| t.message == CLOCK_WARNING)));
                clock::advance(7_200_000);
                assert_eq!(times(), [0], "nothing is open");
            });
        }

        #[test]
        fn a_load_that_a_newer_one_replaced_stops_asking() {
            says(Err("away".into()));
            page(|access| {
                access.refresh();
                clock::settle();
                times();
                clock::advance(5_000);
                assert_eq!(times().len(), 1);
            });
        }
    }

    fn locked_zone(id: &str, cohort: &str) -> Zone {
        Zone {
            id: id.to_string(),
            slug: None,
            display_name: String::new(),
            required_cohorts: vec![cohort.to_string()],
            write_cohorts: None,
            banner_image_url: None,
            visibility: ZoneVisibility::Locked,
            encrypted: false,
            agent_keys: false,
            history_from_epoch: None,
            accent_hex: None,
            section_order: Vec::new(),
            kanban: false,
            search: None,
            channels: Vec::new(),
        }
    }

    fn public_zone(id: &str) -> Zone {
        Zone {
            id: id.to_string(),
            slug: None,
            display_name: String::new(),
            required_cohorts: vec![],
            write_cohorts: None,
            banner_image_url: None,
            visibility: ZoneVisibility::Public,
            encrypted: false,
            agent_keys: false,
            history_from_epoch: None,
            accent_hex: None,
            section_order: Vec::new(),
            kanban: false,
            search: None,
            channels: Vec::new(),
        }
    }

    #[test]
    fn home_zone_single_locked_membership_returns_it() {
        let zones = vec![public_zone("public"), locked_zone("business", "business")];
        let cohorts = vec!["business".to_string()];
        let hz = home_zone_for(&zones, &cohorts, false);
        assert_eq!(hz.map(|z| z.id), Some("business".to_string()));
    }

    #[test]
    fn home_zone_admin_is_none() {
        let zones = vec![locked_zone("business", "business")];
        let cohorts = vec!["business".to_string()];
        assert!(home_zone_for(&zones, &cohorts, true).is_none());
    }

    #[test]
    fn home_zone_multiple_locked_memberships_is_none() {
        let zones = vec![
            locked_zone("business", "business"),
            locked_zone("family", "family"),
        ];
        let cohorts = vec!["business".to_string(), "family".to_string()];
        assert!(home_zone_for(&zones, &cohorts, false).is_none());
    }

    #[test]
    fn home_zone_public_only_access_is_none() {
        // A member with no cohorts can only read the public zone; a public zone
        // (empty required_cohorts) never counts as a home zone.
        let zones = vec![public_zone("public"), locked_zone("business", "business")];
        let cohorts: Vec<String> = vec![];
        assert!(home_zone_for(&zones, &cohorts, false).is_none());
    }
}
