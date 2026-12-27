//! Session persistence and private key lifecycle management.
//!
//! Handles localStorage read/write for `StoredSession`, pagehide/pageshow
//! listeners for zeroizing the in-memory private key, and session restoration.

use leptos::leptos_dom::helpers::set_timeout;
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::JsCast;
use zeroize::Zeroize;

use std::rc::Rc;

use send_wrapper::SendWrapper;

use super::{AccountStatus, AuthPhase, AuthState, AuthStore, KeyPersistence, STORAGE_KEY};
use crate::utils::web_storage::Area;
use nostr_bbs_core::signer::Signer;

/// Storage key for the local-key privkey.
///
/// Written to durable **localStorage** by default, so a sign-in survives a
/// browser restart ("stay signed in on this device", on unless the member
/// unticks it; operator decision 2026-11-28). Opting out writes the
/// remember-me flag `nostr_bbs_remember` = "off" and keeps the key in
/// sessionStorage, cleared on tab close. See [`remember_me`].
///
/// **TRANSITIONAL PATH** (audit C2/B8): persisting a Schnorr private key in
/// web storage is a bridge for the "local-key" import flow (NIP-19 `nsec`
/// paste, sign-in sheet QR). Passkey users never hit this code path — their
/// key is re-derived from the authenticator on every authenticate.
const SESSION_PRIVKEY_KEY: &str = "nostr_bbs_sk";

/// localStorage flag controlling privkey persistence scope. Only the literal
/// string "off" (an explicit opt-out) keeps the key session-scoped; anything
/// else, including absent, means "remember me" (see [`remember_from_flag`]).
const REMEMBER_ME_KEY: &str = "nostr_bbs_remember";

/// The explicit opt-out value of [`REMEMBER_ME_KEY`].
const REMEMBER_OFF: &str = "off";

// -- Persisted session data ---------------------------------------------------

/// Schema for the data stored in localStorage. Never contains private keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct StoredSession {
    #[serde(rename = "_v")]
    pub version: u32,
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,
    #[serde(rename = "isNip07")]
    pub is_nip07: bool,
    #[serde(rename = "isPasskey")]
    pub is_passkey: bool,
    #[serde(rename = "isLocalKey", default)]
    pub is_local_key: bool,
    #[serde(rename = "extensionName")]
    pub extension_name: Option<String>,
    pub nickname: Option<String>,
    pub avatar: Option<String>,
    #[serde(rename = "accountStatus")]
    pub account_status: AccountStatus,
    #[serde(rename = "nsecBackedUp")]
    pub nsec_backed_up: bool,
    /// Whether `nickname` and `avatar` are known to be this account's own:
    /// from its published profile, or typed by its member. In a session stored
    /// before this was recorded they may not be, and are not used.
    #[serde(rename = "profileIsOwn", default)]
    pub profile_is_own: bool,
}

/// What a sign-in takes over from the account's own stored session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Kept {
    pub nickname: Option<String>,
    pub avatar: Option<String>,
    pub account_status: AccountStatus,
    pub nsec_backed_up: bool,
}

impl From<Kept> for StoredSession {
    fn from(kept: Kept) -> Self {
        Self {
            nickname: kept.nickname,
            avatar: kept.avatar,
            account_status: kept.account_status,
            nsec_backed_up: kept.nsec_backed_up,
            profile_is_own: true,
            ..Self::default()
        }
    }
}

impl StoredSession {
    /// Whether this is `account`'s session.
    pub(super) fn is_of(&self, account: &str) -> bool {
        self.public_key
            .as_deref()
            .is_some_and(|pk| pk.eq_ignore_ascii_case(account))
    }

    /// The session without a name and picture not known to be the account's.
    fn with_own_profile(mut self) -> Self {
        if !self.profile_is_own {
            self.nickname = None;
            self.avatar = None;
        }
        self
    }
}

impl Default for StoredSession {
    fn default() -> Self {
        Self {
            version: 2,
            public_key: None,
            is_nip07: false,
            is_passkey: false,
            is_local_key: false,
            extension_name: None,
            nickname: None,
            avatar: None,
            account_status: AccountStatus::Incomplete,
            nsec_backed_up: false,
            profile_is_own: false,
        }
    }
}

// -- Private key holder with zeroize ------------------------------------------

/// Wrapper that zeroizes private key bytes on drop.
#[derive(Zeroize)]
#[zeroize(drop)]
#[allow(dead_code)]
pub(super) struct PrivkeyMem {
    pub bytes: [u8; 32],
}

#[allow(dead_code)]
impl PrivkeyMem {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }
}

// -- privkey storage helpers ----------------------------------------------------

/// Whether to persist the raw private key to durable localStorage.
///
/// Defaults to **on** (operator decision 2026-11-28: members were scanning
/// their sign-in sheet on every visit). The cost is known and accepted: a
/// local-key session holds the 32-byte Schnorr master secret, and in
/// localStorage it is readable by any same-origin script (an XSS, a hostile
/// dependency, a browser extension) and survives tab close. A member opts out
/// per device by unticking "Stay signed in on this device", which stores
/// [`REMEMBER_OFF`]; signing out always removes the key.
fn remember_me() -> bool {
    remember_from_flag(Area::Local.get(REMEMBER_ME_KEY).as_deref())
}

/// The remember-me choice a stored flag value stands for.
///
/// Only [`REMEMBER_OFF`] opts out. A legacy `"false"` counts as unset: while
/// the default was off, every sign-in with the box left alone wrote it, so it
/// records no choice by the member.
pub(super) fn remember_from_flag(flag: Option<&str>) -> bool {
    flag != Some(REMEMBER_OFF)
}

/// Set the "stay signed in on this device" preference (audit C2/B8).
///
/// `true` keeps local-key / nsec persistence in durable localStorage
/// (survives browser close, the default); `false` is the explicit opt-out and
/// keeps it in sessionStorage (cleared on tab close). Call BEFORE [`save_privkey_session`] so the key lands in the chosen
/// scope. Only meaningful for nsec/local-key logins — passkey / NIP-07 never
/// persist a raw key, so this flag does not affect them.
pub(super) fn set_remember_me(enabled: bool) {
    Area::Local.set(REMEMBER_ME_KEY, if enabled { "true" } else { REMEMBER_OFF });
}

/// What [`save_privkey_session`] does to one storage area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SlotAction {
    /// Store the key here.
    Write,
    /// Remove any key stored here.
    Remove,
    /// Leave what is stored here.
    Keep,
}

/// What [`save_privkey_session`] does to localStorage and sessionStorage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PrivkeyPlan {
    /// The action on localStorage.
    pub(super) local: SlotAction,
    /// The action on sessionStorage.
    pub(super) session: SlotAction,
}

/// The storage plan for a key saved under `persistence`, given the
/// remember-me flag.
///
/// [`KeyPersistence::RememberFlag`], or the member's choice, writes one area and empties the other, so
/// a stale copy never lingers. [`KeyPersistence::MemoryOnly`] touches nothing
/// whatever the flag: a copy of the same key is the member's own earlier
/// choice. Another account's key never gets this far: it went before the
/// sign-in, when the member agreed (`super::replace`).
pub(super) fn privkey_plan(persistence: KeyPersistence, remember: bool) -> PrivkeyPlan {
    use SlotAction::{Keep, Remove, Write};
    match (persistence, remember) {
        (KeyPersistence::RememberFlag, true) | (KeyPersistence::Choose(true), _) => PrivkeyPlan {
            local: Write,
            session: Remove,
        },
        (KeyPersistence::RememberFlag, false) | (KeyPersistence::Choose(false), _) => PrivkeyPlan {
            local: Remove,
            session: Write,
        },
        (KeyPersistence::MemoryOnly, _) => PrivkeyPlan {
            local: Keep,
            session: Keep,
        },
    }
}

/// Whether the stored key hex `stored_hex` is anything other than the
/// secret key of `pubkey` (case-insensitive). Undecodable or invalid input
/// counts as another key.
pub(super) fn is_other_key(stored_hex: &str, pubkey: &str) -> bool {
    account_of(stored_hex).is_none_or(|pk| !pk.eq_ignore_ascii_case(pubkey))
}

/// The keypair a restored local-key session may install: only when `secret`
/// is a valid 32-byte secret key whose derived public key IS the session's
/// stored `pubkey` (compared case-insensitively, as stored metadata may be
/// upper case). Anything else is `None` and the session must be refused:
/// otherwise the UI would show one identity while every event, NIP-98 header
/// and DM was signed by another.
pub(super) fn restored_keypair(
    secret: &[u8],
    pubkey: &str,
) -> Option<nostr_bbs_core::keys::Keypair> {
    let bytes = zeroize::Zeroizing::new(<[u8; 32]>::try_from(secret).ok()?);
    let secret = nostr_bbs_core::keys::SecretKey::from_bytes(*bytes).ok()?;
    let public = secret.public_key();
    if !public.to_hex().eq_ignore_ascii_case(pubkey) {
        return None;
    }
    Some(nostr_bbs_core::keys::Keypair { secret, public })
}

/// What a restore makes of the keys it finds beside the stored session. It
/// removes none: another account's stays, and is used for nobody, until a
/// sign-in asks about it (`super::replace`).
pub(super) enum StoredKey {
    /// Sign in with this key: it is the session's own.
    Use {
        secret: zeroize::Zeroizing<Vec<u8>>,
        keypair: nostr_bbs_core::keys::Keypair,
    },
    /// No key is stored.
    Absent,
    /// Only this window's own key (sessionStorage) is there, and it is another
    /// account's: the shared session is not signed in here.
    OtherInWindow,
    /// The key in localStorage is another account's: the session ends.
    Other,
}

impl StoredKey {
    /// What to tell a member whom the restore leaves signed out because a
    /// stored key was another account's.
    pub(super) fn notice(&self) -> Option<&'static str> {
        match self {
            Self::Other => Some(
                "You have been signed out here: the key saved on this device belongs to a different account from the one that was signed in. That key has been left as it is. Your account and posts are not affected. Sign in again with your recovery key, sign-in sheet or passkey.",
            ),
            Self::OtherInWindow => Some(
                "Another account has signed in from another window of this browser, so this window has been signed out. Sign in again to use your account here.",
            ),
            Self::Use { .. } | Self::Absent => None,
        }
    }
}

/// Judge the stored keys against the session's `pubkey`: `kept` is the hex in
/// localStorage, `window` the hex in this window's sessionStorage.
///
/// The session is shared by every window of the browser and `window` is not.
/// Where members do not stay signed in, one window can still hold the key of
/// an account that another window has since replaced. That says nothing
/// against the account now signed in, so it must not sign it out.
pub(super) fn judge_stored_keys(
    kept: Option<&str>,
    window: Option<&str>,
    pubkey: &str,
) -> StoredKey {
    let decode = |key: Option<&str>| {
        key.and_then(|k| hex::decode(k).ok())
            .map(zeroize::Zeroizing::new)
    };
    let (kept, window) = (decode(kept), decode(window));
    let kept_is_other = kept
        .as_ref()
        .is_some_and(|secret| restored_keypair(secret, pubkey).is_none());
    let window_present = window.is_some();
    for secret in [kept, window].into_iter().flatten() {
        if let Some(keypair) = restored_keypair(&secret, pubkey) {
            return StoredKey::Use { secret, keypair };
        }
    }
    match (kept_is_other, window_present) {
        (true, _) => StoredKey::Other,
        (false, true) => StoredKey::OtherInWindow,
        (false, false) => StoredKey::Absent,
    }
}

/// Make `stored` this browser's session and then, given a `key` (its hex, and
/// where it is to be kept), store that. In this order: a write that fails, or a
/// browser that dies in between, leaves an account without its key, which asks
/// for a sign-in, and never a key beside another account's session.
pub(super) fn store_sign_in(stored: &StoredSession, key: Option<(&str, KeyPersistence)>) {
    save_session(stored);
    if let (Some((hex, persistence)), Some(account)) = (key, &stored.public_key) {
        save_privkey_session(hex, account, persistence);
    }
}

/// Store (or deliberately not store) the private key `hex` of `pubkey`
/// according to `persistence` and the remember-me flag; see [`privkey_plan`].
/// It is written only while the browser's session is that account's, and
/// another account's key is neither overwritten nor removed.
///
/// See `SESSION_PRIVKEY_KEY` for the audit note: passkey-derived keys MUST
/// NOT be persisted via this path; they re-derive from PRF on every login.
pub(super) fn save_privkey_session(hex: &str, pubkey: &str, persistence: KeyPersistence) {
    if let KeyPersistence::Choose(remember) = persistence {
        set_remember_me(remember);
    }
    let plan = privkey_plan(persistence, remember_me());
    for (area, action) in [(Area::Local, plan.local), (Area::Session, plan.session)] {
        let anothers = area
            .get(SESSION_PRIVKEY_KEY)
            .map(zeroize::Zeroizing::new)
            .is_some_and(|stored| is_other_key(&stored, pubkey));
        match action {
            SlotAction::Write => {
                let may = !anothers && super::may_store_for(pubkey);
                if !may || !area.set(SESSION_PRIVKEY_KEY, hex) {
                    crate::utils::host::warn(
                        "[auth] the browser refused to store this sign-in; it lasts until the page is closed",
                    );
                }
            }
            SlotAction::Remove if !anothers => area.remove(SESSION_PRIVKEY_KEY),
            SlotAction::Remove | SlotAction::Keep => {}
        }
    }
}

/// The private key hex in localStorage (the default scope, shared by every
/// window) and in this window's sessionStorage ("stay signed in" unticked).
fn stored_privkeys() -> [Option<zeroize::Zeroizing<String>>; 2] {
    [Area::Local, Area::Session]
        .map(|area| area.get(SESSION_PRIVKEY_KEY).map(zeroize::Zeroizing::new))
}

/// The stored private key hex: localStorage's, else this window's.
#[cfg(test)]
pub(super) fn read_privkey_session() -> Option<String> {
    let [kept, window] = stored_privkeys();
    kept.or(window).map(|hex| hex.to_string())
}

/// The account of each private key stored here ([`stored_privkeys`]), `None`
/// where the stored value is no key.
pub(super) fn stored_key_accounts() -> Vec<Option<String>> {
    stored_privkeys()
        .into_iter()
        .flatten()
        .map(|hex| account_of(&hex))
        .collect()
}

fn account_of(secret_hex: &str) -> Option<String> {
    let bytes = zeroize::Zeroizing::new(hex::decode(secret_hex).ok()?);
    let secret = zeroize::Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).ok()?);
    nostr_bbs_core::keys::pubkey_hex(&secret).ok()
}

/// Remove the stored keys whose account (`None`: it cannot be told) `goes`.
fn remove_keys(goes: impl Fn(Option<&str>) -> bool) {
    for area in [Area::Local, Area::Session] {
        let key = area.get(SESSION_PRIVKEY_KEY).map(zeroize::Zeroizing::new);
        if key.is_some_and(|hex| goes(account_of(&hex).as_deref())) {
            area.remove(SESSION_PRIVKEY_KEY);
        }
    }
}

/// `account` signs out: remove its key, and nobody else's. One whose account
/// cannot be told counts as somebody else's.
pub(super) fn forget_key_of(account: &str) {
    remove_keys(|of| of.is_some_and(|of| super::same(of, account)));
}

/// `account` takes the browser over, and the member has agreed to what goes:
/// remove every key but its own.
pub(super) fn forget_keys_but(account: &str) {
    remove_keys(|of| !of.is_some_and(|of| super::same(of, account)));
}

// -- Session persistence helpers ----------------------------------------------

/// The stored session, with only a name and picture that are its account's own.
pub(super) fn stored_session() -> Option<StoredSession> {
    let json: String = Area::Local.get_json(STORAGE_KEY)?;
    let stored: StoredSession = serde_json::from_str(&json).ok()?;
    Some(stored.with_own_profile())
}

/// Make `stored` this browser's session. Never includes private keys.
pub(super) fn save_session(stored: &StoredSession) {
    if let Ok(json) = serde_json::to_string(stored) {
        Area::Local.set_json(STORAGE_KEY, &json);
    }
}

/// Remove the stored session.
pub(super) fn remove_session() {
    Area::Local.remove(STORAGE_KEY);
}

/// What the stored session keeps for `account`: nothing when it is another
/// account's, or when there is none.
pub(super) fn kept_for(account: &str) -> Kept {
    match stored_session().filter(|s| s.is_of(account)) {
        Some(s) => Kept {
            nickname: s.nickname,
            avatar: s.avatar,
            account_status: s.account_status,
            nsec_backed_up: s.nsec_backed_up,
        },
        None => Kept {
            nickname: None,
            avatar: None,
            account_status: AccountStatus::Incomplete,
            nsec_backed_up: false,
        },
    }
}

/// Change the stored session if it is `account`'s. A page can outlive its
/// account's session: another window signs somebody else in. What it then
/// writes is dropped.
pub(super) fn update_session(account: &str, change: impl FnOnce(&mut StoredSession)) {
    if let Some(mut stored) = stored_session().filter(|s| s.is_of(account)) {
        change(&mut stored);
        save_session(&stored);
    }
}

// -- Session restore ----------------------------------------------------------

impl AuthStore {
    /// Restore session from localStorage on page load.
    ///
    /// Only pubkey and profile metadata are restored. Passkey users must
    /// re-authenticate to re-derive the privkey.
    pub(super) fn restore_session(&self) {
        let Some(stored) = stored_session() else {
            // Nothing stored, or nothing readable.
            remove_session();
            self.state.update(|s| s.is_ready = true);
            return;
        };
        if stored.is_passkey {
            if let Some(ref pubkey) = stored.public_key {
                self.state.set(AuthState {
                    state: AuthPhase::Unauthenticated,
                    pubkey: Some(pubkey.clone()),
                    is_authenticated: false,
                    public_key: Some(pubkey.clone()),
                    nickname: stored.nickname,
                    avatar: stored.avatar,
                    error: None,
                    account_status: stored.account_status,
                    nsec_backed_up: stored.nsec_backed_up,
                    is_ready: true,
                    is_nip07: false,
                    is_passkey: false,
                    is_local_key: false,
                    extension_name: None,
                });
                return;
            }
        }

        if stored.is_nip07 {
            if let Some(pubkey) = stored.public_key.clone() {
                let restore = Nip07Restore {
                    pubkey,
                    nickname: stored.nickname.clone(),
                    avatar: stored.avatar.clone(),
                    account_status: stored.account_status.clone(),
                    nsec_backed_up: stored.nsec_backed_up,
                    extension_name: stored.extension_name.clone(),
                };
                if super::nip07::has_nip07_extension() {
                    // Provider already present: install the Nip07Signer so
                    // `get_signer()` works after a reload (otherwise authed NIP-98
                    // requests — admin user list, pod, search — silently no-op'd)
                    // and authenticate immediately.
                    apply_nip07_authed(self.state, self.signer, &restore);
                } else {
                    // Provider NOT injected yet. A NIP-07 extension (Podkey,
                    // nos2x, Alby) injects `window.nostr` at document_start, which
                    // on a COLD full-page load / refresh / deep-link can land
                    // *after* this restore runs. The old code then immediately
                    // marked the session unauthenticated-but-ready, so the auth
                    // gate bounced a genuine NIP-07 session to /login — the user
                    // had to "come in from the very top". Instead, restore the
                    // identity provisionally with `is_ready = false` (the gate
                    // shows a spinner, not a bounce) and re-poll for the provider;
                    // authenticate as soon as it appears, and only finalise as
                    // ready+unauthenticated if it never does (extension absent).
                    self.state.set(AuthState {
                        state: AuthPhase::Unauthenticated,
                        pubkey: Some(restore.pubkey.clone()),
                        is_authenticated: false,
                        public_key: Some(restore.pubkey.clone()),
                        nickname: restore.nickname.clone(),
                        avatar: restore.avatar.clone(),
                        error: None,
                        account_status: restore.account_status.clone(),
                        nsec_backed_up: restore.nsec_backed_up,
                        is_ready: false,
                        is_nip07: true,
                        is_passkey: false,
                        is_local_key: false,
                        extension_name: restore.extension_name.clone(),
                    });
                    // ~3.6s grace (24 x 150ms) for the provider to inject.
                    schedule_nip07_provider_repoll(self.state, self.signer, restore, 24);
                }
                return;
            }
        }

        if stored.is_local_key {
            if let Some(ref pubkey) = stored.public_key {
                // Restore the persisted privkey (localStorage by default,
                // sessionStorage for remember-me=false sessions). It must
                // derive the stored pubkey: a mismatch would show one identity
                // while signing as another. The hex and any key not used are
                // zeroized on drop (audit B8 hardening).
                let [kept, window] = stored_privkeys();
                let verdict = judge_stored_keys(
                    kept.as_ref().map(|k| k.as_str()),
                    window.as_ref().map(|k| k.as_str()),
                    pubkey,
                );
                self.signed_out_why.set(verdict.notice());
                match verdict {
                    StoredKey::Use {
                        mut secret,
                        keypair,
                    } => {
                        // Register a Signer for downstream features
                        // (pod, search, NIP-98). Without this, the signer
                        // was None after restore for local-key users and
                        // every authed request silently no-op'd.
                        let signer: Rc<dyn Signer> =
                            Rc::new(nostr_bbs_core::signer::PrfSigner::new(keypair));
                        self.signer.set_value(Some(SendWrapper::new(signer)));
                        self.privkey.set_value(Some(std::mem::take(&mut *secret)));
                        self.state.set(AuthState {
                            state: AuthPhase::Authenticated,
                            pubkey: Some(pubkey.clone()),
                            is_authenticated: true,
                            public_key: Some(pubkey.clone()),
                            nickname: stored.nickname,
                            avatar: stored.avatar,
                            error: None,
                            account_status: stored.account_status,
                            nsec_backed_up: stored.nsec_backed_up,
                            is_ready: true,
                            is_nip07: false,
                            is_passkey: false,
                            is_local_key: true,
                            extension_name: None,
                        });
                        return;
                    }
                    StoredKey::Other => {
                        crate::utils::host::warn(
                            "[auth] stored key does not match the stored session; signed out",
                        );
                        remove_session();
                        self.state.set(AuthState {
                            is_ready: true,
                            ..AuthState::default()
                        });
                        return;
                    }
                    StoredKey::OtherInWindow => crate::utils::host::warn(
                        "[auth] this window's key is another account's; not used",
                    ),
                    StoredKey::Absent => {}
                }

                // No persisted privkey — need re-login.
                self.state.set(AuthState {
                    state: AuthPhase::Unauthenticated,
                    pubkey: Some(pubkey.clone()),
                    is_authenticated: false,
                    public_key: Some(pubkey.clone()),
                    nickname: stored.nickname,
                    avatar: stored.avatar,
                    error: None,
                    account_status: stored.account_status,
                    nsec_backed_up: stored.nsec_backed_up,
                    is_ready: true,
                    is_nip07: false,
                    is_passkey: false,
                    is_local_key: true,
                    extension_name: None,
                });
                return;
            }
        }

        // Unknown state
        self.state.update(|s| s.is_ready = true);
    }
}

// -- Pagehide listener --------------------------------------------------------

/// Registers a `pagehide` event listener that zeros the in-memory private key
/// when the page is truly discarded (not bfcache).
pub(super) fn register_pagehide_listener(store: AuthStore) {
    let window = match web_sys::window() {
        Some(w) => w,
        None => return,
    };

    let store_clone = store;
    let pagehide_cb = Closure::<dyn Fn(web_sys::PageTransitionEvent)>::new(
        move |event: web_sys::PageTransitionEvent| {
            // persisted=true means entering bfcache (app-switch, back/forward) -- keep key
            if event.persisted() {
                return;
            }
            // Page actually unloading -- zero the in-memory key
            store_clone.privkey.update_value(|opt| {
                if let Some(ref mut v) = opt {
                    v.iter_mut().for_each(|b| *b = 0);
                }
                *opt = None;
            });
            // Do NOT clear the persisted privkey here. `pagehide` with
            // persisted=false fires on every plain reload as well as on tab
            // close — clearing storage here wiped the key before the new
            // document could restore it, logging the user out on every
            // reload (QA HIGH bug #1). Storage is cleared on explicit
            // logout only; tab-close cleanup of the non-remember-me copy is
            // handled by the browser (sessionStorage scope).
            // AuthState no longer carries private_key — privkey bytes
            // are already zeroed in the StoredValue above.
        },
    );

    let _ =
        window.add_event_listener_with_callback("pagehide", pagehide_cb.as_ref().unchecked_ref());
    // Leak the closure so it stays alive for the page lifetime
    pagehide_cb.forget();

    // pageshow handler: if restored from bfcache and key is gone, force re-auth
    let store_clone2 = store;
    let pageshow_cb = Closure::<dyn Fn(web_sys::PageTransitionEvent)>::new(
        move |event: web_sys::PageTransitionEvent| {
            if !event.persisted() {
                return;
            }
            // Restored from the back/forward cache holding another session's
            // memory (signed out here or elsewhere, or a different account
            // signed in): reload rather than show or act on it.
            let in_memory = store_clone2.state.with_untracked(|s| s.pubkey.clone());
            if super::stale_after_restore(
                super::signed_out_here(),
                super::persisted_session_pubkey().as_deref(),
                in_memory.as_deref(),
            ) {
                if let Some(w) = web_sys::window() {
                    let _ = w.location().reload();
                }
                return;
            }
            let has_key = store_clone2.privkey.with_value(|opt| opt.is_some());
            if !has_key {
                store_clone2.state.update(|s| {
                    if s.is_passkey {
                        s.is_authenticated = false;
                        s.state = AuthPhase::Unauthenticated;
                    }
                });
            }
        },
    );

    let _ =
        window.add_event_listener_with_callback("pageshow", pageshow_cb.as_ref().unchecked_ref());
    pageshow_cb.forget();
}

/// Snapshot of the fields needed to re-materialise a restored NIP-07 session
/// once the browser extension's `window.nostr` provider is available.
#[derive(Clone)]
struct Nip07Restore {
    pubkey: String,
    nickname: Option<String>,
    avatar: Option<String>,
    account_status: AccountStatus,
    nsec_backed_up: bool,
    extension_name: Option<String>,
}

/// Install the `Nip07Signer` and mark the restored NIP-07 session authenticated
/// and ready. Used both for the immediate path (provider already present at
/// restore) and the re-poll path (provider injected shortly after a cold load).
fn apply_nip07_authed(
    state: RwSignal<AuthState>,
    signer: StoredValue<Option<super::SignerHandle>>,
    r: &Nip07Restore,
) {
    let s: Rc<dyn Signer> = Rc::new(super::nip07::Nip07Signer::from_pubkey(r.pubkey.clone()));
    signer.set_value(Some(SendWrapper::new(s)));
    state.set(AuthState {
        state: AuthPhase::Authenticated,
        pubkey: Some(r.pubkey.clone()),
        is_authenticated: true,
        public_key: Some(r.pubkey.clone()),
        nickname: r.nickname.clone(),
        avatar: r.avatar.clone(),
        error: None,
        account_status: r.account_status.clone(),
        nsec_backed_up: r.nsec_backed_up,
        is_ready: true,
        is_nip07: true,
        is_passkey: false,
        is_local_key: false,
        extension_name: r.extension_name.clone(),
    });
}

/// Re-poll for a NIP-07 provider after a cold restore where `window.nostr` was
/// not yet injected. Authenticates as soon as the provider appears; if it never
/// does within the grace window, finalises the session as ready+unauthenticated
/// so the auth gate can resolve (a genuinely-absent extension → redirect to
/// /login) instead of spinning forever.
fn schedule_nip07_provider_repoll(
    state: RwSignal<AuthState>,
    signer: StoredValue<Option<super::SignerHandle>>,
    restore: Nip07Restore,
    attempts_left: u32,
) {
    if attempts_left == 0 {
        state.update(|s| {
            if !s.is_authenticated {
                s.is_ready = true;
            }
        });
        return;
    }
    set_timeout(
        move || {
            // Resolved elsewhere already (e.g. an explicit login), or this
            // document has signed out — stop.
            if state.get_untracked().is_authenticated || super::signed_out_here() {
                return;
            }
            if super::nip07::has_nip07_extension() {
                apply_nip07_authed(state, signer, &restore);
            } else {
                schedule_nip07_provider_repoll(state, signer, restore, attempts_left - 1);
            }
        },
        std::time::Duration::from_millis(150),
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn stay_signed_in_is_the_default_and_only_an_explicit_opt_out_turns_it_off() {
        use super::remember_from_flag;
        assert!(remember_from_flag(None));
        assert!(remember_from_flag(Some("true")));
        // Written by the old default-off sign-in, not chosen by the member.
        assert!(remember_from_flag(Some("false")));
        assert!(remember_from_flag(Some("")));
        assert!(!remember_from_flag(Some("off")));
    }

    use super::*;
    use crate::auth::KeyPersistence;

    #[test]
    fn remember_flag_writes_one_area_and_empties_the_other() {
        assert_eq!(
            privkey_plan(KeyPersistence::RememberFlag, true),
            PrivkeyPlan {
                local: SlotAction::Write,
                session: SlotAction::Remove,
            }
        );
        assert_eq!(
            privkey_plan(KeyPersistence::RememberFlag, false),
            PrivkeyPlan {
                local: SlotAction::Remove,
                session: SlotAction::Write,
            }
        );
    }

    #[test]
    fn memory_only_never_writes_whatever_the_flag() {
        let plan = PrivkeyPlan {
            local: SlotAction::Keep,
            session: SlotAction::Keep,
        };
        assert_eq!(privkey_plan(KeyPersistence::MemoryOnly, true), plan);
        assert_eq!(privkey_plan(KeyPersistence::MemoryOnly, false), plan);
    }

    #[test]
    fn a_stored_copy_is_stale_unless_it_is_the_same_key() {
        let mut sk = [0u8; 32];
        sk[31] = 1;
        let pk = nostr_bbs_core::keys::pubkey_hex(&sk).expect("valid key");
        let mut other = [0u8; 32];
        other[31] = 2;
        // The member's own earlier "stay signed in" copy is kept.
        assert!(!is_other_key(&hex::encode(sk), &pk));
        assert!(!is_other_key(&hex::encode(sk), &pk.to_uppercase()));
        // Restore would install any other copy under this session's pubkey.
        assert!(is_other_key(&hex::encode(other), &pk));
        assert!(is_other_key("not hex", &pk));
        assert!(is_other_key(&hex::encode([0u8; 31]), &pk));
        assert!(is_other_key(&hex::encode([0u8; 32]), &pk));
    }

    #[test]
    fn restore_accepts_a_stored_key_that_derives_the_stored_pubkey() {
        let mut sk = [0u8; 32];
        sk[31] = 1;
        let pk = nostr_bbs_core::keys::pubkey_hex(&sk).expect("valid key");
        let kp = restored_keypair(&sk, &pk).expect("matching key restores");
        assert_eq!(kp.public.to_hex(), pk);
        // Stored metadata may carry the pubkey in upper case.
        assert!(restored_keypair(&sk, &pk.to_uppercase()).is_some());
    }

    #[test]
    fn restore_refuses_a_stored_key_that_derives_another_pubkey() {
        let mut sk = [0u8; 32];
        sk[31] = 1;
        let mut other = [0u8; 32];
        other[31] = 2;
        let other_pk = nostr_bbs_core::keys::pubkey_hex(&other).expect("valid key");
        // A secret for one account under another account's session.
        assert!(restored_keypair(&sk, &other_pk).is_none());
        // Not a valid secret key at all, or the wrong length.
        assert!(restored_keypair(&[0u8; 32], &other_pk).is_none());
        assert!(restored_keypair(&sk[..31], &other_pk).is_none());
        // A stored pubkey that is not a key.
        assert!(restored_keypair(&sk, "").is_none());
    }

    fn key(n: u8) -> (String, String) {
        let mut sk = [0u8; 32];
        sk[31] = n;
        let pk = nostr_bbs_core::keys::pubkey_hex(&sk).expect("valid key");
        (hex::encode(sk), pk)
    }

    #[test]
    fn a_window_s_leftover_key_does_not_sign_the_shared_account_out() {
        // Window 1 holds A's key; window 2 has since signed in as B, whose key
        // is in window 2 alone. Window 1 reloads.
        let ((a, _), (_, b_pk)) = (key(1), key(2));
        let verdict = judge_stored_keys(None, Some(&a), &b_pk);
        assert!(matches!(verdict, StoredKey::OtherInWindow));
        assert!(verdict.notice().unwrap().contains("another window"));
    }

    #[test]
    fn the_key_that_is_the_session_s_own_is_used_wherever_it_is() {
        let ((a, a_pk), (b, _)) = (key(1), key(2));
        let used = |kept, window| match judge_stored_keys(kept, window, &a_pk) {
            StoredKey::Use { keypair, .. } => keypair.public.to_hex() == a_pk,
            _ => false,
        };
        assert!(used(Some(&a), None) && used(None, Some(&a)));
        assert!(used(Some(&a), Some(&b)) && used(Some(&b), Some(&a)));
        assert!(used(Some("not hex"), Some(&a)));
        assert!(!used(Some(&b), None) && !used(None, Some(&b)));
    }

    #[test]
    fn a_kept_key_of_another_account_ends_the_session() {
        let ((a, _), (_, b_pk)) = (key(1), key(2));
        for window in [None, Some(a.as_str())] {
            let verdict = judge_stored_keys(Some(&a), window, &b_pk);
            let said = verdict.notice().unwrap();
            assert!(said.contains("Sign in again") && said.contains("left as it is"));
            assert!(!said.contains("npub"), "it names nobody");
            assert!(matches!(verdict, StoredKey::Other));
        }
        let none = judge_stored_keys(None, None, &b_pk);
        assert!(matches!(none, StoredKey::Absent) && none.notice().is_none());
    }

    #[test]
    fn the_signed_out_notice_goes_once_somebody_is_signed_in() {
        let owner = leptos::prelude::Owner::new();
        owner.set();
        let auth = AuthStore::new();
        let notice = auth.signed_out_notice();
        assert_eq!(notice.get_untracked(), None);
        auth.signed_out_why.set(StoredKey::Other.notice());
        assert_eq!(notice.get_untracked(), StoredKey::Other.notice());
        auth.state.update(|s| s.is_authenticated = true);
        assert_eq!(notice.get_untracked(), None);
    }
}
