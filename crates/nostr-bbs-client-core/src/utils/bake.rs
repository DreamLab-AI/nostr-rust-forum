//! Durable key "bake" for the zone-bound BBS PWA install (ADR-109, Decision #2).
//!
//! WRITE side of the shared contract in [`crate::boot_profile`]. When a
//! single-locked-zone member consents to installing the BBS as a home-screen app,
//! this module persists their existing secp256k1 secret into **origin storage**,
//! encrypted at rest, so the installed app can adopt it on launch without a
//! password (Android/desktop) or after a one-time rebind (iOS).
//!
//! What lands on disk (all referencing ONLY `nostr_bbs_core` constants so the
//! BBS unwrap path matches byte-for-byte):
//! - A **non-extractable** AES-GCM `CryptoKey` (`extractable: false`, so
//!   `exportKey`/`wrapKey` throw and the raw AES bytes never reach JS), stored
//!   as a live structured-clone handle in IndexedDB `BAKED_DB`/`BAKED_STORE`
//!   under `BAKED_RECORD_ID`.
//! - The AES-GCM ciphertext of the 32-byte secret ([`WrappedKeyEnvelope`](crate::boot_profile::WrappedKeyEnvelope),
//!   per-record random 12-byte IV), stored in the same record.
//! - A non-secret [`BootProfile`] in localStorage (`BOOTPROFILE_KEY`) naming the
//!   bound zone and bake time — the BBS boot reads it to enter one-shot mode.
//!
//! **Threat model (honest, per ADR-109).** The non-extractable wrap defeats only
//! passive offline/backup forensic dumps. Same-origin XSS and an unlocked device
//! are full compromise — WebCrypto does not protect against XSS. The consent copy
//! states this plainly; CSP/Trusted Types are separate hardening.
//!
//! WebCrypto and IndexedDB are in `bake/browser.rs`; off the browser
//! `bake/for_tests.rs` stands in for them, so who may store and remove a key is
//! decided in code that an ordinary `cargo test` runs.

use serde::{Deserialize, Serialize};

use crate::auth::Agreed;
use crate::boot_profile::{BootProfile, BOOTPROFILE_KEY};
use crate::utils::web_storage::Area;

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(target_arch = "wasm32")]
use browser as platform;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod for_tests;
#[cfg(not(target_arch = "wasm32"))]
use for_tests as platform;

use platform::Records;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Failure modes of the bake / unbake flow. `Js(_)` carries the debug-formatted
/// browser error for the console; the UI shows a friendly message instead.
#[derive(Debug, thiserror::Error)]
pub enum BakeError {
    /// No `window`/`crypto`/`subtle` available (non-browser or locked-down env).
    #[error("browser crypto unavailable")]
    NoCrypto,
    /// A WebCrypto or IndexedDB call rejected. Carries the debug string.
    #[error("bake operation failed: {0}")]
    Js(String),
    /// The BootProfile could not be serialized or written to localStorage.
    #[error("failed to persist boot profile: {0}")]
    Storage(String),
    /// The record is another account's, and the member chose to leave it.
    #[error("{}", crate::auth::NOTHING_CHANGED)]
    Declined,
    /// Another window has signed another account in, or signed this one out.
    #[error("this account is no longer the one signed in on this device")]
    NotSignedIn,
    /// Another window has stored or removed an installed app's key since this
    /// one looked.
    #[error(
        "the app stored on this device was changed from another window; nothing was changed here"
    )]
    ChangedMeanwhile,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Bake `secret` (the caller's 32-byte secp256k1 key) into origin storage bound
/// to `zone_id`. Idempotent per origin: re-baking overwrites the single record.
///
/// The caller reads the secret from `AuthStore::get_privkey_bytes()` (a
/// `Zeroizing<[u8; 32]>`) at the call site — this function never re-reads
/// `nostr_bbs_sk`. `secret` is only borrowed; wasm-bindgen copies it across the
/// JS boundary for the one `encrypt` call and the plaintext never lands in a
/// durable buffer here.
///
/// There is one record: when it holds another account's key, the member is
/// asked before it is overwritten. The write looks again, in its own
/// transaction: it changes nothing unless the account is still the one signed in
/// on this device and what is stored is still what the member was asked about.
pub async fn bake(secret: &[u8; 32], zone_id: &str) -> Result<(), BakeError> {
    let account =
        nostr_bbs_core::keys::pubkey_hex(secret).map_err(|e| BakeError::Storage(e.to_string()))?;
    if !crate::auth::may_store_for(&account) {
        return Err(BakeError::NotSignedIn);
    }
    let records = Records::open().await?;
    let mut agreed = Agreed::to(vec![Some(account.clone())]);
    let seen = loop {
        let before = records.look().await?;
        agreed = crate::auth::may_take_app_key(agreed)
            .await
            .ok_or(BakeError::Declined)?;
        if records.look().await?.is_still(&before) {
            break before;
        }
    };
    let key = platform::wrap(secret).await?;
    // Bind the profile to the baked identity (public pubkey only) so an
    // account switch is detectable (see [`baked_pubkey`]).
    let now = (crate::utils::host::now_ms() / 1000.0) as i64;
    let profile = BootProfile::new(zone_id.to_string(), now).with_pubkey(account.clone());
    let profile = serde_json::to_string(&profile).map_err(|e| BakeError::Storage(e.to_string()))?;
    records
        .replace(&key, |there| {
            may_replace(&account, &seen, there)?;
            Ok(profile)
        })
        .await
}

/// The installed app as it is stored.
#[derive(Clone, Debug, PartialEq)]
struct Stored {
    /// What tells its key record from the next: the initialisation vector.
    /// `None` when there is no record. Empty for one without.
    record: Option<String>,
    profile: Option<BootProfile>,
}

impl Stored {
    /// Whether this is still the same app. A key record that no valid boot
    /// profile names is no app: nothing can open it, so it may come and go.
    fn is_still(&self, seen: &Self) -> bool {
        (self.profile.is_none() && seen.profile.is_none()) || self == seen
    }
}

/// Whether `account` may put its key where it has `seen` what is there `now`.
fn may_replace(account: &str, seen: &Stored, now: &Stored) -> Result<(), BakeError> {
    if !crate::auth::may_store_for(account) {
        return Err(BakeError::NotSignedIn);
    }
    if !now.is_still(seen) {
        return Err(BakeError::ChangedMeanwhile);
    }
    Ok(())
}

/// Write the boot profile, whose presence in localStorage is the "installed"
/// signal the BBS boot and this crate's `is_baked()` key off.
fn write_boot_profile(profile: &str) -> Result<(), BakeError> {
    if Area::Local.set_json(BOOTPROFILE_KEY, profile) {
        // The key that was to be removed is the one just replaced.
        Area::Local.remove(LEAVING_KEY);
        Ok(())
    } else {
        Err(BakeError::Storage("the browser refused it".into()))
    }
}

/// "Forget this device", for `account`: remove the installed app's key. When it
/// is another account's, the member is asked first.
pub async fn forget_app_key(account: &str) -> Result<(), BakeError> {
    let own = Agreed::to(vec![Some(account.to_string())]);
    let Some(agreed) = crate::auth::may_take_app_key(own).await else {
        return Err(BakeError::Declined);
    };
    forget_record(start_forgetting(&Ending::Agreed(agreed))).await
}

/// localStorage key of the note that [`start_forgetting`] leaves.
const LEAVING_KEY: &str = "nostr_bbs_app_key_leaving";

/// What a sign-out has still to remove: the installed app's key record, if its
/// key is one of these accounts'. Written down until that is done, because
/// storage can be slower than the page is there: the next page then does it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Leaving {
    who: Agreed,
    /// The account that the boot profile named.
    named: Option<String>,
}

fn noted() -> Option<Leaving> {
    let json: String = Area::Local.get_json(LEAVING_KEY)?;
    serde_json::from_str(&json).ok()
}

/// Whether a key is still to be removed, and the next page knows it.
pub(crate) fn is_noted() -> bool {
    noted().is_some()
}

/// Whether the key of `account` is still to be removed: no app opens with it.
pub(crate) fn is_leaving(account: &str) -> bool {
    noted().is_some_and(|leaving| leaving.who.covers(Some(account)))
}

/// Start removing the installed app's key if it goes with `ending`. At once
/// goes its boot profile, so that no page opens the app, and a note of the rest
/// is made. [`forget_record`] does that.
pub(crate) fn start_forgetting(ending: &Ending) -> Leaving {
    let mut leaving = noted().unwrap_or_default();
    match ending {
        Ending::SignOut(None) => {}
        Ending::SignOut(me) => leaving.who.add(me.clone()),
        Ending::Agreed(agreed) => leaving.who.add_all(agreed),
    }
    if let Some(of) = boot_profile().map(|p| p.pubkey) {
        if ending.takes(of.as_deref()) {
            Area::Local.remove(BOOTPROFILE_KEY);
            leaving.named = of;
        }
    }
    if leaving != Leaving::default() {
        if let Ok(json) = serde_json::to_string(&leaving) {
            Area::Local.set_json(LEAVING_KEY, &json);
        }
    }
    leaving
}

/// Finish what an earlier page of this browser had no time for.
pub(crate) async fn finish_forgetting() {
    if let Some(leaving) = noted() {
        if let Err(e) = forget_record(leaving).await {
            crate::utils::host::warn(&format!("[pwa] the app's key is still to be removed: {e}"));
        }
    }
}

/// In the address of the page after a sign-out that could neither remove the
/// app's key in time nor note that for the next page: the address is then the
/// one thing the two pages share.
const STILL_THERE: &str = "app-key-still-there";

/// `dest`, telling its page that the app's key is still there.
pub(crate) fn told_at(dest: &str) -> String {
    let and = if dest.contains('?') { '&' } else { '?' };
    format!("{dest}{and}{STILL_THERE}")
}

/// `query` without the word of [`told_at`]; `None` when it is not there.
fn without_word(query: &str) -> Option<String> {
    let parts: Vec<&str> = query.trim_start_matches('?').split('&').collect();
    let kept: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|p| p.split('=').next() != Some(STILL_THERE))
        .collect();
    (kept.len() < parts.len()).then(|| kept.join("&"))
}

/// Remove a key record that no valid boot profile names: a sign-out removes the
/// profile at once, so what it left is such a record, and no app opens with one.
/// Any other record stays, so an address made up by somebody removes no key that
/// is of use.
async fn forget_unnamed_record() -> Result<(), BakeError> {
    let records = Records::open().await?;
    let there = records.look().await?;
    match there.record {
        Some(record) if there.profile.is_none() => records.delete(&record).await,
        _ => Ok(()),
    }
}

/// Try again to remove the key that the last page could not, when `query` says
/// so. `tell` hears that it is still there after [`UNBAKE_WAIT_MS`], and when it
/// has gone after all. `true`: it is gone, and the address need not say more.
///
/// [`UNBAKE_WAIT_MS`]: crate::auth::UNBAKE_WAIT_MS
pub(crate) async fn try_again(query: &str, tell: impl Fn(bool)) -> bool {
    if without_word(query).is_none() {
        return false;
    }
    let gone = crate::relay::OneShot::new();
    let done = gone.clone();
    crate::utils::host::spawn_local(async move {
        let went = forget_unnamed_record().await;
        if let Err(e) = &went {
            crate::utils::host::warn(&format!("[pwa] the app's key is still there: {e}"));
        }
        done.fill(went.is_ok());
    });
    let soon = crate::utils::host::within(crate::auth::UNBAKE_WAIT_MS as i32, gone.wait()).await;
    if soon == Some(true) {
        return true;
    }
    tell(true);
    let went = soon.is_none() && gone.wait().await;
    if went {
        tell(false);
    }
    went
}

/// [`try_again`] for this page.
pub(crate) async fn try_again_here() {
    let Some(window) = web_sys::window() else {
        return;
    };
    let query = window.location().search().unwrap_or_default();
    if !try_again(&query, crate::zone_crypto::sign_out::app_key_stays).await {
        return;
    }
    // The page's own address by now, without the word.
    let at = window.location();
    let (Ok(path), Ok(search), Ok(hash)) = (at.pathname(), at.search(), at.hash()) else {
        return;
    };
    let Some(kept) = without_word(&search) else {
        return;
    };
    let mark = if kept.is_empty() { "" } else { "?" };
    if let Ok(history) = window.history() {
        let state = history.state().unwrap_or(wasm_bindgen::JsValue::NULL);
        let _ =
            history.replace_state_with_url(&state, "", Some(&format!("{path}{mark}{kept}{hash}")));
    }
}

/// Delete the key record after [`start_forgetting`].
///
/// Another window can store somebody else's key at any moment, so the record is
/// read first: it goes only when its key is one that is `leaving`, and only
/// while it is still that record. One that cannot be read counts as the
/// account's its boot profile named. Over one connection, because opening it can
/// be what takes the time.
pub(crate) async fn forget_record(leaving: Leaving) -> Result<(), BakeError> {
    if leaving == Leaving::default() {
        return Ok(());
    }
    let was_noted = noted().as_ref() == Some(&leaving);
    let records = Records::open().await?;
    let there = records.read().await?;
    // A key stored since then stays: the note went when it was stored.
    if was_noted && noted().as_ref() != Some(&leaving) {
        return Ok(());
    }
    if let Some((record, secret)) = there {
        let of = secret.and_then(|s| nostr_bbs_core::keys::pubkey_hex(&s).ok());
        if leaving.who.covers(of.or(leaving.named.clone()).as_deref()) {
            // An app that did not say whose it is, and is one that goes.
            if boot_profile().is_some_and(|p| p.pubkey.is_none()) {
                Area::Local.remove(BOOTPROFILE_KEY);
            }
            records.delete(&record).await?;
        }
    }
    if noted().as_ref() == Some(&leaving) {
        Area::Local.remove(LEAVING_KEY);
    }
    Ok(())
}

/// Whether this origin currently carries a valid bake.
///
/// Keys off the localStorage BootProfile — cheap, synchronous under the hood,
/// and written last by [`bake`] / removed first by `unbake`, so its presence
/// implies the IndexedDB key record is (or was) present. Avoids creating an
/// empty `BAKED_DB` on devices that never installed.
pub async fn is_baked() -> bool {
    boot_profile().is_some()
}

/// The boot profile of the installed app, if this browser has a valid one.
pub(crate) fn boot_profile() -> Option<BootProfile> {
    Area::Local
        .get_json::<String>(BOOTPROFILE_KEY)
        .and_then(|json| crate::boot_profile::parse_boot_profile(&json))
}

/// Write the account of the stored key into a boot profile that names none
/// (they did not before November 2026). A key that cannot be read stays
/// without a name, and counts as somebody else's.
pub(crate) async fn name_account() {
    let Some(unnamed) = boot_profile().filter(|p| p.pubkey.is_none()) else {
        return;
    };
    let Some(secret) = adopt_baked_secret().await else {
        return;
    };
    let Ok(account) = nostr_bbs_core::keys::pubkey_hex(&secret) else {
        return;
    };
    // Unless it was removed or replaced while the key was read.
    if boot_profile().as_ref() == Some(&unnamed) {
        if let Ok(json) = serde_json::to_string(&unnamed.with_pubkey(account)) {
            Area::Local.set_json(BOOTPROFILE_KEY, &json);
        }
    }
}

/// Pubkey the current bake is bound to, when the BootProfile records one.
/// `None` for no bake, or a bake written before profiles carried a pubkey.
pub fn baked_pubkey() -> Option<String> {
    boot_profile().and_then(|p| p.pubkey)
}

/// How the browser's session ends, for the keys stored here.
#[derive(Clone, Debug)]
pub(crate) enum Ending {
    /// This account signs out: its keys go.
    SignOut(Option<String>),
    /// Another account takes over: the keys go that the member agreed to.
    Agreed(Agreed),
}

impl Ending {
    /// Whether the key of `account` goes. This is asked before any stored key is
    /// removed. `None`: whose it is cannot be told, so it is somebody else's.
    pub(crate) fn takes(&self, account: Option<&str>) -> bool {
        match (self, account) {
            (Self::SignOut(Some(me)), Some(account)) => me.eq_ignore_ascii_case(account),
            (Self::SignOut(_), _) => false,
            (Self::Agreed(agreed), account) => agreed.covers(account),
        }
    }
}

/// Decrypt and return the baked 32-byte secret, or `None` when nothing usable
/// is stored. Failures are quiet: the caller falls back to its sign-in page.
/// Both clients open the installed app through
/// [`crate::auth::AuthStore::open_installed_app`], so a key baked for either
/// interface opens both.
pub(crate) async fn adopt_baked_secret() -> Option<zeroize::Zeroizing<[u8; 32]>> {
    let records = Records::open().await.ok()?;
    records.read().await.ok()??.1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_profile::{WrappedKeyEnvelope, AES_IV_LEN};

    #[test]
    fn envelope_hex_roundtrip() {
        // A 12-byte IV and a 48-byte ciphertext (32-byte secret + 16-byte tag).
        let iv = [0x1au8; AES_IV_LEN];
        let ct: Vec<u8> = (0u8..48).collect();
        let env = WrappedKeyEnvelope {
            iv_hex: hex::encode(iv),
            ct_hex: hex::encode(&ct),
        };
        assert_eq!(env.iv_hex.len(), AES_IV_LEN * 2);
        assert_eq!(env.ct_hex.len(), 48 * 2);
        assert_eq!(hex::decode(&env.iv_hex).unwrap(), iv);
        assert_eq!(hex::decode(&env.ct_hex).unwrap(), ct);
    }

    #[test]
    fn boot_profile_from_zone_id_is_valid() {
        let p = BootProfile::new("minimoonoir".to_string(), 1_784_000_000);
        assert!(p.validate());
        assert_eq!(p.zone, "minimoonoir");
        // Round-trips through the same serde the bake writes to localStorage.
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(crate::boot_profile::parse_boot_profile(&json), Some(p));
    }
}
