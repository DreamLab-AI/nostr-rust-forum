//! Whether the SIGNER of a decision is an admin, as the relay says.
//!
//! The panel-level `acknowledge-alerts` rule counts a 31403 only when an admin
//! signed it — the same authority the relay's 31403 admission gate applies to a
//! case decision. The viewer's own admin flag (`ZoneAccess::is_admin`) cannot
//! answer that for somebody else, so this cache asks the relay's
//! `GET /api/check-whitelist?pubkey=` per signer and records its `isAdmin`. The
//! question is signed where that disturbs nobody ([`crate::utils::check_whitelist`]);
//! a "no" to an unsigned one is asked again once it can be signed.
//!
//! **Fail-closed.** A signer not yet answered for, a failed fetch, or a
//! dev-auth/host build all read as "not an admin": the acknowledgement simply
//! does not show until the relay has vouched for the signer.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;

#[cfg(all(target_arch = "wasm32", not(feature = "dev-auth")))]
use crate::utils::check_whitelist::check_whitelist;
use crate::utils::check_whitelist::unasked;

/// Reactive per-pubkey admin answers, keyed by lowercase hex pubkey.
#[derive(Clone, Copy)]
pub struct SignerAdminCache {
    known: RwSignal<HashMap<String, bool>>,
    /// Pubkeys asked about, and whether the question was signed.
    requested: StoredValue<HashSet<(String, bool)>>,
    auth: Option<crate::auth::AuthStore>,
}

impl SignerAdminCache {
    /// An empty cache, owned by the calling reactive scope.
    pub fn new() -> Self {
        Self {
            known: RwSignal::new(HashMap::new()),
            requested: StoredValue::new(HashSet::new()),
            auth: use_context(),
        }
    }

    /// The relay's answer for `pubkey`; `false` until it has given one.
    /// Tracks, so a view recomputes when the answer arrives.
    pub fn is_admin(&self, pubkey: &str) -> bool {
        self.known
            .read()
            .get(&pubkey.to_ascii_lowercase())
            .copied()
            .unwrap_or(false)
    }

    /// [`Self::is_admin`] without tracking, for decisions taken inside relay
    /// callbacks and other untracked code.
    pub fn is_admin_untracked(&self, pubkey: &str) -> bool {
        self.known.with_untracked(|k| {
            k.get(&pubkey.to_ascii_lowercase())
                .copied()
                .unwrap_or(false)
        })
    }

    /// The relay's answer for `pubkey`, untracked: `None` until it has given
    /// one, so a caller can tell "not an admin" from "not asked yet".
    pub fn answer_untracked(&self, pubkey: &str) -> Option<bool> {
        self.known
            .with_untracked(|k| k.get(&pubkey.to_ascii_lowercase()).copied())
    }

    /// Subscribe the running effect to new answers.
    pub fn track(&self) {
        self.known.track();
    }

    /// Ask the relay about each pubkey not already asked about.
    pub fn request<'a>(&self, pubkeys: impl IntoIterator<Item = &'a str>) {
        let signer = self.auth.and_then(|auth| auth.get_signer());
        let signed = unasked(signer.as_deref()).is_some();
        for pk in pubkeys {
            let pk = pk.to_ascii_lowercase();
            if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let answered = self.answer_untracked(&pk);
            let fresh = self
                .requested
                .try_update_value(|r| is_new_question(r, &pk, signed, answered));
            if fresh == Some(true) {
                self.fetch(pk, signer.clone());
            }
        }
    }

    #[cfg(all(target_arch = "wasm32", not(feature = "dev-auth")))]
    fn fetch(&self, pubkey: String, signer: Option<Rc<dyn Signer>>) {
        let known = self.known;
        leptos::task::spawn_local(async move {
            match check_whitelist(&pubkey, signer.as_deref()).await {
                Ok(body) => known.update(|k| {
                    // An unsigned "no" may arrive after a signed "yes".
                    *k.entry(pubkey).or_default() |= parse_is_admin(&body);
                }),
                Err(e) => web_sys::console::warn_1(
                    &format!("[signer_admin] check-whitelist failed: {e}").into(),
                ),
            }
        });
    }

    #[cfg(not(all(target_arch = "wasm32", not(feature = "dev-auth"))))]
    fn fetch(&self, _pubkey: String, _signer: Option<Rc<dyn Signer>>) {}
}

impl Default for SignerAdminCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Notes the question about `pubkey` in `asked`, and says whether to put it: not
/// twice in the same way, and not unsigned after signed. `answered` is what is
/// known by now; only a "no" is worth a signed question after an unsigned one.
fn is_new_question(
    asked: &mut HashSet<(String, bool)>,
    pubkey: &str,
    signed: bool,
    answered: Option<bool>,
) -> bool {
    let was = |signed| asked.contains(&(pubkey.to_string(), signed));
    if was(true) || was(signed) || answered == Some(true) {
        return false;
    }
    asked.insert((pubkey.to_string(), signed))
}

/// `isAdmin` from a check-whitelist body; anything but `true` is `false`.
#[cfg_attr(
    not(all(target_arch = "wasm32", not(feature = "dev-auth"))),
    allow(dead_code)
)]
fn parse_is_admin(body: &serde_json::Value) -> bool {
    body.get("isAdmin").and_then(|v| v.as_bool()) == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_no_is_asked_again_once_the_question_can_be_signed() {
        let mut asked = HashSet::new();
        let mut put = |signed, answered| is_new_question(&mut asked, "aa", signed, answered);
        assert!(put(false, None));
        assert!(!put(false, None) && !put(false, Some(false)));
        assert!(put(true, Some(false)));
        assert!(!put(true, Some(false)) && !put(false, Some(false)));
        assert!(!is_new_question(
            &mut HashSet::new(),
            "aa",
            true,
            Some(true)
        ));
    }

    #[test]
    fn only_an_explicit_true_is_an_admin() {
        assert!(parse_is_admin(&serde_json::json!({"isAdmin": true})));
        assert!(!parse_is_admin(&serde_json::json!({"isAdmin": false})));
        assert!(!parse_is_admin(&serde_json::json!({"isAdmin": "true"})));
        assert!(!parse_is_admin(&serde_json::json!({})));
    }

    #[test]
    fn an_unanswered_signer_is_not_an_admin() {
        let owner = Owner::new();
        owner.with(|| {
            let cache = SignerAdminCache::new();
            cache.request(["b41654017f6850b13857d19d8ae0e3f88f1365600cab0321e8101c9e92682f7a"]);
            assert!(
                !cache.is_admin("b41654017f6850b13857d19d8ae0e3f88f1365600cab0321e8101c9e92682f7a")
            );
        });
    }
}
