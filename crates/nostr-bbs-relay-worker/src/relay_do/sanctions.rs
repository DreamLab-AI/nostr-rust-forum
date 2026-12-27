//! What a sanctioned member may still publish (WI-2).
//!
//! Every sanction is held to the key that signed the event, its owner when it is
//! a device key, and whoever is signed in on the connection and their owner,
//! whichever of them it is on. A gift wrap (kind 1059) is signed by a one-time
//! key, so only the connection says who sends it. None of them stops reading or
//! signing in.
//!
//! - A suspended or silenced member publishes nothing, of any kind, and an admin
//!   is not exempt (`trust::check_suspension`, ADR-2014). Nor does such an admin
//!   change anything by a request that is no event (`nostr_bbs_core::admin_standing`).
//! - A banned or muted member keeps their own lists and settings. A kind is
//!   refused unless [`allowed_while_sanctioned`] names it, so a kind this relay
//!   does not know yet is refused too. Admins are exempt.
//!
//! A suspension and a mute may have an end time; a mute without one is a ban
//! until it is lifted (`resolve_block`).
//!
//! A sanction or an owner that could not be looked up refuses, and the refusal
//! says that it can be tried again.

use nostr_bbs_core::admin_standing::{suspension_refusal, LOOKUP_FAILED_REASON, OWNER_GONE};
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::BANNED_OR_MUTED_REFUSAL;

use super::mod_cache::Block;
use super::nip_handlers::needs_owner_lookup;
use super::session::signed_in_on;
use super::{nip42, NostrRelayDO};
use crate::auth;
use crate::trust::{self, LookupFailed};

/// Whether a banned or muted member may publish `kind`:
///
/// - contacts (3), relay lists (10002), message relays (10050) and application
///   data (30078): their own lists and settings, which their client keeps here;
/// - sign-in (22242) and remote signing (24133), without which some could not
///   sign in to read.
pub fn allowed_while_sanctioned(kind: u64) -> bool {
    matches!(kind, 3 | 10002 | 10050 | 22242 | 24133 | 30078)
}

/// The keys whose standing decides, each once: those the event was signed for
/// and those signed in on the connection, but for those marked as an admin's.
fn answerable<'a>(author: (&[&'a str], bool), connection: (&[&'a str], bool)) -> Vec<&'a str> {
    let mut keys: Vec<&str> = Vec::new();
    for (of, is_admin) in [author, connection] {
        for &key in of {
            if !is_admin && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys
}

/// Why `kind` is refused to those with these ban and mute `standings`, if it is.
/// A standing that could not be looked up refuses as well, but can be tried again.
fn sanction_refusal(kind: u64, standings: &[Block], now: i64) -> Option<&'static str> {
    if allowed_while_sanctioned(kind) {
        return None;
    }
    let in_force = |standing: &Block| match standing {
        Block::Banned => true,
        Block::MutedUntil(end) => *end > now,
        Block::None | Block::Unknown => false,
    };
    if standings.iter().any(in_force) {
        return Some(BANNED_OR_MUTED_REFUSAL);
    }
    standings
        .contains(&Block::Unknown)
        .then_some(nip42::LOOKUP_FAILED_REASON)
}

/// What [`refusal`] asks of the relay.
pub(crate) trait Standings {
    /// Whoever is signed in on the connection.
    fn signed_in(&self, session_id: u64) -> Option<String>;
    /// The member whose device key it is or, once revoked, was: a sanction on them
    /// holds for it all the same. Remembered for a minute.
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed>;
    /// The same, looked up now.
    async fn owner_now(&self, key: &str) -> Result<Option<String>, LookupFailed>;
    /// Whether the member is `(suspended, silenced)`.
    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed>;
    /// Whether the member is banned or muted.
    async fn standing(&self, key: &str) -> Block;
    async fn is_admin(&self, key: &str) -> bool;
    /// Whether the key is a member's, or an admin's of the configuration.
    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed>;
    /// Unix seconds.
    fn now(&self) -> i64;
}

/// Why `event`, sent on `session_id`, is refused because of a sanction on its
/// author (`author`: the signing key, and its owner if that is known) or on
/// whoever is signed in there.
///
/// Members sign their posts with the key they signed in with, and for those the
/// owners in memory do. A gift wrap, and an event sent for another key, is taken
/// from a connection whose key was registered a moment ago too: its owner is
/// looked up now.
async fn refusal<S: Standings>(
    relay: &S,
    session_id: u64,
    event: &NostrEvent,
    author: &[&str],
) -> Option<&'static str> {
    let wrap = !needs_owner_lookup(event.kind);
    let signed_in = relay.signed_in(session_id);
    let mut connection: Vec<String> = Vec::new();
    let mut standings = Vec::new();
    let mut known = |owner: Result<Option<String>, LookupFailed>| {
        owner.unwrap_or_else(|failed| {
            standings.push(Err(failed));
            None
        })
    };
    if let Some(key) = &signed_in {
        let mut owner = relay.owner(key).await;
        if owner == Ok(None) && (wrap || *key != event.pubkey) {
            owner = relay.owner_now(key).await;
        }
        connection.extend(known(owner));
        connection.push(key.clone());
    }
    let connection: Vec<&str> = connection.iter().map(String::as_str).collect();
    // The author of a gift wrap is nearly always a one-time key, so its owner is
    // not looked up before this. That of a revoked key is not in `author`.
    let signed_for = if signed_in.as_ref() == Some(&event.pubkey) {
        None
    } else if wrap {
        known(relay.owner_now(&event.pubkey).await)
    } else {
        known(relay.owner(&event.pubkey).await)
    };
    let mut author = author.to_vec();
    author.extend(signed_for.as_deref());

    for key in answerable((&author, false), (&connection, false)) {
        standings.push(relay.suspension(key).await);
    }
    if let Some(refusal) = suspension_refusal(&standings) {
        return Some(refusal);
    }

    if allowed_while_sanctioned(event.kind) {
        return None;
    }
    let author_admin = relay.is_admin(&event.pubkey).await;
    let connection_admin = match &signed_in {
        Some(key) => relay.is_admin(key).await,
        None => false,
    };
    // An admin's device key answers for its owner, who has to be there.
    for (is_admin, keys, signer) in [
        (author_admin, &author, Some(&event.pubkey)),
        (connection_admin, &connection, signed_in.as_ref()),
    ] {
        let owner = keys.iter().find(|key| signer.is_some_and(|s| s != **key));
        if let Some(owner) = owner.filter(|_| is_admin) {
            match relay.is_member(owner).await {
                Ok(true) => {}
                Ok(false) => return Some(OWNER_GONE),
                Err(LookupFailed) => return Some(LOOKUP_FAILED_REASON),
            }
        }
    }
    let mut standings = Vec::new();
    for key in answerable((&author, author_admin), (&connection, connection_admin)) {
        standings.push(relay.standing(key).await);
    }
    sanction_refusal(event.kind, &standings, relay.now())
}

impl Standings for NostrRelayDO {
    fn signed_in(&self, session_id: u64) -> Option<String> {
        signed_in_on(&self.sessions.borrow(), session_id)
    }

    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        if !self.device_keys_enabled() {
            return Ok(None);
        }
        let link = self.cached_device_link(key).await?;
        Ok(link.map(|link| link.owner_pubkey))
    }

    async fn owner_now(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        let link = trust::device_link_if_enabled(key, &self.env).await?;
        Ok(link.map(|link| link.owner_pubkey))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        trust::check_suspension(key, &self.env).await
    }

    async fn standing(&self, key: &str) -> Block {
        self.mod_cache.standing(key, &self.env).await
    }

    async fn is_admin(&self, key: &str) -> bool {
        self.admin_cache.is_admin(key, &self.env).await
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        trust::is_member(key, &self.env).await
    }

    fn now(&self) -> i64 {
        auth::js_now_secs() as i64
    }
}

impl NostrRelayDO {
    /// [`refusal`] of an incoming event.
    pub(crate) async fn sanction_refusal(
        &self,
        session_id: u64,
        event: &NostrEvent,
        author: &[&str],
    ) -> Option<&'static str> {
        refusal(self, session_id, event, author).await
    }
}

#[cfg(test)]
#[path = "sanctions_tests.rs"]
mod tests;
