//! What a sanctioned member may still publish (WI-2).
//!
//! Every sanction is held to the key that signed the event, its owner when it is
//! a device key, and whoever is signed in on the connection, whichever of them it
//! is on. A gift wrap (kind 1059) is signed by a one-time key, so only the
//! connection says who sends it. None of them stops reading or signing in.
//!
//! - A suspended or silenced member publishes nothing, of any kind, and an admin
//!   is not exempt (`trust::check_suspension`, ADR-2014).
//! - A banned or muted member keeps their own lists and settings. A kind is
//!   refused unless [`allowed_while_sanctioned`] names it, so a kind this relay
//!   does not know yet is refused too. Admins are exempt.
//!
//! A suspension and a mute may have an end time; a mute without one is a ban
//! until it is lifted (`resolve_block`).

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::BANNED_OR_MUTED_REFUSAL;

use super::mod_cache::Block;
use super::{nip42, NostrRelayDO};
use crate::{auth, trust};

/// Whether a banned or muted member may publish `kind`:
///
/// - contacts (3), relay lists (10002), message relays (10050) and application
///   data (30078): their own lists and settings, which their client keeps here;
/// - sign-in (22242) and remote signing (24133), without which some could not
///   sign in to read.
pub fn allowed_while_sanctioned(kind: u64) -> bool {
    matches!(kind, 3 | 10002 | 10050 | 22242 | 24133 | 30078)
}

/// The refusal of anything a suspended member sends.
const SUSPENDED: &str = "blocked: account suspended";
/// The refusal of anything a silenced member sends.
const SILENCED: &str = "blocked: account silenced (read-only)";

/// Why every event is refused to those with these standings, each `(suspended,
/// silenced)`, if it is.
fn suspension_refusal(standings: &[(bool, bool)]) -> Option<&'static str> {
    if standings.iter().any(|(suspended, _)| *suspended) {
        Some(SUSPENDED)
    } else if standings.iter().any(|(_, silenced)| *silenced) {
        Some(SILENCED)
    } else {
        None
    }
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

impl NostrRelayDO {
    /// Why `event`, sent on `session_id`, is refused because of a sanction on its
    /// author (`author`: the signing key, and its owner) or on whoever is signed
    /// in there.
    pub(crate) async fn sanction_refusal(
        &self,
        session_id: u64,
        event: &NostrEvent,
        author: &[&str],
    ) -> Option<&'static str> {
        let signed_in = {
            let sessions = self.sessions.borrow();
            sessions
                .get(&session_id)
                .and_then(|s| s.authed_pubkey.clone())
        };
        let mut connection: Vec<String> = Vec::new();
        if let Some(key) = &signed_in {
            connection.push(self.effective_pubkey(key).await);
            connection.push(key.clone());
        }
        let connection: Vec<&str> = connection.iter().map(String::as_str).collect();

        let mut standings = Vec::new();
        for key in answerable((author, false), (&connection, false)) {
            standings.push(trust::check_suspension(key, &self.env).await);
        }
        if let Some(refusal) = suspension_refusal(&standings) {
            return Some(refusal);
        }

        if allowed_while_sanctioned(event.kind) {
            return None;
        }
        let author_admin = self.admin_cache.is_admin(&event.pubkey, &self.env).await;
        let connection_admin = match &signed_in {
            Some(key) => self.admin_cache.is_admin(key, &self.env).await,
            None => false,
        };
        let mut standings = Vec::new();
        for key in answerable((author, author_admin), (&connection, connection_admin)) {
            standings.push(self.mod_cache.standing(key, &self.env).await);
        }
        sanction_refusal(event.kind, &standings, auth::js_now_secs() as i64)
    }
}

#[cfg(test)]
#[path = "sanctions_tests.rs"]
mod tests;
