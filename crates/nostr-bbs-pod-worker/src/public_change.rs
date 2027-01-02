//! Who may change what is public in a pod (ADR-2059).
//!
//! What is public is shown in the forum, a profile picture for instance. So while
//! a member is suspended, silenced, banned or muted, nothing public is added to
//! their pod or changed there, by them or by anybody they gave access to it, and
//! they change nothing public in another's.
//!
//! Public is what everyone may read, or every signed-in agent
//! ([`crate::acl::is_public`]), and every file of a zone, which its members see.
//! An access rule that makes something public is held to the same.
//!
//! Reading, everything private, taking a file or a pod away, and an access rule
//! that makes nothing public are not asked about.
//!
//! The rules on whom a sanction is are the relay's: a device key answers for its
//! owner, once revoked too, and an admin is exempt from a ban or a mute. A lookup
//! that fails refuses, and can be tried again.

use nostr_bbs_core::admin_standing::{
    refusal_status, suspension_refusal, LookupFailed, LOOKUP_FAILED_REASON,
};
use nostr_bbs_core::BANNED_OR_MUTED_REFUSAL;
use nostr_bbs_rate_limit::admin_standing::{check_suspension, device_link, is_admin};
use nostr_bbs_rate_limit::ban_mute::{self, Block};
use worker::Env;

/// The binding of the relay's database.
const RELAY_DB: &str = "RELAY_DB";

/// Said to somebody else about a pod whose owner is under a sanction: not which.
pub const POD_RESTRICTED: &str = "blocked: what is public in this storage cannot be changed now";

/// Said when a pod is asked for that is not made while a sanction is in force: the
/// key had one, or something is stored for it.
pub const NO_NEW_POD: Refused = Refused {
    message: "blocked: a new pod can be made when the restriction ends",
    reason: "pod_not_remade",
};

/// Why a change is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// The text of the answer.
    pub message: &'static str,
    /// Its `reason`, for a client.
    pub reason: &'static str,
}

impl Refused {
    /// The HTTP status: 503 when it can be tried again, else 403.
    pub fn status(&self) -> u16 {
        refusal_status(self.message)
    }

    fn of(message: &'static str) -> Self {
        let reason = if message == LOOKUP_FAILED_REASON {
            "standing_unavailable"
        } else {
            "account_sanctioned"
        };
        Self { message, reason }
    }
}

/// What [`refusal`] asks of the relay's database.
pub trait Standings {
    /// The member whose device key it is or, once revoked, was.
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed>;
    /// Whether the member is `(suspended, silenced)`.
    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed>;
    /// Whether the member is banned or muted.
    async fn block(&self, key: &str) -> Block;
    /// Whether the key is an admin's.
    async fn is_admin(&self, key: &str) -> Result<bool, LookupFailed>;
}

/// The sanction `key` is under, if it is under one.
async fn sanction<S: Standings>(relay: &S, key: &str) -> Option<&'static str> {
    let mut keys = vec![key.to_string()];
    let mut standings = Vec::new();
    match relay.owner(key).await {
        Ok(owner) => keys.extend(owner),
        Err(failed) => standings.push(Err(failed)),
    }
    for key in &keys {
        standings.push(relay.suspension(key).await);
    }
    if let Some(refusal) = suspension_refusal(&standings) {
        return Some(refusal);
    }
    match relay.is_admin(key).await {
        Ok(true) => return None,
        Ok(false) => {}
        Err(LookupFailed) => return Some(LOOKUP_FAILED_REASON),
    }
    let mut unknown = false;
    for key in &keys {
        match relay.block(key).await {
            Block::None => {}
            Block::Banned | Block::MutedUntil(_) => return Some(BANNED_OR_MUTED_REFUSAL),
            Block::Unknown => unknown = true,
        }
    }
    unknown.then_some(LOOKUP_FAILED_REASON)
}

/// Why `requester` may not change what is public in the pod of `owner`, if they
/// may not. `None` for `requester`: whoever it is has not signed in.
pub async fn refusal<S: Standings>(
    relay: &S,
    requester: Option<&str>,
    owner: &str,
) -> Option<Refused> {
    if let Some(requester) = requester {
        if let Some(message) = sanction(relay, requester).await {
            return Some(Refused::of(message));
        }
    }
    if requester == Some(owner) {
        return None;
    }
    let message = sanction(relay, owner).await?;
    if message == LOOKUP_FAILED_REASON {
        return Some(Refused::of(message));
    }
    Some(Refused {
        message: POD_RESTRICTED,
        reason: "pod_restricted",
    })
}

/// The relay's database, as this worker is bound to it.
pub struct Relay<'a>(pub &'a Env);

impl Standings for Relay<'_> {
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        let link = device_link(key, self.0, RELAY_DB).await?;
        Ok(link.map(|link| link.owner_pubkey))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        check_suspension(key, self.0, RELAY_DB).await
    }

    async fn block(&self, key: &str) -> Block {
        ban_mute::standing(key, self.0, RELAY_DB).await
    }

    async fn is_admin(&self, key: &str) -> Result<bool, LookupFailed> {
        is_admin(key, self.0, RELAY_DB).await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "public_change_tests.rs"]
mod tests;
