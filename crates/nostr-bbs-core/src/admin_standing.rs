//! Whether an admin's request may change anything: the rule for every admin write
//! that is not an event, in every worker that knows the relay's members.
//!
//! A suspended or silenced admin changes nothing, as they publish nothing: not
//! another member's state either, nor who is an admin. The one exception keeps a
//! relay from being left without an admin: an admin lifts their own state when no
//! other admin is in good standing. Lifting another's never is an exception, or
//! two of them could free each other.
//!
//! An admin is in good standing when neither they nor, for a device key, their
//! owner is suspended or silenced. The admins of the deployment's configuration
//! ([`ADMIN_PUBKEYS_VAR`](crate::ADMIN_PUBKEYS_VAR)) count, as they do everywhere
//! else. A device key whose owner is no longer a member is not: nobody is left to
//! answer for it. What could not be looked up refuses, and can be tried again.
//!
//! An admin entry that cannot sign in, because it is not a key in the one spelling
//! that verifies, is not counted. One whose key is lost cannot be told from any
//! other and is. The operator gets past it by listing a new key in the
//! configuration: that admin is in good standing and lifts the others' states.
//!
//! The rule asks through [`Admins`]; `nostr-bbs-rate-limit` answers from the
//! relay's database.

use std::future::Future;

use serde::Deserialize;

/// The refusal of anything a suspended member sends.
pub const SUSPENDED: &str = "blocked: account suspended";
/// The refusal of anything a silenced member sends.
pub const SILENCED: &str = "blocked: account silenced (read-only)";
/// The refusal when what decides could not be looked up: an `error:` that says to
/// try again, and never that somebody is not allowed.
pub const LOOKUP_FAILED_REASON: &str =
    "error: the relay is busy and could not check membership; try again";

/// A lookup that a sanction hangs on could not be made. Callers refuse, and say
/// that it can be tried again: "no row" must never be inferred from an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupFailed;

/// The sanctions on a member's row of the relay's `whitelist`. Binds `?1`: the
/// key, in lower case.
pub const SUSPENSION_SQL: &str =
    "SELECT suspended_until, silenced FROM whitelist WHERE pubkey = ?1";

/// The row [`SUSPENSION_SQL`] reads.
#[derive(Debug, Clone, Deserialize)]
pub struct SuspensionRow {
    /// Unix seconds at which the suspension ends; none without one.
    pub suspended_until: Option<f64>,
    /// Not 0 while the member is silenced.
    pub silenced: i32,
}

impl SuspensionRow {
    /// `(suspended, silenced)` at `now`, Unix seconds.
    pub fn standing(&self, now: u64) -> (bool, bool) {
        let suspended = self.suspended_until.is_some_and(|until| until as u64 > now);
        (suspended, self.silenced != 0)
    }
}

/// Why everything is refused to those with these standings, each `(suspended,
/// silenced)`, if it is. One that could not be looked up refuses as well, but can
/// be tried again.
///
/// ```
/// use nostr_bbs_core::admin_standing::{suspension_refusal, LookupFailed, SILENCED};
/// assert_eq!(suspension_refusal(&[Ok((false, false))]), None);
/// let known = [Err(LookupFailed), Ok((false, true))];
/// assert_eq!(suspension_refusal(&known), Some(SILENCED));
/// ```
pub fn suspension_refusal(
    standings: &[Result<(bool, bool), LookupFailed>],
) -> Option<&'static str> {
    if standings.iter().any(|s| matches!(s, Ok((true, _)))) {
        Some(SUSPENDED)
    } else if standings.iter().any(|s| matches!(s, Ok((_, true)))) {
        Some(SILENCED)
    } else if standings.contains(&Err(LookupFailed)) {
        Some(LOOKUP_FAILED_REASON)
    } else {
        None
    }
}

/// The HTTP status of a refusal: 503 when it can be tried again, else 403.
pub fn refusal_status(reason: &str) -> u16 {
    if reason == LOOKUP_FAILED_REASON {
        503
    } else {
        403
    }
}

/// The refusal of an admin's device key whose owner is no longer a member.
pub const OWNER_GONE: &str = "blocked: the owner of this device key is no longer a member";

/// The refusal to make a device key an admin. It acts for its owner, and an admin
/// acts for themselves.
pub const DEVICE_KEY_REFUSAL: &str = "blocked: a device key cannot be made an admin";

/// Why a key cannot be made an admin, if it cannot, given whether it `is_device`:
/// registered as a device key, revoked since or not.
pub fn grant_refusal(is_device: Result<bool, LookupFailed>) -> Option<&'static str> {
    match is_device {
        Ok(false) => None,
        Ok(true) => Some(DEVICE_KEY_REFUSAL),
        Err(LookupFailed) => Some(LOOKUP_FAILED_REASON),
    }
}

/// What the rule asks of the relay's members.
pub trait Admins {
    /// Every admin's key, once or more.
    fn admins(&self) -> impl Future<Output = Result<Vec<String>, LookupFailed>>;
    /// The member whose device key it is or, once revoked, was.
    fn owner(&self, key: &str) -> impl Future<Output = Result<Option<String>, LookupFailed>>;
    /// Whether the key is a member's, or an admin's of the configuration.
    fn is_member(&self, key: &str) -> impl Future<Output = Result<bool, LookupFailed>>;
    /// Whether the member is `(suspended, silenced)`.
    fn suspension(&self, key: &str) -> impl Future<Output = Result<(bool, bool), LookupFailed>>;
}

/// Why the admin with `key` is not in good standing, if they are not, and the
/// key's owner.
async fn standing<A: Admins>(relay: &A, key: &str) -> (Option<&'static str>, Option<String>) {
    let mut standings = vec![relay.suspension(key).await];
    let owner = match relay.owner(key).await {
        Ok(owner) => owner,
        Err(failed) => {
            standings.push(Err(failed));
            None
        }
    };
    let mut gone = false;
    if let Some(owner) = &owner {
        standings.push(relay.suspension(owner).await);
        match relay.is_member(owner).await {
            Ok(member) => gone = !member,
            Err(failed) => standings.push(Err(failed)),
        }
    }
    let refused = suspension_refusal(&standings).or(gone.then_some(OWNER_GONE));
    (refused, owner)
}

/// Why a request of `admin`'s, who is known to be one, is refused, if it is.
/// `lifts` is the member whose suspension or silence it lifts, for a request that
/// does only that.
pub async fn admin_refusal<A: Admins>(
    relay: &A,
    admin: &str,
    lifts: Option<&str>,
) -> Option<&'static str> {
    let (refused, owner) = standing(relay, admin).await;
    let why = refused?;
    let own = lifts.is_some_and(|key| key == admin || Some(key) == owner.as_deref());
    if !own || !matches!(why, SUSPENDED | SILENCED) {
        return Some(why);
    }
    let Ok(admins) = relay.admins().await else {
        return Some(LOOKUP_FAILED_REASON);
    };
    let mut unknown = false;
    for other in admins.iter().filter(|key| *key != admin) {
        match standing(relay, other).await.0 {
            None => return Some(why),
            Some(LOOKUP_FAILED_REASON) => unknown = true,
            Some(_) => {}
        }
    }
    unknown.then_some(LOOKUP_FAILED_REASON)
}

#[cfg(test)]
#[path = "admin_standing_tests.rs"]
mod tests;
