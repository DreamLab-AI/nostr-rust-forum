//! Whether an admin's request may change anything: the rule for every admin
//! write on this relay that is not an event (the `POST` admin routes and topic
//! groups).
//!
//! A suspended or silenced admin changes nothing, as they publish nothing
//! (`relay_do::sanctions`): not another member's state either, nor who is an
//! admin. The one exception keeps a relay from being left without an admin: an
//! admin lifts their own state when no other admin is in good standing. Lifting
//! another's never is an exception, or two of them could free each other.
//!
//! An admin is in good standing when neither they nor, for a device key, their
//! owner is suspended or silenced. The admins of the deployment's configuration
//! (`ADMIN_PUBKEYS`) count, as they do everywhere else. What could not be looked
//! up refuses, and can be tried again.

use serde::Deserialize;
use worker::Env;

use crate::relay_do::nip42::LOOKUP_FAILED_REASON;
use crate::relay_do::sanctions::suspension_refusal;
use crate::trust::{self, LookupFailed};

/// What the rule asks of the relay.
trait Admins {
    /// Every admin's key, once or more.
    async fn admins(&self) -> Result<Vec<String>, LookupFailed>;
    /// The owner of a device key.
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed>;
    /// Whether the member is `(suspended, silenced)`.
    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed>;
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
    if let Some(owner) = &owner {
        standings.push(relay.suspension(owner).await);
    }
    (suspension_refusal(&standings), owner)
}

/// Why `admin`'s request is refused, if it is. `lifts` is the member whose
/// suspension or silence it lifts, for a request that does only that.
async fn refusal<A: Admins>(relay: &A, admin: &str, lifts: Option<&str>) -> Option<&'static str> {
    let (refused, owner) = standing(relay, admin).await;
    let why = refused?;
    let own = lifts.is_some_and(|key| key == admin || Some(key) == owner.as_deref());
    if !own || why == LOOKUP_FAILED_REASON {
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

/// The keys flagged as admins.
const ADMINS_SQL: &str = "SELECT pubkey FROM whitelist WHERE is_admin = 1";

struct Deployed<'a>(&'a Env);

impl Admins for Deployed<'_> {
    async fn admins(&self) -> Result<Vec<String>, LookupFailed> {
        #[derive(Deserialize)]
        struct Row {
            pubkey: String,
        }
        let db = self.0.d1("DB").map_err(|_| LookupFailed)?;
        let rows = db.prepare(ADMINS_SQL).all().await;
        let rows = rows.and_then(|found| found.results::<Row>());
        let rows = rows.map_err(|_| LookupFailed)?;
        let fixed = self.0.var(nostr_bbs_core::ADMIN_PUBKEYS_VAR);
        let fixed = fixed.map(|v| v.to_string()).unwrap_or_default();
        let mut admins = nostr_bbs_core::admin_pubkeys_from_env_str(&fixed);
        admins.extend(rows.into_iter().map(|row| row.pubkey));
        Ok(admins)
    }

    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        trust::device_owner_if_enabled(key, self.0).await
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        trust::check_suspension(key, self.0).await
    }
}

/// Why a request of `admin`'s, who is known to be one, is refused, if it is.
/// `lifts`: the member whose suspension or silence it lifts, if it does only
/// that.
pub(crate) async fn admin_refusal(
    admin: &str,
    lifts: Option<&str>,
    env: &Env,
) -> Option<&'static str> {
    refusal(&Deployed(env), admin, lifts).await
}

#[cfg(test)]
#[path = "admin_standing_tests.rs"]
mod tests;
