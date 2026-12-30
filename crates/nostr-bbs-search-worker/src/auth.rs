//! NIP-98 authentication for the search worker.
//!
//! Ingest endpoint requires NIP-98 admin auth. Uses D1-backed atomic replay
//! protection via `nostr_bbs_rate_limit::verify_nip98`.
//!
//! ## Who may use the admin routes
//!
//! An admin of the `ADMIN_PUBKEYS` variable, parsed by the parser all workers share
//! ([`nostr_bbs_core::admin_pubkeys_from_env_str`]). An admin flag in the relay's
//! `whitelist` alone does not open them. The admin must also be in good standing, by
//! the rule and the queries of the other workers
//! ([`nostr_bbs_rate_limit::admin_standing::admin_refusal`]): not suspended or
//! silenced, and, for a device key, with an owner who is still a member and neither.
//!
//! That is read from the relay's database, bound as [`RELAY_DB`]. **This worker only
//! ever reads it**: it hands the binding to that one function, which runs `SELECT`s,
//! and `scripts/anti-drift-lint.sh` holds it to that. While the database is not bound
//! or does not answer, the admin routes answer 503.

use nostr_bbs_core::admin_standing::refusal_status;
use nostr_bbs_core::nip98::{Nip98Error, Nip98Token};
use nostr_bbs_rate_limit::admin_standing::admin_refusal;
use worker::Env;

/// D1 binding name for the replay store.
const REPLAY_DB: &str = "REPLAY_DB";

/// D1 binding name of the relay's database, which this worker only reads.
const RELAY_DB: &str = "RELAY_DB";

/// The bindings the admin routes need and this deployment does not have.
pub fn missing_bindings(env: &Env) -> Vec<&'static str> {
    [REPLAY_DB, RELAY_DB]
        .into_iter()
        .filter(|name| env.d1(name).is_err())
        .collect()
}

pub async fn verify_nip98_replay(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    env: &Env,
) -> Result<Nip98Token, Nip98Error> {
    nostr_bbs_rate_limit::verify_nip98(
        auth_header,
        expected_url,
        expected_method,
        body,
        env,
        REPLAY_DB,
    )
    .await
}

/// Verify NIP-98 auth and assert the authenticated pubkey is an admin in good
/// standing.
///
/// Returns `Ok(pubkey_hex)` on success, or an error tuple `(json_body, status_code)`.
pub async fn require_nip98_admin(
    auth_header: Option<&str>,
    request_url: &str,
    method: &str,
    body: Option<&[u8]>,
    env: &Env,
) -> Result<String, (serde_json::Value, u16)> {
    let auth = auth_header.ok_or_else(|| {
        (
            serde_json::json!({ "error": "NIP-98 authentication required" }),
            401u16,
        )
    })?;

    let token = verify_nip98_replay(auth, request_url, method, body, env)
        .await
        .map_err(|_| {
            (
                serde_json::json!({ "error": "Invalid NIP-98 token" }),
                401u16,
            )
        })?;

    let admins = env
        .var(nostr_bbs_core::ADMIN_PUBKEYS_VAR)
        .map(|v| v.to_string())
        .unwrap_or_default();
    admin_verdict(&token.pubkey, &admins)?;
    if let Some(reason) = admin_refusal(&token.pubkey, None, env, RELAY_DB).await {
        let status = refusal_status(reason);
        return Err((serde_json::json!({ "error": reason }), status));
    }
    Ok(token.pubkey)
}

/// Whether a signer whose NIP-98 token verified may use an admin route.
/// `admins` is the `ADMIN_PUBKEYS` variable; empty admits nobody.
fn admin_verdict(pubkey: &str, admins: &str) -> Result<(), (serde_json::Value, u16)> {
    if nostr_bbs_core::is_static_admin(pubkey, admins) {
        Ok(())
    } else {
        Err((serde_json::json!({ "error": "Not authorized" }), 403))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_listed_admin_passes() {
        let (admin, member) = ("a".repeat(64), "b".repeat(64));
        assert!(admin_verdict(&admin, &format!("{member},{admin}")).is_ok());
        for admins in ["", &member, &admin[..63], &format!("{admin}0")] {
            assert_eq!(admin_verdict(&admin, admins).unwrap_err().1, 403);
        }
    }
}
