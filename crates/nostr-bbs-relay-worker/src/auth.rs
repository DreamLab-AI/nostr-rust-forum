//! NIP-98 admin verification for the relay worker.
//!
//! Verifies the `Authorization: Nostr <base64(event)>` header using
//! D1-backed atomic replay protection via `nostr_bbs_rate_limit::verify_nip98`,
//! then checks whether the authenticated pubkey holds admin privileges via the
//! D1 `whitelist.is_admin` column.
//!
//! ## Admin cache (P2-03)
//!
//! Every incoming EVENT previously triggered 1-3 D1 queries just for admin
//! checks. [`AdminCache`] provides an in-memory TTL cache (default 5 min)
//! keyed by pubkey, eliminating redundant D1 round-trips on the hot path.
//! The cache lives inside [`super::relay_do::NostrRelayDO`] and is safe to
//! use in the single-threaded V8 Durable Object isolate via `RefCell`.

use std::cell::RefCell;
use std::collections::HashMap;

use nostr_bbs_core::nip98::{Nip98Error, Nip98Token};
use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::Env;

/// D1 binding name for the NIP-98 replay store. Points at the shared
/// auth-worker D1 database so cross-worker replay is detected.
///
/// P0-03 fix: previously this was "DB" which resolved to the relay's own
/// D1 database (nostr-bbs-relay), not the shared auth database
/// (nostr-bbs-auth). The nip98_replay table only exists in the auth DB,
/// so replay protection was silently skipped.
const REPLAY_DB: &str = "REPLAY_DB";

/// Admin-cache TTL in seconds.
///
/// Finding-2 fix: admin status gates *security-sensitive* decisions (moderation
/// bypass, NIP-29 group actions, governance responses, zone-write bypass), so a
/// stale cache means a DEMOTED admin keeps those privileges for the whole TTL.
/// Admin changes are applied by the /api/whitelist/set-admin endpoint, which
/// runs in a separate Worker execution context from this Durable Object and so
/// cannot reach in and invalidate this per-DO cache directly. The TTL is
/// therefore the revocation-latency ceiling; it is kept short (30s) to bound how
/// long a revoked admin retains access, while still absorbing the burst of
/// admin checks a single EVENT triggers. `AdminCache::invalidate` additionally
/// clears an entry immediately whenever this DO itself observes an admin-status
/// change.
const ADMIN_CACHE_TTL_SECS: u64 = 30;

/// Current Unix timestamp in seconds from the JS runtime.
pub fn js_now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Verify a NIP-98 `Authorization` header with D1-backed atomic replay protection.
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

// ---------------------------------------------------------------------------
// Admin cache (P2-03)
// ---------------------------------------------------------------------------

/// Cached admin-status entry: the boolean result and the timestamp at which
/// it was fetched from D1.
#[derive(Clone, Copy)]
struct AdminEntry {
    is_admin: bool,
    fetched_at: u64,
}

/// In-memory TTL cache for admin status lookups.
///
/// Designed for the single-threaded Cloudflare Workers Durable Object runtime.
/// All mutable access goes through interior `RefCell`, matching the pattern
/// used by `NostrRelayDO` for sessions and rate limits.
pub struct AdminCache {
    entries: RefCell<HashMap<String, AdminEntry>>,
}

impl AdminCache {
    pub fn new() -> Self {
        Self {
            entries: RefCell::new(HashMap::new()),
        }
    }

    /// Look up admin status for `pubkey`, using the cache when the entry is
    /// fresh (within `ADMIN_CACHE_TTL_SECS`). On a miss or expiry, queries
    /// D1 and stores the result.
    pub async fn is_admin(&self, pubkey: &str, env: &Env) -> bool {
        let now = js_now_secs();

        // Fast path: cache hit within TTL.
        {
            let entries = self.entries.borrow();
            if let Some(entry) = entries.get(pubkey) {
                if now.saturating_sub(entry.fetched_at) < ADMIN_CACHE_TTL_SECS {
                    return entry.is_admin;
                }
            }
        }

        // Cache miss or expired — query D1.
        let result = query_is_admin(pubkey, env).await;

        // Store result.
        {
            let mut entries = self.entries.borrow_mut();
            entries.insert(
                pubkey.to_string(),
                AdminEntry {
                    is_admin: result,
                    fetched_at: now,
                },
            );
        }

        result
    }

    /// Drop the cached admin-status entry for `pubkey`, forcing the next
    /// [`is_admin`](Self::is_admin) call to re-read D1. Called when this DO
    /// observes an admin-status change (e.g. a mirrored moderation/role event
    /// touching the pubkey) so a promotion/demotion is honoured immediately
    /// rather than after the TTL.
    #[allow(dead_code)]
    pub fn invalidate(&self, pubkey: &str) {
        self.entries.borrow_mut().remove(pubkey);
    }

    /// Clear the entire admin-status cache. Called on a bulk admin-model change
    /// (e.g. a database reset) where per-pubkey invalidation is impractical.
    #[allow(dead_code)]
    pub fn invalidate_all(&self) {
        self.entries.borrow_mut().clear();
    }
}

// ---------------------------------------------------------------------------
// D1 admin query (extracted from former `is_admin`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IsAdminRow {
    is_admin: Option<i32>,
}

/// Query D1 to check whether a pubkey is an admin via the relay's `whitelist`
/// table.
///
/// The auth-worker's `members` table lives in its own database and is not
/// created by any relay migration, so the relay no longer queries it (it
/// failed on every call and the error was swallowed). Admin parity with the
/// auth-worker comes from the shared static `ADMIN_PUBKEYS` set below plus the
/// `is_admin` flag on `whitelist`.
///
/// Task #7 fix (admin-resolution): resolution order is now
/// **`ADMIN_PUBKEYS` (static) ∪ D1**, matching the auth-worker
/// (`crate::admin::is_admin`). The static set is the deploy-time
/// bootstrap/fallback authority — it projects `forum.toml [admin]
/// static_pubkeys` so a fresh deployment whose relay `whitelist`/`members`
/// tables carry no `is_admin = 1` row still has working admins. Without this,
/// the relay's admin-gated endpoints (`/api/whitelist/list`, etc.) 401/403 for
/// the operator and the admin panel renders empty, with no way to bootstrap an
/// admin (adding one requires being one). The var is read through the canonical
/// `nostr_bbs_core` helpers so the comma/whitespace/npub-or-hex semantics never
/// drift from the auth- and search-workers.
///
/// This is the one answer to who is an admin: the relay's own gates read it
/// through [`is_admin`] and [`AdminCache`], and `GET /api/check-whitelist`
/// reports it. `Err` when D1 could not be asked, which a gate reads as "no" and
/// the endpoint does not report as one.
pub(crate) async fn admin_standing(pubkey: &str, env: &Env) -> worker::Result<bool> {
    // Checked before D1 so a no-seed deployment still authenticates the operator.
    let listed = env
        .var(nostr_bbs_core::ADMIN_PUBKEYS_VAR)
        .map(|v| v.to_string())
        .unwrap_or_default();
    if is_admin_by(pubkey, &listed, None) {
        return Ok(true);
    }
    let row = env
        .d1("DB")?
        .prepare("SELECT is_admin FROM whitelist WHERE pubkey = ?1")
        .bind(&[JsValue::from_str(pubkey)])?
        .first::<IsAdminRow>(None)
        .await?;
    Ok(is_admin_by(pubkey, &listed, row.and_then(|r| r.is_admin)))
}

/// The rule of [`admin_standing`]: `pubkey` is in the static list `listed`, or
/// its whitelist row has the flag. `flag` is `None` without a row.
fn is_admin_by(pubkey: &str, listed: &str, flag: Option<i32>) -> bool {
    nostr_bbs_core::is_static_admin(pubkey, listed) || flag == Some(1)
}

/// [`admin_standing`] for a gate: a failed lookup admits nobody.
async fn query_is_admin(pubkey: &str, env: &Env) -> bool {
    admin_standing(pubkey, env).await.unwrap_or(false)
}

/// Check whether a pubkey is an admin (uncached — queries D1 directly).
///
/// Kept for call sites outside the Durable Object (e.g. `require_nip98_admin`)
/// that don't have access to the `AdminCache` instance.
pub async fn is_admin(pubkey: &str, env: &Env) -> bool {
    query_is_admin(pubkey, env).await
}

/// Verify NIP-98 auth and assert the authenticated pubkey is an admin.
///
/// Returns `Ok(pubkey_hex)` on success, or an error tuple `(json_body, status_code)`
/// suitable for building an error response.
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

    if !is_admin(&token.pubkey, env).await {
        return Err((serde_json::json!({ "error": "Not authorized" }), 403));
    }

    Ok(token.pubkey)
}

#[cfg(test)]
mod tests {
    use super::is_admin_by;

    #[test]
    fn an_admin_is_listed_or_flagged_and_nobody_else() {
        let (listed, other) = ("ab".repeat(32), "cd".repeat(32));
        let list = format!(" {listed} ,");
        // By the static list, with no row, and with one that has no flag.
        assert!(is_admin_by(&listed, &list, None));
        assert!(is_admin_by(&listed, &list, Some(0)));
        // By the flag.
        assert!(is_admin_by(&other, &list, Some(1)));
        assert!(is_admin_by(&other, "", Some(1)));
        // A member, a stranger, and anybody when nothing is listed.
        assert!(!is_admin_by(&other, &list, Some(0)));
        assert!(!is_admin_by(&other, &list, None));
        assert!(!is_admin_by(&listed, "", None));
    }
}
