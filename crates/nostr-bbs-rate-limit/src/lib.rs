//! Shared application-layer rate limiting and NIP-98 replay protection for
//! Cloudflare Workers.
//!
//! ## Rate limiting
//!
//! Sliding-window approach with minute-bucketed KV keys.
//! Key format: `rl:{ip}:{minute_bucket}` with TTL = window seconds.
//!
//! ## NIP-98 replay protection
//!
//! [`D1ReplayStore`] provides atomic replay detection via D1 `INSERT OR IGNORE`
//! on a `UNIQUE` event_id column. This replaces the non-atomic KV get+put
//! pattern that was vulnerable to concurrent replay races.
//!
//! [`verify_nip98`] is the one-stop verification function that all workers
//! should call — it handles timestamp extraction, D1 binding lookup, and
//! delegates to `nostr_bbs_core::verify_nip98_token_at_with_replay`.
//!
//! [`verify_nip98_at`] is the variant for workers that read a large body
//! before verifying: the token's clock is checked against the request-arrival
//! time, the transfer is capped at [`MAX_TRANSFER_SECS`], and replay rows live
//! for [`ARRIVAL_REPLAY_TTL_SECS`] so a slow replay cannot outlast them.
//!
//! ## Standing of admins
//!
//! [`admin_standing`] reads from the relay's database whether a member is
//! suspended or silenced, and whether an admin's request may change anything.
//! [`ban_mute`] reads whether a member is banned or muted.

pub mod admin_standing;
pub mod ban_mute;
mod replay;

pub use replay::{
    ensure_replay_schema, sha256_hex, verify_nip98, verify_nip98_at, verify_nip98_at_with_store,
    D1ReplayStore, ARRIVAL_REPLAY_TTL_SECS, MAX_TRANSFER_SECS,
};

use worker::*;

/// Check whether the request from `ip` exceeds `limit` requests per `window_secs`.
///
/// `kv_binding` is the Cloudflare KV binding name configured in the worker's
/// `wrangler.toml` (e.g. `"SESSIONS"`, `"SEARCH_CONFIG"`, `"RATE_LIMIT"`).
///
/// Returns `true` if the request is allowed, `false` if rate-limited.
/// On KV errors, the request is allowed (fail-open).
pub async fn check_rate_limit(
    env: &Env,
    kv_binding: &str,
    ip: &str,
    limit: u32,
    window_secs: u64,
) -> bool {
    let kv = match env.kv(kv_binding) {
        Ok(kv) => kv,
        Err(_) => return true, // fail-open
    };

    let bucket = js_sys::Date::now() as u64 / (window_secs * 1000);
    let key = format!("rl:{}:{}", ip, bucket);

    let current: u32 = match kv.get(&key).text().await {
        Ok(Some(val)) => val.parse().unwrap_or(0),
        _ => 0,
    };

    if current >= limit {
        return false;
    }

    // Increment counter with TTL
    let new_val = (current + 1).to_string();
    if let Ok(builder) = kv.put(&key, &new_val) {
        let _ = builder.expiration_ttl(window_secs).execute().await;
    }

    true
}

/// Extract the client IP from CF-Connecting-IP header, falling back to "unknown".
pub fn client_ip(req: &Request) -> String {
    req.headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string())
}
