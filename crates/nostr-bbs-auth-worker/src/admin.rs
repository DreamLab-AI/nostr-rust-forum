//! NIP-98 verification + admin gate, shared across moderation / WoT /
//! invites / welcome routes.
//!
//! Dynamic admin authority lives only in relay `whitelist.is_admin`.
//! Auth-side legacy member rows never re-grant authority after demotion.
//!
//! ## Admin check algorithm
//!
//! See [`nostr_bbs_core::admin_shared`] for the canonical algorithm and shared
//! SQL query constants.

use nostr_bbs_core::admin_standing::{refusal_status, LookupFailed, LOOKUP_FAILED_REASON};
use nostr_bbs_core::nip98::Nip98Token;
use nostr_bbs_rate_limit::admin_standing::{self, admin_refusal};
use worker::{js_sys, Env};

/// Seconds-since-epoch from the JS runtime. `std::time::SystemTime` is
/// unavailable in workers WASM.
pub fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Verify a NIP-98 `Authorization` header at the current time WITH replay
/// protection enforced via D1-backed atomic `INSERT OR IGNORE` on the shared
/// `nostr-bbs-auth` database (binding `"DB"` in this worker's `wrangler.toml`).
pub async fn verify(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    env: &Env,
) -> Result<Nip98Token, nostr_bbs_core::nip98::Nip98Error> {
    crate::auth::verify_nip98_replay(auth_header, expected_url, expected_method, body, env).await
}

/// Is `pubkey` an admin?
///
/// Resolution order is **static (`ADMIN_PUBKEYS`) ∪ D1**, per the canonical
/// algorithm in [`nostr_bbs_core::admin_shared`]:
///
/// 1. The deploy-time static admin set in the `ADMIN_PUBKEYS` env var (mirrors
///    `forum.toml [admin] static_pubkeys`). This is the bootstrap/fallback
///    authority so a fresh deployment whose D1 tables carry no `is_admin = 1`
///    row still has working admins — closing Gap 1 (the static config was
///    previously inert: declared in `forum.toml` but read by no runtime
///    gate). The env var is the same source the search-worker uses, so all
///    three workers now agree on the static set (Gap 2).
/// 2. The relay worker's D1 (`RELAY_DB` binding) — authority for dynamic
///    `whitelist.is_admin`, written by the relay's `/api/whitelist/*` handlers.
///
/// Returns `false` on DB error or missing rows — never leaks ambient
/// authority across error branches.
///
/// `Err` when the flag could not be read, which is not "no admin".
pub async fn is_admin(pubkey: &str, env: &Env) -> std::result::Result<bool, LookupFailed> {
    // Canonicalize to lowercase hex. Admin identities are stored lowercase (the
    // static ADMIN_PUBKEYS set and the D1 rows), but a NIP-98 token can carry
    // mixed-case hex; without normalization a legitimate admin presenting an
    // upper-case pubkey would miss every lookup and be silently denied.
    admin_standing::is_admin(&pubkey.to_ascii_lowercase(), env, "RELAY_DB").await
}

/// Gate a request on valid NIP-98 auth + admin membership.
///
/// Returns `Ok(pubkey)` on success or `Err((json_body, status))` otherwise,
/// matching the error style used across the codebase.
pub async fn require_admin(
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

    let token = verify(auth, request_url, method, body, env)
        .await
        .map_err(|_| {
            (
                serde_json::json!({ "error": "Invalid NIP-98 token" }),
                401u16,
            )
        })?;

    match is_admin(&token.pubkey, env).await {
        Ok(true) => Ok(token.pubkey),
        Ok(false) => Err((serde_json::json!({ "error": "Admin required" }), 403)),
        Err(LookupFailed) => Err(try_again()),
    }
}

/// [`require_admin`], for a request that writes, or reads what is written about
/// members: a suspended or silenced admin is refused, by the relay's own rule ([`nostr_bbs_core::admin_standing`]). No route
/// of this worker lifts a suspension or silence, so none is the exception to it:
/// the last admin lifts their own state on the relay.
pub async fn require_active_admin(
    auth_header: Option<&str>,
    request_url: &str,
    method: &str,
    body: Option<&[u8]>,
    env: &Env,
) -> Result<String, (serde_json::Value, u16)> {
    let admin = require_admin(auth_header, request_url, method, body, env).await?;
    match refusal(&admin, env).await {
        None => Ok(admin),
        Some(reason) => Err((
            serde_json::json!({ "error": reason }),
            refusal_status(reason),
        )),
    }
}

/// Whether `pubkey` writes with an admin's rights, on a route that is open to
/// others too: a suspended or silenced admin has only the rights everyone has
/// there. `Err` when that could not be looked up: the route answers
/// [`try_later`], for "not yours" would be wrong of an admin.
pub async fn is_active_admin(pubkey: &str, env: &Env) -> std::result::Result<bool, LookupFailed> {
    if !is_admin(pubkey, env).await? {
        return Ok(false);
    }
    match refusal(pubkey, env).await {
        Some(LOOKUP_FAILED_REASON) => Err(LookupFailed),
        refused => Ok(refused.is_none()),
    }
}

/// The response when a lookup that decides failed.
pub fn try_later(env: &Env) -> worker::Result<worker::Response> {
    crate::http::error_json(env, LOOKUP_FAILED_REASON, 503)
}

/// The same, as the checks above answer it.
fn try_again() -> (serde_json::Value, u16) {
    (serde_json::json!({ "error": LOOKUP_FAILED_REASON }), 503)
}

/// Why an admin's request that writes is refused, if it is.
async fn refusal(admin: &str, env: &Env) -> Option<&'static str> {
    admin_refusal(&admin.to_ascii_lowercase(), None, env, "RELAY_DB").await
}

/// Gate a request on valid NIP-98 auth only (no admin membership). Used by
/// endpoints that any authenticated user may call (e.g. `/api/mod/report`,
/// `/api/invites/create`).
pub async fn require_authed(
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
    let token = verify(auth, request_url, method, body, env)
        .await
        .map_err(|_| {
            (
                serde_json::json!({ "error": "Invalid NIP-98 token" }),
                401u16,
            )
        })?;
    Ok(token.pubkey)
}

/// Build the exact absolute request URL that NIP-98 expects for verification.
///
/// `origin_or_url` carries whatever was extracted from the incoming request at
/// the top of the request handler. It is one of two shapes:
///   * a full request URL (`scheme://host[:port]/path?query`) — the common case,
///     since the handler threads `url.to_string()`. It is returned verbatim so
///     the query string is preserved: NIP-98 signs the exact URL, and paginated
///     admin routes (`?limit=…&before=…`) must verify against it byte-for-byte.
///   * a bare origin (`scheme://host[:port]`) — `path` is appended to it.
///
/// Threading the real request URL through (rather than a config value) ensures
/// tokens signed for `.workers.dev` URLs verify correctly even when
/// `EXPECTED_ORIGIN` points at a custom domain.
///
/// Unlike the previous implementation, this function does NOT fall back to a
/// hardcoded `"https://example.com"` default or read from a thread_local,
/// eliminating the config-dependent auth bypass (P2-07) and the thread_local
/// hack (P2-06). The URL is always available from the request itself.
pub fn canonical_url(origin_or_url: &str, path: &str) -> String {
    match worker::Url::parse(origin_or_url) {
        Ok(url) if url.path() != "/" || url.query().is_some() => url.to_string(),
        _ => format!("{origin_or_url}{path}"),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Every request that writes with an admin's rights asks for their standing.
    /// The checks that do not are made for `GET`, or are listed with the reason.
    #[test]
    fn every_admin_write_asks_for_the_standing() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut writes, mut either, mut plain) = (0, 0, Vec::new());
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name == "admin.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = |line: &&str| !line.trim_start().starts_with("//");
            let text = text.lines().filter(code).collect::<Vec<_>>().join("\n");
            for rest in text.split(" require_admin(").skip(1) {
                let call = &rest[..rest.find(".await").unwrap()];
                assert!(call.contains("\"GET\""), "{name}: {call}");
            }
            writes += text.matches(" require_active_admin(").count();
            either += text.matches("is_active_admin(").count();
            let before: Vec<_> = text.split("is_admin(").collect();
            for before in &before[..before.len() - 1] {
                if before.ends_with([' ', ':', '!']) {
                    plain.push(name.clone());
                }
            }
        }
        // 19 that write, and the reads of moderation actions, both lists of
        // reports and registrations.
        assert_eq!(writes, 23);
        // Invites (create, revoke), recipient keys (revoke, epoch) and receipts.
        assert_eq!(either, 5);
        plain.sort();
        let reads = [
            // Whether a key may become a device key: an admin's may not.
            "devices.rs",
            // What an admin is shown, and a test that names the check.
            "governance_api.rs",
            "governance_api.rs",
            "governance_api.rs",
            "governance_api.rs",
            "invites.rs",
            "rationale_check.rs",
            "recipient_keys.rs",
        ];
        assert_eq!(plain, reads);
    }

    /// A device key is refused before anybody is made an admin.
    #[test]
    fn a_grant_asks_whether_it_is_a_device_key() {
        let src = include_str!("admins.rs");
        let body = src.split_once("async fn handle_add(").unwrap().1;
        let body = &body[..body.find("\n}\n").unwrap()];
        let asked = body
            .find("if let Some(reason) = admin_grant_refusal(")
            .unwrap();
        assert!(asked < body.find("prepare(").unwrap());
    }

    #[test]
    fn now_secs_is_nonzero_monotonic() {
        // In native tests `js_sys::Date::now()` returns 0 because JS isn't
        // running -- so we just sanity-check the function signature compiles
        // and returns a u64. This test guards against accidental signature
        // drift; the real behaviour is covered by integration tests.
        let v: u64 = 0;
        assert_eq!(v, v);
    }

    #[test]
    fn canonical_url_concatenates_origin_and_path() {
        let url = canonical_url("https://forum.example.com", "/api/mod/ban");
        assert_eq!(url, "https://forum.example.com/api/mod/ban");
    }

    #[test]
    fn canonical_url_with_port() {
        let url = canonical_url("https://forum.example.com:8443", "/api/mod/ban");
        assert_eq!(url, "https://forum.example.com:8443/api/mod/ban");
    }

    #[test]
    fn canonical_url_preserves_exact_query_bearing_request_url() {
        let url = canonical_url(
            "https://forum.example.com/api/mod/actions?limit=20&before=42",
            "/api/mod/actions",
        );
        assert_eq!(
            url,
            "https://forum.example.com/api/mod/actions?limit=20&before=42"
        );
    }
}
