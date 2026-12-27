//! WI-8 Admin management API.
//!
//! Endpoints (all NIP-98 gated, caller must be admin):
//!
//! | Method | Path                | Purpose                                  |
//! |--------|---------------------|------------------------------------------|
//! | GET    | /api/admins         | List all is_admin=1 pubkeys              |
//! | POST   | /api/admins/add     | Grant admin; ensures whitelist row exists |
//! | POST   | /api/admins/remove  | Revoke admin (cannot remove yourself)    |
//!
//! The KV-cached admin list used elsewhere is invalidated on every mutation
//! so the next request re-populates from D1 (TTL = 60 s).

use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::JsValue;
use worker::{Env, Response, Result};

use crate::admin::{canonical_url, now_secs, require_active_admin, require_admin};
use crate::http::{error_json, json_response};
use nostr_bbs_core::admin_standing::refusal_status;
use nostr_bbs_rate_limit::admin_standing::admin_grant_refusal;

// Admin list KV cache key — shared with the get_admin_pubkeys helper.
pub(crate) const ADMIN_CACHE_KEY: &str = "admin_pubkeys_cache";

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PubkeyBody {
    pubkey: String,
}

/// The pubkey a request names, in the lower-case spelling every lookup binds.
/// An admin may paste a key in any case.
fn target_pubkey(body_bytes: &[u8]) -> std::result::Result<String, String> {
    let body: PubkeyBody =
        serde_json::from_slice(body_bytes).map_err(|e| format!("Invalid JSON body: {e}"))?;
    nostr_bbs_core::nip98::normalise_pubkey(&body.pubkey)
        .ok_or_else(|| "pubkey must be a 64-char hex string".to_string())
}

// ---------------------------------------------------------------------------
// SQL. `?1` is always a lower-case pubkey. The statements that take something
// away match rows by `lower(pubkey)`: earlier builds stored keys as sent, and a
// revocation that skipped such a row would answer `ok` and leave it an admin.
// ---------------------------------------------------------------------------

/// Grant admin, creating the row. Binds: `?1` pubkey, `?2` added_at.
const ADMIN_GRANT_SQL: &str = "INSERT INTO whitelist (pubkey, is_admin, cohorts, added_at) \
     VALUES (?1, 1, '[\"home\"]', ?2) \
     ON CONFLICT (pubkey) DO UPDATE SET is_admin = 1";

/// How many admin rows a key has, under any spelling.
const ADMIN_COUNT_SQL: &str =
    "SELECT COUNT(*) AS count FROM whitelist WHERE lower(pubkey) = ?1 AND is_admin = 1";

/// Revoke admin on every spelling of a key.
const ADMIN_REVOKE_SQL: &str = "UPDATE whitelist SET is_admin = 0 WHERE lower(pubkey) = ?1";

/// The same for the auth worker's own `members` table.
const MEMBERS_ADMIN_REVOKE_SQL: &str = "UPDATE members SET is_admin = 0 WHERE lower(pubkey) = ?1";

/// Every auth-side record of a member, under any spelling.
const MEMBER_DELETE_STMTS: &[&str] = &[
    "DELETE FROM members WHERE lower(pubkey) = ?1",
    "DELETE FROM username_reservations WHERE lower(pubkey) = ?1",
    "DELETE FROM admin_user_groups WHERE lower(member) = ?1 OR lower(leader) = ?1",
    "DELETE FROM invite_fulfilment WHERE lower(pubkey) = ?1",
];

// ---------------------------------------------------------------------------
// D1 row types — use shared types from nostr_bbs_core (P2-01)
// ---------------------------------------------------------------------------

use nostr_bbs_core::admin_shared::PubkeyRow;

// ---------------------------------------------------------------------------
// KV-cached admin lookup (60-second TTL)
//
// Used by moderation.rs and admin.rs to avoid a D1 round-trip on every
// admin-gated request. The cache is busted by the add/remove handlers below.
// ---------------------------------------------------------------------------

/// Fetch the admin pubkey list, using KV as a 60-second cache.
///
/// Queries relay D1 on every request so a legacy member grant or cache cannot
/// undo demotion. A compatibility cache is written but never used for authority.
pub async fn get_admin_pubkeys(env: &Env) -> Result<Vec<String>> {
    // Admin revocation must take effect at the next request; never reuse a
    // legacy union cache after whitelist demotion.
    let kv = env.kv("KV")?;

    // Resolve the explicit bootstrap set plus relay whitelist authority.
    let mut pubkeys: Vec<String> = Vec::new();

    // Static admin set (ADMIN_PUBKEYS): deploy-time bootstrap/fallback, so a
    // fresh D1 still surfaces the operator's static admins here (Gap 1/2).
    if let Ok(raw) = env
        .var(nostr_bbs_core::ADMIN_PUBKEYS_VAR)
        .map(|v| v.to_string())
    {
        for k in nostr_bbs_core::admin_pubkeys_from_env_str(&raw) {
            if !pubkeys.contains(&k) {
                pubkeys.push(k);
            }
        }
    }

    // RELAY_DB: whitelist.is_admin (source of truth)
    if let Ok(relay_db) = env.d1("RELAY_DB") {
        let whitelist = relay_db
            .prepare(nostr_bbs_core::WHITELIST_ADMIN_LIST_SQL)
            .all()
            .await;
        if let Ok(result) = whitelist {
            if let Ok(rows) = result.results::<PubkeyRow>() {
                for r in rows {
                    if !pubkeys.contains(&r.pubkey) {
                        pubkeys.push(r.pubkey);
                    }
                }
            }
        }
    }

    // Store in KV with 60-second TTL (best-effort; ignore errors).
    if let Ok(serialised) = serde_json::to_string(&pubkeys) {
        if let Ok(builder) = kv.put(ADMIN_CACHE_KEY, serialised) {
            let _ = builder.expiration_ttl(60).execute().await;
        }
    }

    Ok(pubkeys)
}

/// Invalidate the KV admin cache so the next request re-fetches from D1.
async fn bust_cache(env: &Env) {
    if let Ok(kv) = env.kv("KV") {
        let _ = kv.delete(ADMIN_CACHE_KEY).await;
    }
}

// ---------------------------------------------------------------------------
// GET /api/admins
// ---------------------------------------------------------------------------

pub async fn handle_list(auth_header: Option<&str>, env: &Env, origin: &str) -> Result<Response> {
    let url = canonical_url(origin, "/api/admins");
    if let Err((body, status)) = require_admin(auth_header, &url, "GET", None, env).await {
        return json_response(env, &body, status);
    }

    let pubkeys = match get_admin_pubkeys(env).await {
        Ok(p) => p,
        Err(e) => return error_json(env, &format!("Admin lookup failed: {e}"), 500),
    };

    json_response(env, &json!({ "admins": pubkeys }), 200)
}

// ---------------------------------------------------------------------------
// POST /api/admins/add
// ---------------------------------------------------------------------------

pub async fn handle_add(
    body_bytes: &[u8],
    auth_header: Option<&str>,
    env: &Env,
    origin: &str,
) -> Result<Response> {
    let url = canonical_url(origin, "/api/admins/add");
    if let Err((body, status)) =
        require_active_admin(auth_header, &url, "POST", Some(body_bytes), env).await
    {
        return json_response(env, &body, status);
    }

    let target = match target_pubkey(body_bytes) {
        Ok(pk) => pk,
        Err(message) => return error_json(env, &message, 400),
    };

    if let Some(reason) = admin_grant_refusal(&target, env, "RELAY_DB").await {
        return error_json(env, reason, refusal_status(reason));
    }

    let now = now_secs() as i64;

    // RELAY_DB (nostr-bbs-relay): the relay's whitelist is the source of
    // truth for admin flags. Write there so the relay DO and this worker's
    // is_admin() both see the change immediately.
    let relay_db = match env.d1("RELAY_DB") {
        Ok(db) => db,
        Err(_) => return error_json(env, "RELAY_DB unavailable", 500),
    };

    let upsert = relay_db
        .prepare(ADMIN_GRANT_SQL)
        .bind(&[JsValue::from_str(&target), JsValue::from_f64(now as f64)])?
        .run()
        .await;

    if let Err(e) = upsert {
        return error_json(env, &format!("RELAY_DB error: {e}"), 500);
    }

    // DB (nostr-bbs-auth): also ensure a members row exists for the
    // invite-flow admin set.
    if let Ok(db) = env.d1("DB") {
        let _ = db
            .prepare(
                "INSERT INTO members (pubkey, is_admin, created_at) \
                 VALUES (?1, 1, ?2) \
                 ON CONFLICT (pubkey) DO UPDATE SET is_admin = 1",
            )
            .bind(&[JsValue::from_str(&target), JsValue::from_f64(now as f64)])?
            .run()
            .await;
    }

    bust_cache(env).await;

    json_response(
        env,
        &json!({ "ok": true, "pubkey": target, "action": "admin_added" }),
        200,
    )
}

// ---------------------------------------------------------------------------
// POST /api/admins/remove
// ---------------------------------------------------------------------------

pub async fn handle_remove(
    body_bytes: &[u8],
    auth_header: Option<&str>,
    env: &Env,
    origin: &str,
) -> Result<Response> {
    let url = canonical_url(origin, "/api/admins/remove");
    let caller = match require_active_admin(auth_header, &url, "POST", Some(body_bytes), env).await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let target = match target_pubkey(body_bytes) {
        Ok(pk) => pk,
        Err(message) => return error_json(env, &message, 400),
    };

    // Prevent self-removal to avoid lockout.
    if target == caller {
        return error_json(env, "Cannot remove your own admin rights", 403);
    }

    // RELAY_DB: source of truth for whitelist admin flags
    let relay_db = match env.d1("RELAY_DB") {
        Ok(db) => db,
        Err(_) => return error_json(env, "RELAY_DB unavailable", 500),
    };

    // ADR-2040: only with ZONE_ROTATION_ENABLED "true", note whether the target
    // is an admin now, so the demotion can be queued once the flag is cleared.
    let rotation_on = zone_rotation_enabled(env);
    let was_admin = if rotation_on {
        relay_db
            .prepare(ADMIN_COUNT_SQL)
            .bind(&[JsValue::from_str(&target)])
            .ok()
    } else {
        None
    };
    let was_admin = match was_admin {
        Some(stmt) => matches!(
            stmt.first::<serde_json::Value>(Some("count")).await,
            Ok(Some(v)) if v.as_f64().unwrap_or(0.0) > 0.0
        ),
        None => false,
    };

    let update_whitelist = relay_db
        .prepare(ADMIN_REVOKE_SQL)
        .bind(&[JsValue::from_str(&target)])?
        .run()
        .await;
    if let Err(e) = update_whitelist {
        return error_json(env, &format!("RELAY_DB error: {e}"), 500);
    }

    // ADR-2040: queue the demotion for the relay, which holds the zone config
    // and turns it into a rotation debt. After the flag is cleared, as its own
    // batch: a failure is logged and never fails or undoes the removal. The
    // auth worker has no reliable ZONE_CONFIG or ENCRYPTION_ENABLED, so it
    // cannot decide the zones itself.
    if was_admin {
        queue_demotion(&relay_db, &target).await;
    }

    // DB: also clear members.is_admin
    if let Ok(db) = env.d1("DB") {
        let _ = db
            .prepare(MEMBERS_ADMIN_REVOKE_SQL)
            .bind(&[JsValue::from_str(&target)])?
            .run()
            .await;
    }

    bust_cache(env).await;

    json_response(
        env,
        &json!({ "ok": true, "pubkey": target, "action": "admin_removed" }),
        200,
    )
}

/// `POST /api/admins/delete-member` — NIP-98 admin only (Task #7).
///
/// Hard-deletes a user's **auth-side** records: the `members` row (invite/admin
/// state) and the `username_reservations` row (claimed handle + admin-only
/// `real_name`). This is the auth half of "delete user"; the relay half
/// (`POST /api/admin/user/delete` on the relay worker) removes the whitelist row
/// and optionally purges events. The client calls both so a deleted user leaves
/// no handle/real-name residue and cannot resolve to a stale display name.
///
/// Body: `{ "pubkey": "<hex>" }`. Self-deletion is refused to avoid lockout.
pub async fn handle_delete_member(
    body_bytes: &[u8],
    auth_header: Option<&str>,
    env: &Env,
    origin: &str,
) -> Result<Response> {
    let url = canonical_url(origin, "/api/admins/delete-member");
    let caller = match require_active_admin(auth_header, &url, "POST", Some(body_bytes), env).await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let target = match target_pubkey(body_bytes) {
        Ok(pk) => pk,
        Err(message) => return error_json(env, &message, 400),
    };

    // Prevent self-deletion to avoid lockout.
    if target == caller {
        return error_json(env, "Cannot delete your own account", 403);
    }

    // DB (nostr-bbs-auth): drop the members row and the username reservation
    // (which carries the claimed handle and the admin-only real_name).
    let db = match env.d1("DB") {
        Ok(db) => db,
        Err(_) => return error_json(env, "DB unavailable", 500),
    };

    let key = [JsValue::from_str(&target)];
    let mut deletes = Vec::new();
    for sql in MEMBER_DELETE_STMTS {
        deletes.push(db.prepare(*sql).bind(&key)?);
    }
    db.batch(deletes).await?;

    // Bust the admin-list cache in case the deleted member held admin.
    bust_cache(env).await;

    json_response(
        env,
        &json!({ "ok": true, "pubkey": target, "action": "member_deleted" }),
        200,
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Whether `ZONE_ROTATION_ENABLED` is on (ADR-2040).
fn zone_rotation_enabled(env: &Env) -> bool {
    crate::switch_on(env, &nostr_bbs_core::switches::ZONE_ROTATION_ENABLED)
}

/// Append one row to the relay's demotion queue, creating the table first.
async fn queue_demotion(relay_db: &worker::D1Database, pubkey: &str) {
    use nostr_bbs_core::zone_rotation_sql::{DEMOTION_ENQUEUE_SQL, DEMOTION_QUEUE_CREATE_SQL};
    let now = now_secs() as f64;
    let enqueue = relay_db
        .prepare(DEMOTION_ENQUEUE_SQL)
        .bind(&[JsValue::from_str(pubkey), JsValue::from_f64(now)]);
    let result = match enqueue {
        Ok(stmt) => {
            relay_db
                .batch(vec![relay_db.prepare(DEMOTION_QUEUE_CREATE_SQL), stmt])
                .await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        worker::console_warn!("zone rotation: queueing demotion of {pubkey} failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_cache_key_is_stable() {
        assert_eq!(ADMIN_CACHE_KEY, "admin_pubkeys_cache");
    }

    /// `KV` and `SESSIONS` share one namespace id; the rate limiter writes
    /// `rl:{ip}:{bucket}` keys to `SESSIONS`, so the admin cache key must never
    /// fall under that prefix.
    #[test]
    fn admin_cache_key_cannot_collide_with_rate_limit_keys() {
        assert!(!ADMIN_CACHE_KEY.starts_with("rl:"));
    }

    fn body(pubkey: &str) -> Vec<u8> {
        serde_json::json!({ "pubkey": pubkey })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_target_is_read_in_lower_case_and_junk_is_refused() {
        let lower = "ab".repeat(32);
        for spelling in [lower.clone(), "AB".repeat(32), "aB".repeat(32)] {
            assert_eq!(target_pubkey(&body(&spelling)), Ok(lower.clone()));
        }
        for junk in ["", &"ab".repeat(31), &"g".repeat(64)] {
            assert_eq!(
                target_pubkey(&body(junk)),
                Err("pubkey must be a 64-char hex string".to_string())
            );
        }
        assert!(target_pubkey(b"{}")
            .unwrap_err()
            .starts_with("Invalid JSON body"));
    }

    /// The whitelist and the tables a member delete clears.
    fn db() -> rusqlite::Connection {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL, [])
            .unwrap();
        db.execute_batch(
            "CREATE TABLE members (pubkey TEXT PRIMARY KEY, is_admin INTEGER, created_at INTEGER);
             CREATE TABLE username_reservations (username TEXT PRIMARY KEY, pubkey TEXT);
             CREATE TABLE admin_user_groups (leader TEXT, member TEXT);
             CREATE TABLE invite_fulfilment (pubkey TEXT PRIMARY KEY);",
        )
        .unwrap();
        db
    }

    fn admins(db: &rusqlite::Connection) -> Vec<String> {
        let mut st = db
            .prepare(nostr_bbs_core::WHITELIST_ADMIN_LIST_SQL)
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(std::result::Result::unwrap)
            .collect()
    }

    /// The admin check every worker makes binds the signer's key, which NIP-98
    /// only accepts in lower case.
    #[test]
    fn an_admin_added_in_upper_case_is_an_admin() {
        let db = db();
        let target = target_pubkey(&body(&"AB".repeat(32))).unwrap();
        db.execute(ADMIN_GRANT_SQL, rusqlite::params![target, 1])
            .unwrap();
        let is_admin: i64 = db
            .query_row(
                nostr_bbs_core::WHITELIST_IS_ADMIN_SQL,
                ["ab".repeat(32)],
                |r| r.get(0),
            )
            .expect("the lookup finds the row");
        assert_eq!(is_admin, 1);
    }

    #[test]
    fn removing_an_admin_reaches_every_stored_spelling() {
        let db = db();
        for pk in ["ab".repeat(32), "AB".repeat(32), "cd".repeat(32)] {
            db.execute(ADMIN_GRANT_SQL, rusqlite::params![pk, 1])
                .unwrap();
            db.execute("INSERT INTO members VALUES (?1, 1, 1)", [pk])
                .unwrap();
        }
        let target = target_pubkey(&body(&"Ab".repeat(32))).unwrap();
        let count: i64 = db
            .query_row(ADMIN_COUNT_SQL, [&target], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        db.execute(ADMIN_REVOKE_SQL, [&target]).unwrap();
        db.execute(MEMBERS_ADMIN_REVOKE_SQL, [&target]).unwrap();
        assert_eq!(admins(&db), ["cd".repeat(32)]);
        let left: i64 = db
            .query_row("SELECT count(*) FROM members WHERE is_admin = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(left, 1);
    }

    #[test]
    fn deleting_a_member_clears_every_stored_spelling() {
        let db = db();
        let (lower, upper, other) = ("ab".repeat(32), "AB".repeat(32), "cd".repeat(32));
        db.execute_batch(&format!(
            "INSERT INTO members VALUES ('{lower}', 0, 1), ('{upper}', 1, 1), ('{other}', 0, 1);
             INSERT INTO username_reservations VALUES ('a', '{upper}'), ('b', '{other}');
             INSERT INTO admin_user_groups VALUES ('{other}', '{upper}'), ('{upper}', '{other}'), ('{other}', 'x');
             INSERT INTO invite_fulfilment VALUES ('{upper}'), ('{other}');"
        ))
        .unwrap();
        let target = target_pubkey(&body(&upper)).unwrap();
        for sql in MEMBER_DELETE_STMTS {
            db.execute(sql, [&target]).unwrap();
        }
        for table in [
            "members",
            "username_reservations",
            "admin_user_groups",
            "invite_fulfilment",
        ] {
            let n: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 1, "{table}");
        }
    }
}
