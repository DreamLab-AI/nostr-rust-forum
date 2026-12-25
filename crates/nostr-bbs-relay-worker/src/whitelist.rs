//! Whitelist management HTTP handlers.
//!
//! Provides public and admin-only endpoints for checking, listing, adding, and
//! updating whitelist entries in the D1 `whitelist` table.

use nostr_bbs_core::d1_helpers::{js_f64, js_str};
use nostr_bbs_core::nip98::Nip98Error;
use nostr_bbs_core::whitelist_sql::{WHITELIST_GRANT_COHORTS_SQL, WHITELIST_REVOKE_COHORTS_SQL};
use serde::Deserialize;
use serde_json::json;

use worker::{Env, Request, Response, Result};

use crate::audit;
use crate::auth;
use crate::cors::json_response;
use crate::zone_rotation::{self as rotation, ReadScope};

// ---------------------------------------------------------------------------
// D1 row types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CohortRow {
    cohorts: String,
    is_admin: Option<i32>,
    suspended_until: Option<f64>,
}

impl CohortRow {
    /// As `trust::check_suspension` reads it for the events of this key.
    fn is_suspended(&self, now: u64) -> bool {
        self.suspended_until.is_some_and(|until| until as u64 > now)
    }
}

#[derive(Deserialize)]
struct WhitelistRow {
    pubkey: String,
    cohorts: String,
    added_at: f64,
    added_by: Option<String>,
    display_name: Option<String>,
    is_admin: Option<i32>,
    trust_level: Option<f64>,
    suspended_until: Option<f64>,
    silenced: Option<f64>,
}

/// A 64-character hex pubkey in lower case, as every whitelist writer stores
/// it (ADR-2014 phase 1), or `None` for anything else.
fn normalise_pubkey(pk: Option<&str>) -> Option<String> {
    pk.and_then(nostr_bbs_core::nip98::normalise_pubkey)
}

#[derive(Deserialize)]
struct CountRow {
    count: f64,
}

// ---------------------------------------------------------------------------
// Request body types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct WhitelistAddBody {
    pubkey: Option<String>,
    cohorts: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct WhitelistUpdateCohortsBody {
    pubkey: Option<String>,
    /// Cohorts to grant (merged into the member's set).
    add: Option<Vec<String>>,
    /// Cohorts to revoke by name.
    remove: Option<Vec<String>>,
    /// Pre-ADR-2014 field. Read as a grant, never as the replacement set, so a
    /// client built before the delta contract cannot wipe a member's cohorts.
    cohorts: Option<Vec<String>>,
}

/// A validated cohort delta for one member: what to grant and what to revoke.
#[derive(Debug, PartialEq, Eq)]
struct CohortChange {
    add: Vec<String>,
    remove: Vec<String>,
}

/// Turn an update-cohorts body into a delta.
///
/// `add` and the legacy `cohorts` are both grants and are unioned. At least one
/// cohort must be named, and a cohort may not be both granted and revoked in
/// one request: the intent is ambiguous, so it is refused rather than guessed.
fn cohort_change(
    add: Option<Vec<String>>,
    remove: Option<Vec<String>>,
    legacy_cohorts: Option<Vec<String>>,
) -> std::result::Result<CohortChange, &'static str> {
    let mut grant: Vec<String> = Vec::new();
    for c in add.into_iter().chain(legacy_cohorts).flatten() {
        if !grant.contains(&c) {
            grant.push(c);
        }
    }
    let mut revoke: Vec<String> = Vec::new();
    for c in remove.into_iter().flatten() {
        if !revoke.contains(&c) {
            revoke.push(c);
        }
    }
    if grant.is_empty() && revoke.is_empty() {
        return Err("Name at least one cohort in `add` or `remove`");
    }
    if grant.iter().any(|c| revoke.contains(c)) {
        return Err("A cohort cannot be in both `add` and `remove`");
    }
    Ok(CohortChange {
        add: grant,
        remove: revoke,
    })
}

#[derive(Deserialize)]
struct SetAdminBody {
    pubkey: Option<String>,
    is_admin: Option<bool>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /api/check-whitelist?pubkey=<hex>`
///
/// Returns the whitelist status for a given pubkey, including admin status and
/// cohort memberships. Public endpoint used by the community forum client.
///
/// Anybody may ask, and is told of the whitelist row. That a key is an admin by
/// `ADMIN_PUBKEYS` alone is told only to an asker who signs the question (NIP-98)
/// and is that key, a member who is not suspended or a listed admin: a stranger
/// could otherwise find the operators' keys by trying. See [`check_whitelist_body`].
pub async fn handle_check_whitelist(req: &Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let pubkey = url
        .query_pairs()
        .find(|(k, _)| k == "pubkey")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();

    if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return json_response(env, &json!({ "error": "Invalid pubkey format" }), 400);
    }

    let asker = match req.headers().get("Authorization")? {
        None => None,
        Some(auth) => {
            match auth::verify_nip98_replay(&auth, url.as_str(), "GET", None, env).await {
                Ok(token) => Some(token.pubkey),
                Err(e @ Nip98Error::ReplayBackend(_)) => {
                    return Err(worker::Error::RustError(e.to_string()))
                }
                // Whoever is asked about: a refusal must not tell either.
                Err(_) => {
                    return json_response(env, &json!({ "error": "Invalid NIP-98 token" }), 401)
                }
            }
        }
    };
    let asker_row = match &asker {
        Some(asker) => unexpired_row(asker, env).await,
        None => Ok(None),
    };
    let listed = listed_as_told(
        asker.as_deref(),
        &pubkey,
        asker_row,
        auth::js_now_secs(),
        |key| auth::is_listed_admin(key, env),
    )?;
    // True when the pubkey is a config-declared gift-wrap recipient
    // (`INGRESS_RECIPIENTS`). Independent of `isWhitelisted`: it grants
    // no access, it only says wraps addressed to this key are admitted.
    let ingress = nostr_bbs_config::ingress::is_ingress_recipient(
        &crate::ingress::ingress_from_env(env),
        &pubkey,
    );
    let mut body = check_whitelist_body(unexpired_row(&pubkey, env).await, listed, ingress)?;
    body["verifiedAt"] = json!(js_sys::Date::now() as u64);
    json_response(env, &body, 200)
}

/// The whitelist row of `pubkey`, unless it has expired.
async fn unexpired_row(pubkey: &str, env: &Env) -> Result<Option<CohortRow>> {
    env.d1("DB")?
        .prepare("SELECT cohorts, is_admin, suspended_until FROM whitelist WHERE pubkey = ?1 AND (expires_at IS NULL OR expires_at > ?2)")
        .bind(&[js_str(pubkey), js_f64(auth::js_now_secs() as f64)])?
        .first::<CohortRow>(None)
        .await
}

/// Whether `asked` is an admin by `ADMIN_PUBKEYS`, as far as `asker`, who signed
/// the question, may hear: the key itself, a listed admin, or a member
/// (`asker_row`, unexpired) who is not suspended at `now`. `listed` says whether
/// `ADMIN_PUBKEYS` names a key. `Err` when the row could not be read, which is no
/// "no".
fn listed_as_told(
    asker: Option<&str>,
    asked: &str,
    asker_row: Result<Option<CohortRow>>,
    now: u64,
    listed: impl Fn(&str) -> bool,
) -> Result<bool> {
    let Some(asker) = asker else {
        return Ok(false);
    };
    let may_hear = asker.eq_ignore_ascii_case(asked)
        || listed(asker)
        || asker_row?.is_some_and(|row| !row.is_suspended(now));
    Ok(may_hear && listed(asked))
}

/// What `GET /api/check-whitelist` says of a key. `entry` is the lookup of its
/// unexpired whitelist row, `listed` whether `ADMIN_PUBKEYS` names it, as far as
/// the asker may hear. A failed lookup is an error, never "not an admin".
///
/// An admin reads every zone, so `access` is all true for one. `isWhitelisted` is
/// the row alone: the relay takes no event from a key without one, nor a gift wrap
/// addressed to it, an admin by `ADMIN_PUBKEYS` included.
fn check_whitelist_body(
    entry: Result<Option<CohortRow>>,
    listed: bool,
    ingress: bool,
) -> Result<serde_json::Value> {
    let entry = entry?;
    let is_admin = auth::is_admin_by(listed, entry.as_ref().and_then(|row| row.is_admin));
    let cohorts: Vec<String> = entry
        .as_ref()
        .and_then(|row| serde_json::from_str(&row.cohorts).ok())
        .unwrap_or_default();

    // Compute 3-boolean access flags from cohort values.
    let has_home = is_admin
        || cohorts
            .iter()
            .any(|c| matches!(c.as_str(), "home" | "lobby" | "approved" | "cross-access"));
    let has_members = is_admin
        || cohorts.iter().any(|c| {
            matches!(
                c.as_str(),
                "members"
                    | "business"
                    | "business-only"
                    | "trainers"
                    | "trainees"
                    | "ai-agents"
                    | "agent"
                    | "cross-access"
            )
        });
    let has_private = is_admin
        || cohorts.iter().any(|c| {
            matches!(
                c.as_str(),
                "private" | "private-only" | "private-business" | "cross-access"
            )
        });

    Ok(json!({
        "isWhitelisted": entry.is_some(),
        "isAdmin": is_admin,
        "cohorts": cohorts,
        "access": {
            "home": has_home,
            "members": has_members,
            "private": has_private,
        },
        "ingressRecipient": ingress,
        "source": "relay",
    }))
}

// The kind-0 ingest path maintains profiles by primary key. Looking up the
// latest event separately for every member scans the kind/time index repeatedly.
const COUNT_MEMBERS: &str = "SELECT COUNT(*) AS count FROM whitelist w
    WHERE (w.expires_at IS NULL OR w.expires_at > ?1)
    AND (?2 IS NULL OR w.cohorts LIKE ?2 ESCAPE '\\')";
const LIST_MEMBERS: &str = "SELECT w.pubkey, w.cohorts, w.added_at, w.added_by, w.is_admin,
    w.trust_level, w.suspended_until, w.silenced,
    COALESCE(NULLIF(p.display_name, ''), p.name) AS display_name
    FROM whitelist w LEFT JOIN profiles p ON p.pubkey = w.pubkey
    WHERE (w.expires_at IS NULL OR w.expires_at > ?1)
    AND (?2 IS NULL OR w.cohorts LIKE ?2 ESCAPE '\\')
    ORDER BY w.added_at DESC, w.pubkey ASC LIMIT ?3 OFFSET ?4";

fn cohort_pattern(cohort: &str) -> String {
    let quoted = serde_json::Value::String(cohort.into()).to_string();
    let escaped = quoted
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// `GET /api/whitelist/list?limit=&offset=&cohort=`
///
/// Read the total and page from the same database snapshot.
pub async fn handle_whitelist_list(req: &Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    if let Err((body, status)) =
        auth::require_nip98_admin(auth_header.as_deref(), &request_url, "GET", None, env).await
    {
        return json_response(env, &body, status);
    }

    let url = req.url()?;
    let params: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let limit: u32 = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        .min(100);
    let offset: u32 = params
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let cohort = params.get("cohort").map(|c| cohort_pattern(c));
    let db = env.d1("DB")?;
    let args = [
        js_f64(auth::js_now_secs() as f64),
        cohort
            .as_deref()
            .map(js_str)
            .unwrap_or(wasm_bindgen::JsValue::NULL),
        js_f64(limit as f64),
        js_f64(offset as f64),
    ];
    let read = || async {
        db.batch(vec![
            db.prepare(COUNT_MEMBERS).bind(&args[..2])?,
            db.prepare(LIST_MEMBERS).bind(&args)?,
        ])
        .await
    };
    // Retry only the read, after verifying the one-use signature.
    let mut result = read().await;
    if result.is_err() {
        worker::Delay::from(std::time::Duration::from_millis(150)).await;
        result = read().await;
    }
    let batch = match result {
        Ok(batch) => batch,
        Err(e) => {
            worker::console_error!("whitelist list failed after retry (offset {offset}): {e}");
            return json_response(
                env,
                &json!({"error":"Whitelist temporarily unavailable"}),
                503,
            );
        }
    };
    let [count, page] = batch.as_slice() else {
        return Err(worker::Error::RustError(
            "Incomplete whitelist batch".into(),
        ));
    };
    let total = count
        .results::<CountRow>()?
        .first()
        .ok_or_else(|| worker::Error::RustError("Missing whitelist count".into()))?
        .count as u64;
    let rows = page.results::<WhitelistRow>()?;
    let users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let cohorts: Vec<String> = serde_json::from_str(&row.cohorts).unwrap_or_default();

            json!({
                "pubkey": row.pubkey,
                "cohorts": cohorts,
                "addedAt": row.added_at as u64,
                "addedBy": row.added_by,
                "displayName": row.display_name,
                "isAdmin": row.is_admin.unwrap_or(0) == 1,
                "trustLevel": row.trust_level.unwrap_or(0.0) as u8,
                "suspendedUntil": row.suspended_until.map(|t| t as u64),
                "silenced": row.silenced.unwrap_or(0.0) != 0.0,
            })
        })
        .collect();

    json_response(
        env,
        &json!({ "users": users, "total": total, "limit": limit, "offset": offset }),
        200,
    )
}

/// `POST /api/whitelist/add` (NIP-98 admin only)
///
/// Adds a pubkey to the whitelist, or grants cohorts to one already on it.
/// Request body: `{ "pubkey": "<hex>", "cohorts": ["approved"] }`
///
/// The cohorts are **merged** into the member's existing set (ADR-2014 D2):
/// approving a member into one zone never revokes another. To remove a cohort
/// use `/api/whitelist/update-cohorts` with `remove`.
pub async fn handle_whitelist_add(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    let body_bytes = req.bytes().await?;

    let admin_pubkey = match auth::require_nip98_admin(
        auth_header.as_deref(),
        &request_url,
        "POST",
        Some(&body_bytes),
        env,
    )
    .await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let body: WhitelistAddBody =
        serde_json::from_slice(&body_bytes).map_err(|e| worker::Error::RustError(e.to_string()))?;

    let pubkey = match normalise_pubkey(body.pubkey.as_deref()) {
        Some(pk) => pk,
        None => return json_response(env, &json!({ "error": "Invalid or missing pubkey" }), 400),
    };

    let cohorts = body.cohorts.unwrap_or_else(|| vec!["home".to_string()]);
    let cohorts_json =
        serde_json::to_string(&cohorts).map_err(|e| worker::Error::RustError(e.to_string()))?;
    let now = auth::js_now_secs();

    let db = env.d1("DB")?;
    db.prepare(WHITELIST_GRANT_COHORTS_SQL)
        .bind(&[
            js_str(&pubkey),
            js_str(&cohorts_json),
            js_f64(now as f64),
            js_str(&admin_pubkey),
        ])?
        .run()
        .await?;

    // Audit trail: `new_value` is the cohorts granted, not the resulting set.
    let _ = audit::log_admin_action(
        env,
        &admin_pubkey,
        "whitelist_add",
        Some(&pubkey),
        None,
        None,
        Some(&cohorts_json),
        None,
    )
    .await;

    // ADR-2040: a re-granted pubkey leaves the removed list of the zones this
    // grant reaches. After the grant, as its own write; flag-gated.
    if rotation::enabled(env) {
        let granted = ReadScope {
            cohorts: cohorts.clone(),
            is_admin: false,
        };
        rotation::forget_removed(env, &pubkey, &granted).await;
    }

    json_response(env, &json!({ "success": true }), 200)
}

/// `POST /api/whitelist/set-admin` (NIP-98 admin only)
///
/// Promotes or demotes an admin. Request body:
/// `{ "pubkey": "<hex>", "is_admin": true }`
///
/// Safety: prevents demoting yourself if you're the last admin.
pub async fn handle_set_admin(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    let body_bytes = req.bytes().await?;

    let admin_pubkey = match auth::require_nip98_admin(
        auth_header.as_deref(),
        &request_url,
        "POST",
        Some(&body_bytes),
        env,
    )
    .await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let body: SetAdminBody =
        serde_json::from_slice(&body_bytes).map_err(|e| worker::Error::RustError(e.to_string()))?;

    let target_pubkey = match normalise_pubkey(body.pubkey.as_deref()) {
        Some(pk) => pk,
        None => return json_response(env, &json!({ "error": "Invalid or missing pubkey" }), 400),
    };

    let new_admin_status = body.is_admin.unwrap_or(false);
    let db = env.d1("DB")?;

    // Safety: prevent demoting yourself if you're the last admin
    if !new_admin_status && target_pubkey == admin_pubkey {
        let count_stmt = db.prepare("SELECT COUNT(*) as count FROM whitelist WHERE is_admin = 1");
        if let Ok(Some(row)) = count_stmt.first::<CountRow>(None).await {
            if (row.count as u64) <= 1 {
                return json_response(
                    env,
                    &json!({ "error": "Cannot remove the last admin" }),
                    400,
                );
            }
        }
    }

    // ADR-2040: what the target could read before the flag changes. Read only
    // with the feature on; a failed read skips the debt write, never the change.
    let rotation_on = rotation::enabled(env);
    let rotation_before = if rotation_on {
        match rotation::read_scope(&db, &target_pubkey).await {
            Ok(scope) => scope,
            Err(e) => {
                worker::console_warn!("zone rotation: reading {target_pubkey} failed: {e}");
                None
            }
        }
    } else {
        None
    };

    let admin_val = if new_admin_status { 1i32 } else { 0i32 };
    db.prepare("UPDATE whitelist SET is_admin = ?1 WHERE pubkey = ?2")
        .bind(&[js_f64(admin_val as f64), js_str(&target_pubkey)])?
        .run()
        .await?;

    // Audit trail
    let action = if new_admin_status {
        "admin_grant"
    } else {
        "admin_revoke"
    };
    let _ = audit::log_admin_action(
        env,
        &admin_pubkey,
        action,
        Some(&target_pubkey),
        None,
        Some(if new_admin_status { "0" } else { "1" }),
        Some(if new_admin_status { "1" } else { "0" }),
        None,
    )
    .await;

    if rotation_on {
        if new_admin_status {
            // Promoted: they read every encrypted zone again.
            let granted = ReadScope {
                cohorts: Vec::new(),
                is_admin: true,
            };
            rotation::forget_removed(env, &target_pubkey, &granted).await;
        } else if let Some(before) = rotation_before.filter(|b| b.is_admin) {
            let after = ReadScope {
                cohorts: before.cohorts.clone(),
                is_admin: false,
            };
            rotation::record_departure(
                env,
                &target_pubkey,
                &before,
                &after,
                rotation::REASON_ADMIN_REVOKED,
            )
            .await;
        }
    }

    json_response(env, &json!({ "success": true }), 200)
}

/// `GET /api/setup-status`
///
/// Public endpoint that returns whether the system needs initial admin setup.
/// Returns `{ "needsSetup": true }` when the whitelist has no admin users.
pub async fn handle_setup_status(_req: &Request, env: &Env) -> Result<Response> {
    let db = env.d1("DB")?;
    let stmt = db.prepare("SELECT COUNT(*) as count FROM whitelist WHERE is_admin = 1");
    let admin_count = match stmt.first::<CountRow>(None).await {
        Ok(Some(row)) => row.count as u64,
        _ => 0,
    };

    json_response(
        env,
        &json!({
            "needsSetup": admin_count == 0,
        }),
        200,
    )
}

/// `POST /api/admin/reset-db` (NIP-98 admin only)
///
/// Clears both the `whitelist` and `events` tables for a fresh start.
/// After reset the first user to register will become admin.
pub async fn handle_reset_db(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    let body_bytes = req.bytes().await?;

    let _admin_pubkey = match auth::require_nip98_admin(
        auth_header.as_deref(),
        &request_url,
        "POST",
        Some(&body_bytes),
        env,
    )
    .await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let db = env.d1("DB")?;
    // A reset is a deliberate operator act and is not blocked,
    // but it says what it removes of the governance evidence. The governance
    // tables are not reset: decision rows keep their signed events, and the
    // envelope repair restores those envelopes on the next cron ticks.
    #[derive(serde::Deserialize)]
    struct N {
        n: f64,
    }
    let count = |sql: &'static str| {
        let db = &db;
        async move {
            db.prepare(sql)
                .first::<N>(None)
                .await
                .ok()
                .flatten()
                .map(|r| r.n as u64)
        }
    };
    let governance_envelopes_removed = count(crate::governance_evidence::COUNT_EVIDENCE_SQL).await;
    let decision_envelopes_restorable =
        count(crate::governance_evidence::COUNT_RESTORABLE_DECISIONS_SQL).await;
    let _ = db.prepare("DELETE FROM events").run().await;
    let _ = db.prepare("DELETE FROM whitelist").run().await;
    // A reset is a clean slate: earlier NIP-09 tombstones go with the events.
    let _ = db.prepare("DELETE FROM deleted_events").run().await;
    let _ = db.prepare("DELETE FROM deleted_addresses").run().await;

    // ADR-2040: every encrypted zone owes a rotation, and claims are cleared.
    if rotation::enabled(env) {
        rotation::owe_all_encrypted(env).await;
    }

    json_response(
        env,
        &json!({
            "success": true,
            "message": "Database reset. First user to register will become admin. \
                        Governance cases and decisions are kept; decision envelopes are \
                        restored from their rows by the envelope repair.",
            "governance_envelopes_removed": governance_envelopes_removed,
            "decision_envelopes_restorable": decision_envelopes_restorable,
        }),
        200,
    )
}

/// `POST /api/whitelist/update-cohorts` (NIP-98 admin only)
///
/// Grants and revokes named cohorts for one member. Request body:
/// `{ "pubkey": "<hex>", "add": ["zone2"], "remove": ["zone3"] }`
///
/// Cohorts in `add` are merged into the member's set and those in `remove` are
/// revoked; any other cohort the member holds is untouched, so an editor working
/// from a stale list cannot undo a grant made since it loaded (ADR-2014 D2). A
/// grant to a pubkey with no row creates one, as before; a revoke alone never
/// does. Both statements run in one D1 batch.
///
/// The pre-ADR-2014 body `{ "pubkey", "cohorts": [...] }` is still accepted, but
/// `cohorts` is read as a grant, not as the replacement set.
pub async fn handle_whitelist_update_cohorts(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    let body_bytes = req.bytes().await?;

    let admin_pubkey = match auth::require_nip98_admin(
        auth_header.as_deref(),
        &request_url,
        "POST",
        Some(&body_bytes),
        env,
    )
    .await
    {
        Ok(pk) => pk,
        Err((body, status)) => return json_response(env, &body, status),
    };

    let body: WhitelistUpdateCohortsBody =
        serde_json::from_slice(&body_bytes).map_err(|e| worker::Error::RustError(e.to_string()))?;

    let pubkey = match normalise_pubkey(body.pubkey.as_deref()) {
        Some(pk) => pk,
        None => {
            return json_response(
                env,
                &json!({ "error": "Missing or invalid pubkey (64 hex chars required)" }),
                400,
            )
        }
    };
    let change = match cohort_change(body.add, body.remove, body.cohorts) {
        Ok(c) => c,
        Err(msg) => return json_response(env, &json!({ "error": msg }), 400),
    };

    let add_json =
        serde_json::to_string(&change.add).map_err(|e| worker::Error::RustError(e.to_string()))?;
    let remove_json = serde_json::to_string(&change.remove)
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
    let now = auth::js_now_secs();

    let db = env.d1("DB")?;
    let mut stmts = Vec::with_capacity(2);
    if !change.add.is_empty() {
        stmts.push(db.prepare(WHITELIST_GRANT_COHORTS_SQL).bind(&[
            js_str(&pubkey),
            js_str(&add_json),
            js_f64(now as f64),
            js_str(&admin_pubkey),
        ])?);
    }
    if !change.remove.is_empty() {
        stmts.push(
            db.prepare(WHITELIST_REVOKE_COHORTS_SQL)
                .bind(&[js_str(&pubkey), js_str(&remove_json)])?,
        );
    }
    // ADR-2040: the member's scope before the revoke, read only when the
    // feature is on.
    let rotation_on = rotation::enabled(env);
    let rotation_before = if rotation_on && !change.remove.is_empty() {
        match rotation::read_scope(&db, &pubkey).await {
            Ok(scope) => scope,
            Err(e) => {
                worker::console_warn!("zone rotation: reading {pubkey} failed: {e}");
                None
            }
        }
    } else {
        None
    };
    db.batch(stmts).await?;

    // Audit trail: the delta, which is what the admin asked for.
    let delta = json!({ "add": change.add, "remove": change.remove }).to_string();
    let _ = audit::log_admin_action(
        env,
        &admin_pubkey,
        "cohort_update",
        Some(&pubkey),
        None,
        None,
        Some(&delta),
        None,
    )
    .await;

    if rotation_on {
        if let Some(before) = rotation_before {
            let mut cohorts: Vec<String> = before
                .cohorts
                .iter()
                .filter(|c| !change.remove.contains(c))
                .cloned()
                .collect();
            for c in &change.add {
                if !cohorts.contains(c) {
                    cohorts.push(c.clone());
                }
            }
            let after = ReadScope {
                cohorts,
                is_admin: before.is_admin,
            };
            rotation::record_departure(
                env,
                &pubkey,
                &before,
                &after,
                rotation::REASON_COHORT_REVOKED,
            )
            .await;
        }
        if !change.add.is_empty() {
            let granted = ReadScope {
                cohorts: change.add.clone(),
                is_admin: false,
            };
            rotation::forget_removed(env, &pubkey, &granted).await;
        }
    }

    json_response(env, &json!({ "success": true }), 200)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(cohorts: &str, is_admin: i32) -> Result<Option<CohortRow>> {
        Ok(Some(CohortRow {
            cohorts: cohorts.into(),
            is_admin: Some(is_admin),
            suspended_until: None,
        }))
    }

    fn suspended(until: f64, is_admin: i32) -> Result<Option<CohortRow>> {
        Ok(Some(CohortRow {
            suspended_until: Some(until),
            ..row("[]", is_admin).unwrap().unwrap()
        }))
    }

    /// An admin by the static list alone is reported as one, with an admin's
    /// reading, and not as a key the relay takes events from.
    #[test]
    fn a_static_admin_is_reported_as_an_admin_and_not_as_whitelisted() {
        let body = check_whitelist_body(Ok(None), true, false).unwrap();
        assert_eq!(body["isAdmin"], true);
        assert_eq!(body["isWhitelisted"], false);
        assert_eq!(body["cohorts"], json!([]));
        assert_eq!(
            body["access"],
            json!({"home": true, "members": true, "private": true})
        );
    }

    #[test]
    fn a_key_that_is_not_listed_is_reported_by_its_row_alone() {
        // Nobody, or an admin whose row has expired: the lookup finds no row.
        let stranger = check_whitelist_body(Ok(None), false, false).unwrap();
        assert_eq!(stranger["isAdmin"], false);
        assert_eq!(stranger["isWhitelisted"], false);
        let none = json!({"home": false, "members": false, "private": false});
        assert_eq!(stranger["access"], none);

        let member = check_whitelist_body(row(r#"["home"]"#, 0), false, true).unwrap();
        assert_eq!(member["isAdmin"], false);
        assert_eq!(member["isWhitelisted"], true);
        assert_eq!(member["ingressRecipient"], true);
        assert_eq!(
            member["access"],
            json!({"home": true, "members": false, "private": false})
        );
        let admin = check_whitelist_body(row("[]", 1), false, false).unwrap();
        assert_eq!(admin["isAdmin"], true);
    }

    #[test]
    fn a_failed_lookup_is_an_error_and_not_a_no() {
        let failed = || Err(worker::Error::RustError("D1 is away".into()));
        assert!(check_whitelist_body(failed(), false, false).is_err());
        assert!(check_whitelist_body(failed(), true, false).is_err());
        assert!(listed_as_told(Some("aa"), "bb", failed(), 100, |_| false).is_err());
    }

    /// Who hears of an admin by `ADMIN_PUBKEYS`: nobody who has not signed, and no
    /// stranger who has.
    #[test]
    fn only_the_key_itself_a_member_and_an_admin_hear_of_a_listed_admin() {
        // `ADMIN_PUBKEYS` names aa and cc. The key asked about is listed, which must
        // not pass for the asker's being so.
        let listed = |key: &str| ["aa", "cc"].contains(&key.to_ascii_lowercase().as_str());
        let hears = |asker, row| listed_as_told(asker, "Aa", row, 100, listed).unwrap();
        assert!(!hears(None, Ok(None)));
        assert!(!hears(Some("bb"), Ok(None)));
        assert!(hears(Some("aa"), Ok(None)));
        assert!(hears(Some("bb"), row("[]", 0)));
        assert!(hears(Some("cc"), Ok(None)));
        // Nobody hears it of a key that is not listed.
        for asker in ["bb", "cc", "dd"] {
            let told = listed_as_told(Some(asker), "dd", row("[]", 1), 100, listed);
            assert!(!told.unwrap(), "{asker}");
        }
    }

    #[test]
    fn a_suspended_member_hears_what_a_stranger_hears() {
        let hears = |asker, row| listed_as_told(Some(asker), "aa", row, 100, |k| k == "aa");
        assert!(!hears("bb", suspended(101.0, 0)).unwrap());
        assert!(!hears("bb", suspended(101.0, 1)).unwrap());
        // A suspension that is over, and the key itself.
        assert!(hears("bb", suspended(100.0, 0)).unwrap());
        assert!(hears("aa", suspended(101.0, 0)).unwrap());
    }

    /// The parts are wired: the answer is made from the lookup itself and from the
    /// list as far as the asker may hear, and an expired row is not found.
    #[test]
    fn the_endpoint_uses_the_rules_above() {
        let source = include_str!("whitelist.rs");
        let body_of = |name: &str| {
            let from = source.find(name).unwrap();
            &source[from..from + source[from..].find("\n}\n").unwrap()]
        };
        let handler = body_of("pub async fn handle_check_whitelist");
        assert!(handler.contains("Some(asker) => unexpired_row(asker, env).await,"));
        let told: String = handler.split_whitespace().collect();
        assert!(told.contains(
            "letlisted=listed_as_told(asker.as_deref(),&pubkey,asker_row,\
             auth::js_now_secs(),|key|auth::is_listed_admin(key,env),)?;"
        ));
        assert!(handler
            .contains("check_whitelist_body(unexpired_row(&pubkey, env).await, listed, ingress)?"));
        assert!(!handler.contains("admin_standing") && !handler.contains("is_admin("));
        let lookup = body_of("async fn unexpired_row");
        assert!(lookup.contains("SELECT cohorts, is_admin, suspended_until FROM whitelist"));
        assert!(lookup.contains("(expires_at IS NULL OR expires_at > ?2)"));
    }

    #[test]
    fn list_filters_expires_and_pages_tied_members_without_requiring_profiles() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            r#"CREATE TABLE whitelist(pubkey TEXT PRIMARY KEY, cohorts TEXT,
            added_at INTEGER, added_by TEXT, is_admin INTEGER, expires_at INTEGER,
            trust_level INTEGER NOT NULL DEFAULT 0, suspended_until INTEGER,
            silenced INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE profiles(pubkey TEXT PRIMARY KEY, display_name TEXT, name TEXT);
            INSERT INTO whitelist(pubkey, cohorts, added_at, added_by, is_admin, expires_at) VALUES
              ('b','["ab"]',5,NULL,0,NULL), ('a','["a_%"]',5,NULL,0,11),
              ('c','["a_%"]',7,NULL,1,10);
            INSERT INTO profiles VALUES ('a','','Ada');"#,
        )
        .unwrap();
        let count = |filter: Option<String>| {
            db.query_row(COUNT_MEMBERS, (10, filter), |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count(None), 2);
        assert_eq!(count(Some(cohort_pattern("a_%"))), 1);
        let page = |offset| {
            db.query_row(LIST_MEMBERS, (10, None::<String>, 1, offset), |r| {
                Ok((
                    r.get::<_, String>("pubkey")?,
                    r.get::<_, Option<String>>("display_name")?,
                ))
            })
            .unwrap()
        };
        assert_eq!(page(0), ("a".into(), Some("Ada".into())));
        assert_eq!(page(1), ("b".into(), None));
    }

    fn v(items: &[&str]) -> Option<Vec<String>> {
        Some(items.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn delta_carries_add_and_remove() {
        let c = cohort_change(v(&["zone2"]), v(&["zone3"]), None).unwrap();
        assert_eq!(c.add, ["zone2"]);
        assert_eq!(c.remove, ["zone3"]);
    }

    #[test]
    fn legacy_cohorts_field_is_a_grant_not_a_replacement() {
        let c = cohort_change(None, None, v(&["home", "zone2"])).unwrap();
        assert_eq!(c.add, ["home", "zone2"]);
        assert!(c.remove.is_empty());
    }

    #[test]
    fn add_and_legacy_cohorts_are_unioned_without_duplicates() {
        let c = cohort_change(v(&["home"]), None, v(&["home", "zone2"])).unwrap();
        assert_eq!(c.add, ["home", "zone2"]);
    }

    #[test]
    fn empty_change_is_refused() {
        assert!(cohort_change(None, None, None).is_err());
        assert!(cohort_change(v(&[]), v(&[]), v(&[])).is_err());
    }

    #[test]
    fn a_cohort_in_both_add_and_remove_is_refused() {
        assert!(cohort_change(v(&["zone2"]), v(&["zone2"]), None).is_err());
        assert!(cohort_change(None, v(&["zone2"]), v(&["zone2"])).is_err());
    }

    #[test]
    fn remove_only_is_allowed() {
        let c = cohort_change(None, v(&["zone3", "zone3"]), None).unwrap();
        assert!(c.add.is_empty());
        assert_eq!(c.remove, ["zone3"]);
    }

    /// ADR-2014 phase 1: the admin list returns each member's trust level,
    /// suspension and silence, read from the columns `0008_whitelist.sql`
    /// already creates, so the member table no longer shows a fixed `TL0`.
    #[test]
    fn list_members_returns_trust_suspension_and_silence() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../migrations/0001_profiles.sql"))
            .unwrap();
        db.execute_batch(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL)
            .unwrap();
        db.execute(
            "INSERT INTO whitelist (pubkey, cohorts, added_at, trust_level, suspended_until, silenced) \
             VALUES ('aa', '[\"members\"]', 10, 2, 5000, 1)",
            [],
        )
        .unwrap();
        let mut stmt = db.prepare(LIST_MEMBERS).unwrap();
        let names: Vec<String> = stmt.column_names().map(String::from).collect();
        for col in ["trust_level", "suspended_until", "silenced"] {
            assert!(
                names.iter().any(|n| n == col),
                "{col} not selected: {names:?}"
            );
        }
        let row: (i64, Option<i64>, i64) = stmt
            .query_row(rusqlite::params![0, Option::<String>::None, 20, 0], |r| {
                Ok((
                    r.get("trust_level")?,
                    r.get("suspended_until")?,
                    r.get("silenced")?,
                ))
            })
            .unwrap();
        assert_eq!(row, (2, Some(5000), 1));
    }

    #[test]
    fn whitelist_writers_store_lower_case_pubkeys() {
        let mixed = "AbCd".repeat(16);
        assert_eq!(normalise_pubkey(Some(&mixed)), Some("abcd".repeat(16)));
        assert_eq!(
            normalise_pubkey(Some(&"ab".repeat(32))),
            Some("ab".repeat(32))
        );
        assert_eq!(normalise_pubkey(Some("xyz")), None);
        assert_eq!(normalise_pubkey(Some(&"g".repeat(64))), None);
        assert_eq!(normalise_pubkey(None), None);
    }
}
