//! HTTP endpoints of the ADR-2040 rotation registry.
//!
//! Admin (NIP-98 admin): `GET /api/admin/zone-rotation`, and `POST` to
//! `/api/admin/zone-rotation/{claim,heartbeat,complete,dismiss,record}`. Member
//! (NIP-98, any whitelisted member): `GET /api/zone-rotation/pending`.
//!
//! The router only reaches this module when `ZONE_ROTATION_ENABLED` is
//! `"true"`; with the flag off these paths fall through to the ordinary
//! `404 {"error":"Not found"}`.

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{console_warn, D1Database, Env, Method, Request, Response, Result};

use nostr_bbs_core::d1_helpers::{js_f64, js_str};

use crate::audit;
use crate::auth;
use crate::cors::json_response;
use crate::zone_config::{RotateOnRemoval, ZoneConfig};
use crate::zone_rotation::{
    self as rot, claim_is_live, claim_stmts, claim_verdict, complete_applied, complete_outcome,
    complete_stmts, dismiss_stmts, is_hex64, run_batch, ClaimRow, ClaimVerdict, CompleteOutcome,
    Stmt,
};

const PATH_LIST: &str = "/api/admin/zone-rotation";
const PATH_CLAIM: &str = "/api/admin/zone-rotation/claim";
const PATH_HEARTBEAT: &str = "/api/admin/zone-rotation/heartbeat";
const PATH_COMPLETE: &str = "/api/admin/zone-rotation/complete";
const PATH_DISMISS: &str = "/api/admin/zone-rotation/dismiss";
const PATH_RECORD: &str = "/api/admin/zone-rotation/record";
const PATH_PENDING: &str = "/api/zone-rotation/pending";

/// Whether `path` and `method` name one of this module's endpoints.
pub(crate) fn is_route(path: &str, method: &Method) -> bool {
    match path {
        PATH_LIST | PATH_PENDING => *method == Method::Get,
        PATH_CLAIM | PATH_HEARTBEAT | PATH_COMPLETE | PATH_DISMISS | PATH_RECORD => {
            *method == Method::Post
        }
        _ => false,
    }
}

/// Dispatch a request already known to satisfy [`is_route`].
pub(crate) async fn handle(req: Request, env: &Env, path: &str) -> Result<Response> {
    match path {
        PATH_LIST => handle_list(&req, env).await,
        PATH_PENDING => handle_pending(&req, env).await,
        PATH_CLAIM => handle_claim(req, env).await,
        PATH_HEARTBEAT => handle_heartbeat(req, env).await,
        PATH_COMPLETE => handle_complete(req, env).await,
        PATH_RECORD => handle_record(req, env).await,
        _ => handle_dismiss(req, env).await,
    }
}

fn fail(env: &Env, status: u16, msg: &str) -> Result<Response> {
    json_response(env, &json!({ "error": msg }), status)
}

/// The admin who sent a request that only reads. `Err` carries the response.
async fn reading_admin(req: &Request, env: &Env) -> std::result::Result<String, Result<Response>> {
    let url = req.url().map_err(Err)?.to_string();
    let header = req.headers().get("Authorization").ok().flatten();
    auth::require_nip98_admin(header.as_deref(), &url, "GET", None, env)
        .await
        .map_err(|(b, status)| json_response(env, &b, status))
}

/// The admin who sent a request that writes, and its body.
async fn body_and_admin<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
    env: &Env,
) -> std::result::Result<(String, T), Result<Response>> {
    let bytes = req.bytes().await.map_err(Err)?;
    let url = req.url().map_err(Err)?.to_string();
    let header = req.headers().get("Authorization").ok().flatten();
    let header = header.as_deref();
    let admin = auth::require_nip98_active_admin(header, &url, "POST", Some(&bytes), env)
        .await
        .map_err(|(b, status)| json_response(env, &b, status))?;
    match serde_json::from_slice::<T>(&bytes) {
        Ok(b) => Ok((admin, b)),
        Err(_) => Err(fail(env, 400, "Invalid JSON body")),
    }
}

fn db_of(env: &Env) -> std::result::Result<D1Database, Result<Response>> {
    env.d1("DB")
        .map_err(|_| fail(env, 500, "Database unavailable"))
}

fn claim_json(c: &ClaimRow) -> Value {
    json!({
        "epoch": c.epoch,
        "claimed_by": c.claimed_by,
        "claimed_at": c.claimed_at,
        "heartbeat_at": c.heartbeat_at,
    })
}

// ---------------------------------------------------------------------------
// Row types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DebtRow {
    zone: String,
    seq: f64,
    owed_since: Option<f64>,
    reason: String,
}

#[derive(Deserialize)]
struct RemovedRow {
    zone: String,
    pubkey: String,
    removed_at: f64,
    reason: String,
}

#[derive(Deserialize)]
struct ClaimRowRaw {
    zone: String,
    epoch: f64,
    claimed_by: String,
    claimed_at: f64,
    heartbeat_at: f64,
}

#[derive(Deserialize)]
struct LatestRow {
    zone: String,
    epoch: f64,
}

#[derive(Deserialize)]
struct ReadbackRaw {
    epoch: f64,
    claimed_by: String,
    claimed_at: f64,
    heartbeat_at: f64,
    debt_seq: f64,
    epoch_pubkey: String,
}

#[derive(Deserialize)]
struct SeqRow {
    seq: f64,
    owed_since: Option<f64>,
}

#[derive(Deserialize)]
struct PubkeyRow {
    pubkey: String,
}

#[derive(Deserialize)]
struct RegistryRow {
    registered_by: String,
    state: String,
}

async fn rows<T: for<'de> Deserialize<'de>>(db: &D1Database, sql: &str) -> Result<Vec<T>, String> {
    let r = db.prepare(sql).all().await.map_err(|e| e.to_string())?;
    r.results().map_err(|e| e.to_string())
}

/// The removed rows, at most one more than the per-zone cap per zone.
async fn removed_rows(db: &D1Database) -> Result<Vec<RemovedRow>, String> {
    let stmt = db
        .prepare(rot::SELECT_REMOVED_SQL)
        .bind(&[js_f64((rot::MAX_REMOVED_LISTED + 1) as f64)])
        .map_err(|e| e.to_string())?;
    let r = stmt.all().await.map_err(|e| e.to_string())?;
    r.results().map_err(|e| e.to_string())
}

async fn read_claim(db: &D1Database, zone: &str) -> Option<ClaimRow> {
    let stmt = db
        .prepare(rot::CLAIM_READBACK_SQL)
        .bind(&[js_str(zone)])
        .ok()?;
    let r = stmt.first::<ReadbackRaw>(None).await.ok()??;
    Some(ClaimRow {
        epoch: r.epoch as u32,
        claimed_by: r.claimed_by,
        claimed_at: r.claimed_at as u64,
        heartbeat_at: r.heartbeat_at as u64,
        debt_seq: r.debt_seq as u64,
        epoch_pubkey: r.epoch_pubkey,
    })
}

async fn read_debt(db: &D1Database, zone: &str) -> Option<(u64, Option<u64>)> {
    let stmt = db
        .prepare(rot::SELECT_DEBT_SQL)
        .bind(&[js_str(zone)])
        .ok()?;
    let r = stmt.first::<SeqRow>(None).await.ok()??;
    Some((r.seq as u64, r.owed_since.map(|t| t as u64)))
}

/// One zone's removed pubkeys, capped at [`rot::MAX_REMOVED_LISTED`]; the flag
/// is true when more existed.
async fn removed_pubkeys(db: &D1Database, zone: &str) -> (Vec<String>, bool) {
    let Ok(stmt) = db
        .prepare(rot::SELECT_ZONE_REMOVED_SQL)
        .bind(&[js_str(zone), js_f64((rot::MAX_REMOVED_LISTED + 1) as f64)])
    else {
        return (Vec::new(), false);
    };
    let all: Vec<String> = match stmt.all().await {
        Ok(r) => r
            .results::<PubkeyRow>()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.pubkey)
            .collect(),
        Err(_) => Vec::new(),
    };
    rot::cap_listed(all, rot::MAX_REMOVED_LISTED)
}

async fn audit_log(
    env: &Env,
    actor: &str,
    action: &str,
    zone: &str,
    new_value: &Value,
    reason: Option<&str>,
) {
    let _ = audit::log_admin_action(
        env,
        actor,
        action,
        None,
        Some(zone),
        None,
        Some(&new_value.to_string()),
        reason,
    )
    .await;
}

// ---------------------------------------------------------------------------
// GET /api/admin/zone-rotation
// ---------------------------------------------------------------------------

type ListReads = (
    Vec<DebtRow>,
    Vec<RemovedRow>,
    Vec<ClaimRowRaw>,
    Vec<LatestRow>,
);

async fn read_all(db: &D1Database) -> std::result::Result<ListReads, String> {
    Ok((
        rows(db, rot::SELECT_OPEN_DEBTS_SQL).await?,
        removed_rows(db).await?,
        rows(db, rot::SELECT_CLAIMS_SQL).await?,
        rows(db, rot::SELECT_LATEST_COMPLETE_SQL).await?,
    ))
}

async fn handle_list(req: &Request, env: &Env) -> Result<Response> {
    if let Err(resp) = reading_admin(req, env).await {
        return resp;
    }
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    rot::settle_demotions(env).await;
    let cfg = ZoneConfig::load(env);
    let now = auth::js_now_secs();

    let (debts, removed, claims, latest) = match read_all(&db).await {
        Ok(v) => v,
        Err(e) if rot::heal_tables(env, &db, &e).await => read_all(&db).await.unwrap_or_else(|e| {
            console_warn!("zone rotation: read failed: {e}");
            Default::default()
        }),
        Err(e) => {
            console_warn!("zone rotation: read failed: {e}");
            Default::default()
        }
    };

    let mut zone_ids: Vec<String> = debts.iter().map(|d| d.zone.clone()).collect();
    for c in &claims {
        if claim_is_live(c.heartbeat_at as u64, now) && !zone_ids.contains(&c.zone) {
            zone_ids.push(c.zone.clone());
        }
    }
    zone_ids.sort();

    let zones: Vec<Value> = zone_ids
        .iter()
        .map(|zone| {
            let debt = debts.iter().find(|d| &d.zone == zone);
            let claim = claims.iter().find(|c| &c.zone == zone).filter(|c| {
                // A dead claim is still listed when the zone owes (it can be
                // taken over); the `live` flag says which.
                debt.is_some() || claim_is_live(c.heartbeat_at as u64, now)
            });
            let (mode, grace) = cfg
                .get(zone)
                .map(|z| (z.rotate_on_removal, z.rotate_freeze_grace_secs))
                .unwrap_or((RotateOnRemoval::Owed, 0));
            let freeze_at = match (mode, debt.and_then(|d| d.owed_since)) {
                (RotateOnRemoval::Freeze, Some(since)) => Some(since as u64 + grace),
                _ => None,
            };
            let (listed, truncated) = rot::cap_listed(
                removed
                    .iter()
                    .filter(|r| &r.zone == zone)
                    .map(|r| {
                        json!({
                            "pubkey": r.pubkey,
                            "removed_at": r.removed_at as u64,
                            "reason": r.reason,
                        })
                    })
                    .collect::<Vec<_>>(),
                rot::MAX_REMOVED_LISTED,
            );
            let mut entry = json!({
                "zone": zone,
                "seq": debt.map(|d| d.seq as u64).unwrap_or(0),
                "owed_since": debt.and_then(|d| d.owed_since).map(|t| t as u64),
                "reason": debt.map(|d| d.reason.clone()),
                "removed": listed,
                "claim": claim.map(|c| json!({
                    "epoch": c.epoch as u32,
                    "claimed_by": c.claimed_by,
                    "claimed_at": c.claimed_at as u64,
                    "heartbeat_at": c.heartbeat_at as u64,
                    "live": claim_is_live(c.heartbeat_at as u64, now),
                })),
                "latest_complete_epoch": latest.iter().find(|l| &l.zone == zone).map(|l| l.epoch as u32),
                "mode": if mode == RotateOnRemoval::Freeze { "freeze" } else { "owed" },
                "freeze_at": freeze_at,
            });
            if truncated {
                entry["removed_truncated"] = Value::Bool(true);
            }
            entry
        })
        .collect();

    json_response(env, &json!({ "zones": zones, "now": now }), 200)
}

// ---------------------------------------------------------------------------
// POST /api/admin/zone-rotation/claim
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ClaimBody {
    zone: String,
    epoch_pubkey: String,
    #[serde(default)]
    floor_epoch: u32,
}

async fn handle_claim(mut req: Request, env: &Env) -> Result<Response> {
    let (admin, body): (String, ClaimBody) = match body_and_admin(&mut req, env).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !is_hex64(&body.epoch_pubkey) {
        return fail(env, 400, "epoch_pubkey must be 64 hex characters");
    }
    if body.floor_epoch > rot::MAX_FLOOR_EPOCH {
        return fail(env, 400, "floor_epoch out of range");
    }
    let cfg = ZoneConfig::load(env);
    if cfg.get(&body.zone).is_none() {
        return fail(env, 400, "Unknown zone");
    }
    if !cfg.is_encrypted(&body.zone) {
        return fail(env, 400, "Zone is not encrypted");
    }
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    rot::settle_demotions(env).await;

    let epoch_pubkey = body.epoch_pubkey.to_ascii_lowercase();
    let now = auth::js_now_secs();
    let stmts = claim_stmts(&body.zone, &admin, &epoch_pubkey, now, body.floor_epoch);
    if let Err(e) = rot::run_batch_healing(env, &db, &stmts).await {
        console_warn!("zone rotation: claim batch failed for {}: {e}", body.zone);
        return fail(env, 500, "Claim failed");
    }
    match claim_verdict(read_claim(&db, &body.zone).await, &admin, &epoch_pubkey) {
        ClaimVerdict::Granted(row) => {
            let (removed, truncated) = removed_pubkeys(&db, &body.zone).await;
            audit_log(
                env,
                &admin,
                "zone_rotation_claim",
                &body.zone,
                &json!({ "epoch": row.epoch, "debt_seq": row.debt_seq }),
                None,
            )
            .await;
            let mut resp =
                json!({ "epoch": row.epoch, "debt_seq": row.debt_seq, "removed": removed });
            if truncated {
                resp["removed_truncated"] = Value::Bool(true);
            }
            json_response(env, &resp, 200)
        }
        ClaimVerdict::Conflict(row) => json_response(
            env,
            &json!({ "error": "Zone rotation is already claimed", "claim": claim_json(&row) }),
            409,
        ),
        ClaimVerdict::Missing => fail(env, 500, "Claim failed"),
    }
}

// ---------------------------------------------------------------------------
// POST /api/admin/zone-rotation/heartbeat
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ClaimRefBody {
    zone: String,
    epoch: u32,
}

async fn handle_heartbeat(mut req: Request, env: &Env) -> Result<Response> {
    let (admin, body): (String, ClaimRefBody) = match body_and_admin(&mut req, env).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let now = auth::js_now_secs();
    let stmt = Stmt {
        sql: rot::HEARTBEAT_SQL,
        binds: vec![
            rot::Bind::Text(body.zone.clone()),
            rot::Bind::Int(i64::from(body.epoch)),
            rot::Bind::Text(admin),
            rot::Bind::Int(now as i64),
        ],
    };
    match run_batch(&db, &[stmt]).await {
        Ok(results) if results.first().map(rot::changes_of) == Some(1) => {
            json_response(env, &json!({ "ok": true, "heartbeat_at": now }), 200)
        }
        Ok(_) => fail(env, 409, "Claim not held"),
        Err(e) => {
            console_warn!("zone rotation: heartbeat failed for {}: {e}", body.zone);
            fail(env, 500, "Heartbeat failed")
        }
    }
}

// ---------------------------------------------------------------------------
// POST /api/admin/zone-rotation/complete
// ---------------------------------------------------------------------------

async fn handle_complete(mut req: Request, env: &Env) -> Result<Response> {
    let (admin, body): (String, ClaimRefBody) = match body_and_admin(&mut req, env).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let held = read_claim(&db, &body.zone)
        .await
        .is_some_and(|c| c.claimed_by == admin && c.epoch == body.epoch);
    // The batch's own change count is the authority: the read above can go
    // stale (the claim displaced) before the batch runs.
    let applied = if held {
        let now = auth::js_now_secs();
        match run_batch(&db, &complete_stmts(&body.zone, body.epoch, &admin, now)).await {
            Ok(results) => {
                let changes: Vec<usize> = results.iter().map(rot::changes_of).collect();
                Some(complete_applied(&changes))
            }
            Err(e) => {
                console_warn!("zone rotation: complete failed for {}: {e}", body.zone);
                return fail(env, 500, "Completion failed");
            }
        }
    } else {
        None
    };
    let already = if applied == Some(true) {
        false
    } else {
        already_completed_by(&db, &body.zone, body.epoch, &admin).await
    };
    let outcome = complete_outcome(applied, already);
    if outcome == CompleteOutcome::NotHeld {
        return fail(env, 409, "Claim not held");
    }
    let (seq, open) = match read_debt(&db, &body.zone).await {
        Some((seq, since)) => (seq, since.is_some()),
        None => (0, false),
    };
    if outcome == CompleteOutcome::Applied {
        audit_log(
            env,
            &admin,
            "zone_rotation_complete",
            &body.zone,
            &json!({ "epoch": body.epoch, "cleared": !open, "seq": seq }),
            None,
        )
        .await;
    }
    json_response(env, &json!({ "cleared": !open, "seq": seq }), 200)
}

/// A retried completion (the claim is already gone) by the admin who
/// completed that epoch is answered as a success rather than a conflict.
async fn already_completed_by(db: &D1Database, zone: &str, epoch: u32, admin: &str) -> bool {
    let Ok(stmt) = db
        .prepare(rot::SELECT_REGISTRY_SQL)
        .bind(&[js_str(zone), js_f64(f64::from(epoch))])
    else {
        return false;
    };
    matches!(
        stmt.first::<RegistryRow>(None).await,
        Ok(Some(r)) if r.registered_by == admin && r.state == "complete"
    )
}

// ---------------------------------------------------------------------------
// POST /api/admin/zone-rotation/dismiss
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DismissBody {
    zone: String,
    seq: u64,
    #[serde(default)]
    reason: String,
}

async fn handle_dismiss(mut req: Request, env: &Env) -> Result<Response> {
    let (admin, body): (String, DismissBody) = match body_and_admin(&mut req, env).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let reason = body.reason.trim();
    if reason.is_empty() {
        return fail(env, 400, "A reason is required");
    }
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    match read_debt(&db, &body.zone).await {
        Some((_, Some(_))) => {}
        _ => return fail(env, 404, "No open debt for this zone"),
    }
    let now = auth::js_now_secs();
    if let Err(e) = run_batch(&db, &dismiss_stmts(&body.zone, body.seq, now)).await {
        console_warn!("zone rotation: dismiss failed for {}: {e}", body.zone);
        return fail(env, 500, "Dismissal failed");
    }
    let (seq, open) = match read_debt(&db, &body.zone).await {
        Some((seq, since)) => (seq, since.is_some()),
        None => (0, false),
    };
    if open {
        return json_response(
            env,
            &json!({ "error": "The debt has changed since it was read", "seq": seq }),
            409,
        );
    }
    audit_log(
        env,
        &admin,
        "zone_rotation_dismiss",
        &body.zone,
        &json!({ "seq": seq }),
        Some(reason),
    )
    .await;
    json_response(env, &json!({ "cleared": true, "seq": seq }), 200)
}

// ---------------------------------------------------------------------------
// POST /api/admin/zone-rotation/record
// ---------------------------------------------------------------------------

/// `{ "zone", "epochs": [{ "epoch", "pubkey" }], "apply": false }`
#[derive(Deserialize)]
struct RecordBody {
    zone: String,
    epochs: Vec<rot::ExistingEpoch>,
    /// Absent or `false`: answer what would be written and write nothing.
    #[serde(default)]
    apply: bool,
}

/// Why a record request is refused before the registry is read: only an
/// encrypted zone has epochs.
fn record_refusal(zones: &ZoneConfig, body: &RecordBody) -> Option<&'static str> {
    (!zones.is_encrypted(&body.zone)).then_some("Unknown zone, or not encrypted")
}

#[derive(Deserialize)]
struct RegisteredRaw {
    zone: String,
    epoch: f64,
    pubkey: String,
    state: String,
}

async fn read_registry(db: &D1Database) -> std::result::Result<Vec<rot::RegisteredEpoch>, String> {
    let raw: Vec<RegisteredRaw> = rows(db, rot::SELECT_REGISTRY_ALL_SQL).await?;
    Ok(raw
        .into_iter()
        .map(|r| rot::RegisteredEpoch {
            zone: r.zone,
            epoch: r.epoch as u32,
            pubkey: r.pubkey,
            state: r.state,
        })
        .collect())
}

/// Record the keys of epochs that predate the registry. The admin names every
/// key: the relay's own `zone_epoch_keys` holds whichever key a member named
/// first, so it is never read here.
async fn handle_record(mut req: Request, env: &Env) -> Result<Response> {
    let (admin, body): (String, RecordBody) = match body_and_admin(&mut req, env).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Some(reason) = record_refusal(&ZoneConfig::load(env), &body) {
        return fail(env, 400, reason);
    }
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let registry = match read_registry(&db).await {
        Ok(r) => r,
        Err(e) => {
            console_warn!("zone rotation: reading the registry failed: {e}");
            return fail(env, 503, "Registry unavailable");
        }
    };
    let plan = match rot::plan_record(&body.zone, &body.epochs, &registry) {
        Ok(p) => p,
        Err(problems) => {
            return json_response(
                env,
                &json!({ "error": "Nothing recorded", "problems": problems }),
                409,
            )
        }
    };
    let epochs: Vec<u32> = plan.new.iter().map(|e| e.epoch).collect();
    let to_write = plan.to_write(body.apply);
    if !to_write.is_empty() {
        let stmts = rot::record_stmts(&body.zone, &admin, to_write, auth::js_now_secs());
        let written = match run_batch(&db, &stmts).await {
            Ok(results) => results.iter().map(rot::changes_of).sum::<usize>(),
            Err(e) => {
                console_warn!("zone rotation: record failed for {}: {e}", body.zone);
                return fail(env, 500, "Recording failed");
            }
        };
        audit_log(
            env,
            &admin,
            "zone_epochs_recorded",
            &body.zone,
            &json!({ "epochs": epochs, "written": written }),
            None,
        )
        .await;
        if written != epochs.len() {
            return json_response(
                env,
                &json!({
                    "error": "The registry changed meanwhile; send the same request again",
                    "written": written,
                }),
                409,
            );
        }
    }
    json_response(
        env,
        &json!({
            "applied": body.apply,
            "recorded": epochs,
            "already_registered": plan.already,
            "still_unregistered": plan.unregistered,
        }),
        200,
    )
}

// ---------------------------------------------------------------------------
// GET /api/zone-rotation/pending
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MemberRow {
    cohorts: String,
    is_admin: Option<i32>,
}

#[derive(Deserialize)]
struct OwnerRow {
    owner_pubkey: String,
}

#[derive(Deserialize)]
struct ZoneOnly {
    zone: String,
}

/// Zones with an open debt that the caller can read. No pubkeys, counts or
/// reasons: only the zone ids.
async fn handle_pending(req: &Request, env: &Env) -> Result<Response> {
    let url = req.url()?.to_string();
    let Some(header) = req.headers().get("Authorization").ok().flatten() else {
        return fail(env, 401, "NIP-98 authentication required");
    };
    let token = match auth::verify_nip98_replay(&header, &url, "GET", None, env).await {
        Ok(t) => t,
        Err(_) => return fail(env, 401, "Invalid NIP-98 token"),
    };
    let db = match db_of(env) {
        Ok(d) => d,
        Err(r) => return r,
    };

    // A device key reads as its owner, exactly when the relay does.
    let mut pubkey = token.pubkey;
    let devices_on = crate::switch_on(env, &nostr_bbs_core::switches::DEVICE_KEYS_ENABLED);
    if devices_on {
        if let Ok(stmt) = db
            .prepare("SELECT owner_pubkey FROM device_keys WHERE device_pubkey = ?1 AND revoked = 0 LIMIT 1")
            .bind(&[js_str(&pubkey)])
        {
            if let Ok(Some(o)) = stmt.first::<OwnerRow>(None).await {
                pubkey = o.owner_pubkey;
            }
        }
    }

    let now = auth::js_now_secs();
    let member = match db
        .prepare(
            "SELECT cohorts, is_admin FROM whitelist WHERE pubkey = ?1 \
             AND (expires_at IS NULL OR expires_at > ?2)",
        )
        .bind(&[js_str(&pubkey), js_f64(now as f64)])
    {
        Ok(stmt) => stmt.first::<MemberRow>(None).await.ok().flatten(),
        Err(_) => None,
    };
    let Some(member) = member else {
        return fail(env, 403, "Not a member");
    };
    let cohorts: Vec<String> = serde_json::from_str(&member.cohorts).unwrap_or_default();
    let is_admin = member.is_admin.unwrap_or(0) == 1;

    let cfg = ZoneConfig::load(env);
    let open: Vec<ZoneOnly> = rows(
        &db,
        "SELECT zone FROM zone_rotation_debt WHERE owed_since IS NOT NULL ORDER BY zone",
    )
    .await
    .unwrap_or_else(|e| {
        console_warn!("zone rotation: read failed: {e}");
        Vec::new()
    });
    let zones: Vec<String> = open
        .into_iter()
        .map(|z| z.zone)
        .filter(|z| cfg.is_encrypted(z) && cfg.can_read(z, &cohorts, is_admin))
        .collect();
    json_response(env, &json!({ "zones": zones }), 200)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_documented_method_and_path_pairs_route() {
        for (path, method, want) in [
            (PATH_LIST, Method::Get, true),
            (PATH_LIST, Method::Post, false),
            (PATH_PENDING, Method::Get, true),
            (PATH_PENDING, Method::Post, false),
            (PATH_CLAIM, Method::Post, true),
            (PATH_CLAIM, Method::Get, false),
            (PATH_HEARTBEAT, Method::Post, true),
            (PATH_COMPLETE, Method::Post, true),
            (PATH_DISMISS, Method::Post, true),
            (PATH_RECORD, Method::Post, true),
            (PATH_RECORD, Method::Get, false),
            ("/api/admin/zone-rotation/other", Method::Post, false),
            ("/api/admin/zone-rotation/", Method::Get, false),
        ] {
            assert_eq!(is_route(path, &method), want, "{path} {method:?}");
        }
    }

    /// Only an encrypted zone has epochs, and a request that does not say
    /// `apply` writes nothing.
    #[test]
    fn recording_epochs_is_for_encrypted_zones_and_a_dry_run_by_default() {
        let zones = ZoneConfig::from_json(
            r#"[{"id": "fam", "display_name": "F", "encrypted": true,
                 "required_cohorts": ["family"], "write_cohorts": ["family"]},
                {"id": "plain", "display_name": "P",
                 "required_cohorts": ["family"], "write_cohorts": ["family"]}]"#,
        )
        .with_encryption(true);
        let body = |zone: &str, extra: &str| -> RecordBody {
            let key = "ab".repeat(32);
            serde_json::from_str(&format!(
                r#"{{"zone": "{zone}", "epochs": [{{"epoch": 1, "pubkey": "{key}"}}]{extra}}}"#
            ))
            .unwrap()
        };
        assert_eq!(record_refusal(&zones, &body("fam", "")), None);
        assert!(record_refusal(&zones, &body("plain", "")).is_some());
        assert!(record_refusal(&zones, &body("nowhere", "")).is_some());

        for (extra, written) in [
            ("", 0),
            (r#", "apply": false"#, 0),
            (r#", "apply": true"#, 1),
        ] {
            let body = body("fam", extra);
            let plan = rot::plan_record(&body.zone, &body.epochs, &[]).unwrap();
            assert_eq!(plan.new.len(), 1);
            assert_eq!(plan.to_write(body.apply).len(), written, "{extra}");
        }
    }
}
