//! NIP-56 moderation queue -- report lifecycle management.
//!
//! Provides HTTP handlers for listing and resolving reports, and a helper for
//! inserting NIP-56 (kind-1984) report events into the `reports` D1 table.
//! Auto-hide logic triggers when 3+ pending reports accumulate for the same
//! event from TL1+ reporters.

use nostr_bbs_core::d1_helpers::{js_f64, js_str};
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::audit;
use crate::auth;
use crate::cors::json_response;

// ---------------------------------------------------------------------------
// D1 row types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ReportRow {
    id: f64,
    report_event_id: String,
    reporter_pubkey: String,
    reported_event_id: String,
    reported_pubkey: String,
    reason: String,
    reason_text: Option<String>,
    status: String,
    resolved_by: Option<String>,
    resolution: Option<String>,
    resolved_at: Option<f64>,
    created_at: f64,
}

#[derive(Deserialize)]
struct CountRow {
    count: f64,
}

// ---------------------------------------------------------------------------
// Request body types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ResolveReportBody {
    report_id: Option<f64>,
    resolution: Option<String>,
    reason: Option<String>,
    /// For a "delete" of a governance decision: the moderator's signed
    /// kind-30914 removal attestation
    /// (`nostr_bbs_core::moderation_events::build_removal_attestation`),
    /// kept in the decision row's removal record.
    #[serde(default)]
    moderation_action: Option<nostr_bbs_core::event::NostrEvent>,
}

// ---------------------------------------------------------------------------
// Report insertion (called from nip_handlers.rs for kind-1984)
// ---------------------------------------------------------------------------

/// Insert a NIP-56 report into the `reports` table.
///
/// Returns `true` if auto-hide threshold was reached (3+ pending reports
/// for the same reported event from TL1+ users).
pub async fn insert_report(
    env: &Env,
    report_event_id: &str,
    reporter_pubkey: &str,
    reported_event_id: &str,
    reported_pubkey: &str,
    reason: &str,
    reason_text: Option<&str>,
) -> Result<bool> {
    let db = env.d1("DB")?;
    let now = auth::js_now_secs();

    db.prepare(
        "INSERT INTO reports (report_event_id, reporter_pubkey, reported_event_id, reported_pubkey, reason, reason_text, status, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7) \
         ON CONFLICT (report_event_id) DO NOTHING",
    )
    .bind(&[
        js_str(report_event_id),
        js_str(reporter_pubkey),
        js_str(reported_event_id),
        js_str(reported_pubkey),
        js_str(reason),
        reason_text.map(js_str).unwrap_or(JsValue::NULL),
        js_f64(now as f64),
    ])?
    .run()
    .await?;

    // Check auto-hide threshold: 3+ pending reports for the same event
    let count_result = db
        .prepare(
            "SELECT COUNT(*) as count FROM reports WHERE reported_event_id = ?1 AND status = 'pending'",
        )
        .bind(&[js_str(reported_event_id)])?
        .first::<CountRow>(None)
        .await?;

    let pending_count = count_result.map(|r| r.count as u64).unwrap_or(0);

    if pending_count >= 3 {
        // Auto-hide: mark the reported event as hidden by inserting into hidden_events
        // or by deleting it. We use a soft-hide approach: store in hidden_events table
        // and log the auto-action.
        let _ = db
            .prepare(
                "INSERT INTO hidden_events (event_id, hidden_by, reason, created_at) \
                 VALUES (?1, 'auto-moderation', 'auto-hide: 3+ reports', ?2) \
                 ON CONFLICT (event_id) DO NOTHING",
            )
            .bind(&[js_str(reported_event_id), js_f64(now as f64)])?
            .run()
            .await;

        // Log the auto-hide action
        let _ = audit::log_admin_action(
            env,
            "system",
            "event_auto_hide",
            Some(reported_pubkey),
            Some(reported_event_id),
            None,
            Some("hidden"),
            Some("auto-hide: 3+ pending reports from TL1+ users"),
        )
        .await;

        return Ok(true);
    }

    Ok(false)
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

/// `GET /api/reports?status=pending|resolved|dismissed&limit=50&offset=0`
///
/// Paginated report queue. NIP-98 admin-only.
pub async fn handle_list_reports(req: &Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();

    match auth::require_nip98_active_admin(auth_header.as_deref(), &request_url, "GET", None, env)
        .await
    {
        Ok(_) => {}
        Err((body, status)) => return json_response(env, &body, status),
    }

    let params: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let limit: u32 = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(200);
    let offset: u32 = params
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let status_filter = params.get("status").cloned();

    let db = env.d1("DB")?;

    let (sql, bind_values) = if let Some(ref status) = status_filter {
        // Validate status value
        let valid = matches!(
            status.as_str(),
            "pending" | "resolved_approve" | "resolved_dismiss"
        );
        if !valid {
            return json_response(
                env,
                &json!({ "error": "Invalid status. Use: pending, resolved_approve, resolved_dismiss" }),
                400,
            );
        }
        (
            "SELECT id, report_event_id, reporter_pubkey, reported_event_id, reported_pubkey, \
             reason, reason_text, status, resolved_by, resolution, resolved_at, created_at \
             FROM reports WHERE status = ?1 ORDER BY created_at DESC LIMIT ?2 OFFSET ?3"
                .to_string(),
            vec![js_str(status), js_f64(limit as f64), js_f64(offset as f64)],
        )
    } else {
        (
            "SELECT id, report_event_id, reporter_pubkey, reported_event_id, reported_pubkey, \
             reason, reason_text, status, resolved_by, resolution, resolved_at, created_at \
             FROM reports ORDER BY created_at DESC LIMIT ?1 OFFSET ?2"
                .to_string(),
            vec![js_f64(limit as f64), js_f64(offset as f64)],
        )
    };

    let result = db.prepare(&sql).bind(&bind_values)?.all().await?;
    let rows: Vec<ReportRow> = result.results()?;

    let reports: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id as u64,
                "reportEventId": row.report_event_id,
                "reporterPubkey": row.reporter_pubkey,
                "reportedEventId": row.reported_event_id,
                "reportedPubkey": row.reported_pubkey,
                "reason": row.reason,
                "reasonText": row.reason_text,
                "status": row.status,
                "resolvedBy": row.resolved_by,
                "resolution": row.resolution,
                "resolvedAt": row.resolved_at.map(|t| t as u64),
                "createdAt": row.created_at as u64,
            })
        })
        .collect();

    json_response(
        env,
        &json!({ "reports": reports, "limit": limit, "offset": offset }),
        200,
    )
}

/// `POST /api/reports/resolve`
///
/// Resolve a report. Body: `{ "report_id": 123, "resolution": "dismiss"|"hide"|"delete", "reason": "..." }`,
/// plus `"moderation_action": <signed kind-30914>` to delete a governance
/// decision in force. NIP-98 admin-only.
pub async fn handle_resolve_report(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let request_url = url.to_string();
    let auth_header = req.headers().get("Authorization").ok().flatten();
    let body_bytes = req.bytes().await?;

    let admin_pubkey = match auth::require_nip98_active_admin(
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

    let body: ResolveReportBody =
        serde_json::from_slice(&body_bytes).map_err(|e| worker::Error::RustError(e.to_string()))?;

    let report_id = match body.report_id {
        Some(id) => id,
        None => return json_response(env, &json!({ "error": "Missing report_id" }), 400),
    };

    let resolution = match body.resolution.as_deref() {
        Some(r @ ("dismiss" | "hide" | "delete")) => r.to_string(),
        _ => {
            return json_response(
                env,
                &json!({ "error": "Invalid resolution. Use: dismiss, hide, delete" }),
                400,
            )
        }
    };

    let reason = body.reason.unwrap_or_default();
    let db = env.d1("DB")?;
    let now = auth::js_now_secs();

    // Fetch the report to get target info
    let report = db
        .prepare("SELECT id, report_event_id, reporter_pubkey, reported_event_id, reported_pubkey, reason, reason_text, status, resolved_by, resolution, resolved_at, created_at FROM reports WHERE id = ?1")
        .bind(&[js_f64(report_id)])?
        .first::<ReportRow>(None)
        .await?;

    let report = match report {
        Some(r) => r,
        None => return json_response(env, &json!({ "error": "Report not found" }), 404),
    };

    if report.status != "pending" {
        return json_response(env, &json!({ "error": "Report already resolved" }), 400);
    }

    // Determine the new status based on resolution
    let new_status = match resolution.as_str() {
        "dismiss" => "resolved_dismiss",
        "hide" | "delete" => "resolved_approve",
        _ => unreachable!(),
    };

    // A "delete" is planned before anything changes: when
    // what the target is cannot be read, nothing is removed and the report
    // stays pending, so a moderator's removal can never half-happen.
    let plan = if resolution == "delete" {
        let attestation = body.moderation_action.as_ref();
        match plan_removal(
            &db,
            &report.reported_event_id,
            &admin_pubkey,
            now,
            attestation,
        )
        .await
        {
            Ok(plan) => Some(plan),
            Err(e) => {
                worker::console_error!(
                    "report delete of {}: refused, the target could not be read: {e}",
                    report.reported_event_id
                );
                return json_response(
                    env,
                    &json!({
                        "error": "could not establish whether the target is governance evidence; \
                                  nothing was removed and the report is still pending; retry",
                    }),
                    503,
                );
            }
        }
    } else {
        None
    };
    // A decision's content is removed only with the moderator's signed
    // attestation, which the record keeps, so a consumer can verify who
    // removed it. Refused before anything changes.
    if plan.as_ref().is_some_and(RemovalPlan::needs_attestation) {
        use nostr_bbs_core::moderation_events as me;
        let refusal = match body.moderation_action.as_ref() {
            None => Some(me::REMOVAL_ATTESTATION_MISSING),
            Some(att) => {
                me::removal_attestation_refusal(att, &admin_pubkey, &report.reported_event_id, now)
            }
        };
        if let Some(reason) = refusal {
            return json_response(
                env,
                &json!({
                    "error": reason,
                    "detail": "the target is a governance decision in force (or a kanban approval that \
                               admitted a card move): its content is removed \
                               only with a kind-30914 moderation action signed by the moderator \
                               (moderation_action; tags e = the event id, action = remove-content, \
                               created_at within 600 s). Nothing was removed and the report is still pending.",
                }),
                400,
            );
        }
    }

    // What a "delete" actually removed, for the reply and the audit row.
    let mut deletion: Option<DeletionRecord> = None;
    // Set when the removal's own batch already wrote the audit row.
    let mut audited = false;

    // Apply the resolution action on the reported event
    match resolution.as_str() {
        "hide" => {
            // Soft-hide the reported event
            let _ = db
                .prepare(
                    "INSERT INTO hidden_events (event_id, hidden_by, reason, created_at) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (event_id) DO NOTHING",
                )
                .bind(&[
                    js_str(&report.reported_event_id),
                    js_str(&admin_pubkey),
                    js_str(&reason),
                    js_f64(now as f64),
                ])?
                .run()
                .await;
        }
        "delete" => {
            // The target id is the reporter's first `e` tag and
            // `reported_pubkey` only their claim, so read what the row really
            // is before it goes; the admin sees what was removed. A failed read
            // is reported as nothing found and does not stop the deletion.
            let stored = match db
                .prepare("SELECT pubkey, kind FROM events WHERE id = ?1 LIMIT 1")
                .bind(&[js_str(&report.reported_event_id)])
            {
                Ok(stmt) => stmt.first::<StoredEventRow>(None).await.ok().flatten(),
                Err(_) => None,
            };
            match plan {
                Some(RemovalPlan::Decision { record }) => {
                    // Redaction, tombstones and DELETE in one D1 batch
                    // (one transaction); each step after the redaction acts
                    // only if the row records the removal.
                    match remove_decision(&db, &report.reported_event_id, &record, now).await {
                        Ok(done) if done.redacted || done.deleted => {
                            deletion = Some(DeletionRecord::decision(
                                &report.reported_event_id,
                                stored.map(|r| (r.pubkey, r.kind as u64)),
                                &done,
                                json!({ "moderationAction": body.moderation_action }),
                            ));
                        }
                        Ok(_) if already_removed(&db, &report.reported_event_id).await => {
                            // Another moderator removed it first (a race): the
                            // first removal stands and this one changed nothing.
                            deletion =
                                Some(DeletionRecord::already_removed(&report.reported_event_id));
                        }
                        Ok(_) => {
                            // The redaction matched no row: nothing was
                            // removed, so the report stays pending.
                            return json_response(
                                env,
                                &nothing_removed_reply(
                                    &report.reported_event_id,
                                    crate::governance_evidence::EVIDENCE_DECISION_KEPT,
                                ),
                                NOTHING_REMOVED_STATUS,
                            );
                        }
                        Err(e) => {
                            worker::console_error!(
                                "report delete of {}: the removal batch did not run: {e}",
                                report.reported_event_id
                            );
                            return json_response(env, &removal_did_not_run_reply(), 503);
                        }
                    }
                }
                Some(RemovalPlan::AlreadyRemoved) => {
                    deletion = Some(DeletionRecord::already_removed(&report.reported_event_id));
                }
                Some(RemovalPlan::NoCopy { governance }) => {
                    // No stored envelope and no copy of the content: there is
                    // nothing to remove, and the report stays pending.
                    return json_response(
                        env,
                        &nothing_removed_reply(
                            &report.reported_event_id,
                            governance
                                .unwrap_or(crate::governance_evidence::EVIDENCE_DECISION_NO_COPY),
                        ),
                        NOTHING_REMOVED_STATUS,
                    );
                }
                Some(RemovalPlan::KanbanApproval { request_event_id }) => {
                    // A spent kanban approval from before kanban approvals
                    // joined their case: no decision row to redact, and
                    // `kanban_move_approvals` has no column for a removal
                    // record. The event is tombstoned and deleted; the move's
                    // record stays in `kanban_move_approvals`, and the
                    // moderator's attestation is kept in the audit log row.
                    let tombstoned = crate::tombstone_before_delete(
                        &db,
                        crate::TombstoneTarget::Event(&report.reported_event_id),
                        now,
                    )
                    .await;
                    let record = DeletionRecord {
                        event_id: report.reported_event_id.clone(),
                        stored: stored.map(|r| (r.pubkey, r.kind as u64)),
                        tombstoned,
                        delete_error: None,
                        governance: Some(EVIDENCE_KANBAN_APPROVAL_REMOVED),
                        attestation: Some(json!({
                            "kanbanApprovalRequest": request_event_id,
                            "moderationAction": body.moderation_action,
                        })),
                        already_removed: false,
                    };
                    // The audit row holds the only copy of the attestation,
                    // so it is written with the DELETE or neither is.
                    let statements = kanban_removal_statements(
                        &record,
                        &admin_pubkey,
                        new_status,
                        &report.reported_pubkey,
                        report_id as u64,
                        &reason,
                        now,
                    );
                    match run_batch(&db, statements).await {
                        Ok(changes) if changes.first().is_some_and(|n| *n > 0) => {
                            audited = true;
                            deletion = Some(record);
                        }
                        Ok(_) => {
                            return json_response(
                                env,
                                &nothing_removed_reply(
                                    &report.reported_event_id,
                                    EVIDENCE_KANBAN_APPROVAL_KEPT,
                                ),
                                NOTHING_REMOVED_STATUS,
                            );
                        }
                        Err(e) => {
                            worker::console_error!(
                                "report delete of {}: the removal batch did not run: {e}",
                                report.reported_event_id
                            );
                            return json_response(env, &removal_did_not_run_reply(), 503);
                        }
                    }
                }
                Some(RemovalPlan::Plain { governance }) => {
                    // A moderator's decision that the content goes: tombstone
                    // it under that real author, so it cannot be published
                    // again. Fails open.
                    let tombstoned = crate::tombstone_before_delete(
                        &db,
                        crate::TombstoneTarget::Event(&report.reported_event_id),
                        now,
                    )
                    .await;
                    let run = db
                        .prepare("DELETE FROM events WHERE id = ?1")
                        .bind(&[js_str(&report.reported_event_id)])?
                        .run()
                        .await;
                    // Claim a removal only when the DELETE ran.
                    match DeletionRecord::plain(
                        &report.reported_event_id,
                        stored.map(|r| (r.pubkey, r.kind as u64)),
                        tombstoned,
                        run.err().map(|e| e.to_string()),
                        governance,
                    ) {
                        Ok(record) => deletion = Some(record),
                        Err(reply) => {
                            worker::console_error!(
                                "report delete of {}: the DELETE failed: {}",
                                report.reported_event_id,
                                reply["deleteError"]
                            );
                            return json_response(env, &reply, 503);
                        }
                    }
                }
                None => {}
            }
        }
        _ => {
            // "dismiss" -- no action on the content
        }
    }

    // Update the report, once its action has run.
    db.prepare(
        "UPDATE reports SET status = ?1, resolved_by = ?2, resolution = ?3, resolved_at = ?4 WHERE id = ?5",
    )
    .bind(&[
        js_str(new_status),
        js_str(&admin_pubkey),
        js_str(&resolution),
        js_f64(now as f64),
        js_f64(report_id),
    ])?
    .run()
    .await?;

    // Log to admin audit trail
    let action = match resolution.as_str() {
        "dismiss" => "report_dismiss",
        _ => "report_resolve",
    };

    // A deletion names the real author where the row was found, and records
    // the reporter's claim beside it in the details.
    let details = deletion.as_ref().map(|d| {
        d.audit_details(new_status, &report.reported_pubkey)
            .to_string()
    });
    let audit_target = deletion
        .as_ref()
        .and_then(|d| d.stored.as_ref().map(|(author, _)| author.as_str()))
        .unwrap_or(&report.reported_pubkey);

    if !audited {
        let _ = audit::log_admin_action(
            env,
            &admin_pubkey,
            action,
            Some(audit_target),
            Some(&format!("{}", report_id as u64)),
            Some("pending"),
            Some(details.as_deref().unwrap_or(new_status)),
            if reason.is_empty() {
                None
            } else {
                Some(&reason)
            },
        )
        .await;
    }

    let mut body = json!({ "success": true, "resolution": resolution });
    if let (Some(d), Some(fields)) = (&deletion, body.as_object_mut()) {
        fields.extend(d.outcome_fields());
    }
    json_response(env, &body, 200)
}

/// What a report "delete" will do, decided before anything changes.
#[derive(Debug, Clone, PartialEq)]
enum RemovalPlan {
    /// Not a decision with a decision row: the tombstone, then the DELETE.
    /// `governance` names a held request or admitted appeal (no copy kept).
    Plain { governance: Option<&'static str> },
    /// A decision row with no copy of the content to redact (already
    /// redacted, or never kept) and no stored envelope to read it from:
    /// nothing can be removed.
    NoCopy { governance: Option<&'static str> },
    /// A decision with a decision row: one batch, with this redacted record.
    Decision { record: String },
    /// A decision whose row already records a moderator's removal: the first
    /// removal stands; nothing is changed, and the report is resolved.
    AlreadyRemoved,
    /// A 31403 with no decision row that admitted a kanban card move (from
    /// before kanban approvals joined their case): needs the moderator's
    /// attestation, then the tombstone and the DELETE; the attestation is
    /// kept in the audit log. `request_event_id` is the approval request
    /// whose `kanban_move_approvals` row names it.
    KanbanApproval { request_event_id: String },
}

impl RemovalPlan {
    /// Whether the removal needs the moderator's signed attestation.
    fn needs_attestation(&self) -> bool {
        matches!(
            self,
            RemovalPlan::Decision { .. } | RemovalPlan::KanbanApproval { .. }
        )
    }
}

/// What the route reads about a target before it plans its removal.
#[derive(Debug, Clone, Default)]
struct RemovalFacts {
    /// [`crate::governance_evidence::EVIDENCE_KIND_SQL`]: `decision`,
    /// `request`, or `None` when it is not governance evidence (or not stored).
    what: Option<String>,
    /// Whether a decision row is keyed by the id.
    has_row: bool,
    /// The approval request of a `kanban_move_approvals` row that names the id
    /// as its decision.
    kanban_request: Option<String>,
    /// The stored event.
    stored: Option<nostr_bbs_core::event::NostrEvent>,
    /// The decision row's kept text (`signed_event`).
    kept: Option<String>,
}

/// The kanban approval request whose spent approval names the 31403 `?1` as
/// the decision that admitted the move. Binds `?1` the event id.
pub(crate) const KANBAN_APPROVAL_FOR_DECISION_SQL: &str =
    "SELECT request_event_id FROM kanban_move_approvals WHERE decision_event_id = ?1 LIMIT 1";

/// The plan for `event_id` from what was read. A 31403 that is evidence but
/// has no decision row is not planned as a decision (there is no row to
/// redact): a spent kanban approval is [`RemovalPlan::KanbanApproval`], and
/// any other is a plain removal that keeps no copy.
fn plan_from(
    facts: RemovalFacts,
    event_id: &str,
    admin: &str,
    now: u64,
    attestation: Option<&nostr_bbs_core::event::NostrEvent>,
) -> RemovalPlan {
    use crate::governance_evidence as ge;
    let decision = match facts.what.as_deref() {
        Some("decision") if facts.has_row => true,
        Some("decision") => {
            return match facts.kanban_request {
                Some(request_event_id) => RemovalPlan::KanbanApproval { request_event_id },
                None => RemovalPlan::Plain {
                    governance: Some(EVIDENCE_DECISION_WITHOUT_ROW),
                },
            }
        }
        Some(_) => {
            return RemovalPlan::Plain {
                governance: Some(ge::EVIDENCE_REQUEST_REMOVED),
            }
        }
        // An orphan (a decision in force not stored) has a row but no
        // `events` row.
        None => facts.has_row,
    };
    if !decision {
        return RemovalPlan::Plain { governance: None };
    }
    if facts.stored.is_none()
        && facts
            .kept
            .as_deref()
            .is_some_and(|t| records_removal_of(t, event_id))
    {
        return RemovalPlan::AlreadyRemoved;
    }
    let source = facts.stored.or_else(|| {
        facts
            .kept
            .and_then(|t| serde_json::from_str::<nostr_bbs_core::event::NostrEvent>(&t).ok())
            .filter(|kept| kept.id == event_id)
    });
    match source {
        Some(event) => RemovalPlan::Decision {
            record: ge::redacted_envelope_attested(
                &event,
                admin,
                now,
                ge::ROUTE_REPORT_DELETE,
                attestation,
            ),
        },
        None => RemovalPlan::NoCopy {
            governance: Some(ge::EVIDENCE_DECISION_NO_COPY),
        },
    }
}

/// Whether `record` (a decision row's kept text) is the removal record of
/// `event_id`.
fn records_removal_of(record: &str, event_id: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(record).is_ok_and(|v| {
        v.get("id").and_then(serde_json::Value::as_str) == Some(event_id)
            && v.get(crate::governance_evidence::REMOVED_KEY)
                .is_some_and(serde_json::Value::is_object)
    })
}

/// Whether the decision row of `event_id` already records a removal
/// ([`crate::governance_evidence::ALREADY_REMOVED_SQL`]). A failed read is
/// `false`: the route then answers that nothing was removed.
async fn already_removed(db: &worker::D1Database, event_id: &str) -> bool {
    #[derive(Deserialize)]
    struct Found {
        found: f64,
    }
    let Ok(stmt) = db
        .prepare(crate::governance_evidence::ALREADY_REMOVED_SQL)
        .bind(&[js_str(event_id)])
    else {
        return false;
    };
    matches!(stmt.first::<Found>(None).await, Ok(Some(f)) if f.found != 0.0)
}

/// Read what `event_id` is: a lookup that fails is an error, and the caller
/// removes nothing. A decision with a decision row is planned as one batch
/// with its redacted record.
async fn plan_removal(
    db: &worker::D1Database,
    event_id: &str,
    admin: &str,
    now: u64,
    attestation: Option<&nostr_bbs_core::event::NostrEvent>,
) -> std::result::Result<RemovalPlan, String> {
    use crate::governance_evidence as ge;
    #[derive(Deserialize)]
    struct What {
        what: String,
    }
    #[derive(Deserialize)]
    struct Found {
        found: f64,
    }
    #[derive(Deserialize)]
    struct Kept {
        signed_event: Option<String>,
    }
    #[derive(Deserialize)]
    struct Kanban {
        request_event_id: String,
    }
    let e = |e: worker::Error| e.to_string();
    let bind = || [js_str(event_id)];
    let what = db
        .prepare(ge::EVIDENCE_KIND_SQL)
        .bind(&bind())
        .map_err(e)?
        .first::<What>(None)
        .await
        .map_err(e)?
        .map(|w| w.what);
    let has_row = db
        .prepare(ge::HAS_DECISION_ROW_SQL)
        .bind(&bind())
        .map_err(e)?
        .first::<Found>(None)
        .await
        .map_err(e)?
        .is_some_and(|f| f.found != 0.0);
    let kanban_request = if what.as_deref() == Some("decision") && !has_row {
        db.prepare(KANBAN_APPROVAL_FOR_DECISION_SQL)
            .bind(&bind())
            .map_err(e)?
            .first::<Kanban>(None)
            .await
            .map_err(e)?
            .map(|k| k.request_event_id)
    } else {
        None
    };
    let (stored, kept) = if has_row {
        let stored = db
            .prepare(
                "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events WHERE id = ?1",
            )
            .bind(&bind())
            .map_err(e)?
            .first::<crate::relay_do::EventRow>(None)
            .await
            .map_err(e)?
            .and_then(|r| r.into_nostr_event());
        let kept = if stored.is_none() {
            db.prepare(ge::DECISION_SIGNED_EVENT_SQL)
                .bind(&bind())
                .map_err(e)?
                .first::<Kept>(None)
                .await
                .map_err(e)?
                .and_then(|k| k.signed_event)
        } else {
            None
        };
        (stored, kept)
    } else {
        (None, None)
    };
    Ok(plan_from(
        RemovalFacts {
            what,
            has_row,
            kanban_request,
            stored,
            kept,
        },
        event_id,
        admin,
        now,
        attestation,
    ))
}

/// A spent kanban approval (a 31403 from before kanban approvals joined their
/// case, so no decision row) removed for its content.
pub(crate) const EVIDENCE_KANBAN_APPROVAL_REMOVED: &str =
    "a kanban approval that admitted a card move: deleted and tombstoned, no copy kept; \
     kanban_move_approvals keeps the move's record and the audit log keeps the attestation";
/// A spent kanban approval whose DELETE removed nothing (it was not stored).
pub(crate) const EVIDENCE_KANBAN_APPROVAL_KEPT: &str =
    "a kanban approval that admitted a card move, not stored: nothing to delete";
/// A 31403 that has taken effect with no decision row and no kanban move.
pub(crate) const EVIDENCE_DECISION_WITHOUT_ROW: &str =
    "a governance decision with no decision row: deleted and tombstoned, no copy kept";

/// The status a report "delete" answers when it removed nothing; the report
/// stays pending.
const NOTHING_REMOVED_STATUS: u16 = 409;

/// The `error` of a report "delete" that removed nothing.
pub(crate) const NOTHING_REMOVED: &str = "nothing_removed";

/// The reply of a report "delete" that removed nothing (with
/// [`NOTHING_REMOVED_STATUS`]): what the target was, and that the report is
/// still pending.
fn nothing_removed_reply(event_id: &str, governance: &str) -> serde_json::Value {
    json!({
        "success": false,
        "error": NOTHING_REMOVED,
        "detail": "nothing was removed and the report is still pending; dismiss it, or remove the content by hand",
        "eventId": event_id,
        "removed": null,
        "governanceEvidence": governance,
    })
}

/// The reply (`503`) of a "delete" whose statements did not run.
fn removal_did_not_run_reply() -> serde_json::Value {
    json!({
        "error": "the removal did not run; nothing was removed and \
                  the report is still pending; retry",
    })
}

/// The one batch that removes a spent kanban approval: the DELETE, then its
/// audit row, which holds the only copy of the moderator's attestation. The
/// row is written only if the DELETE removed something, and D1 undoes the
/// DELETE if the row cannot be written.
fn kanban_removal_statements(
    record: &DeletionRecord,
    admin: &str,
    status: &str,
    reported_pubkey: &str,
    report_id: u64,
    reason: &str,
    now: u64,
) -> Vec<(&'static str, Vec<crate::relay_do::decision_gate::Bind>)> {
    use crate::relay_do::decision_gate::Bind;
    let text = |s: &str| Bind::Text(s.to_string());
    let target = record
        .stored
        .as_ref()
        .map_or(reported_pubkey, |(author, _)| author.as_str());
    vec![
        (
            "DELETE FROM events WHERE id = ?1",
            vec![text(&record.event_id)],
        ),
        (
            audit::ADMIN_LOG_IF_CHANGED_SQL,
            vec![
                text(admin),
                text("report_resolve"),
                text(target),
                text(&report_id.to_string()),
                text("pending"),
                text(&record.audit_details(status, reported_pubkey).to_string()),
                Bind::OptText((!reason.is_empty()).then(|| reason.to_string())),
                Bind::Number(now as f64),
            ],
        ),
    ]
}

/// Run `statements` as one D1 batch (one transaction): the rows each changed,
/// or `Err` when the batch did not run (nothing changed).
async fn run_batch(
    db: &worker::D1Database,
    statements: Vec<(&'static str, Vec<crate::relay_do::decision_gate::Bind>)>,
) -> std::result::Result<Vec<usize>, String> {
    let mut prepared = Vec::new();
    for (sql, binds) in statements {
        let binds: Vec<JsValue> = binds
            .iter()
            .map(crate::relay_do::decision_gate::js)
            .collect();
        prepared.push(db.prepare(sql).bind(&binds).map_err(|e| e.to_string())?);
    }
    let results = db.batch(prepared).await.map_err(|e| e.to_string())?;
    if let Some(failed) = results.iter().find(|r| !r.success()) {
        return Err(failed.error().unwrap_or_else(|| "batch failed".into()));
    }
    Ok(results
        .iter()
        .map(|r| r.meta().ok().flatten().and_then(|m| m.changes).unwrap_or(0))
        .collect())
}

/// What the removal batch did.
struct RemovalDone {
    redacted: bool,
    tombstoned: bool,
    /// The stored envelope went.
    deleted: bool,
}

/// Run [`crate::governance_evidence::decision_removal_statements`] as one D1
/// batch. `Err` when the batch did not run (nothing changed).
async fn remove_decision(
    db: &worker::D1Database,
    event_id: &str,
    record: &str,
    now: u64,
) -> std::result::Result<RemovalDone, String> {
    let statements = crate::governance_evidence::decision_removal_statements(event_id, record, now);
    let changes = run_batch(db, statements).await?;
    let changed = |i: usize| changes.get(i).copied().unwrap_or(0) > 0;
    Ok(RemovalDone {
        redacted: changed(0),
        tombstoned: changed(1) || changed(2),
        deleted: changed(3),
    })
}

#[derive(Deserialize)]
struct StoredEventRow {
    pubkey: String,
    kind: f64,
}

/// What a report resolved as "delete" did.
#[derive(Debug, Clone, PartialEq)]
struct DeletionRecord {
    /// The id the report named.
    event_id: String,
    /// The stored row's real `(author, kind)`, or `None` when no row was found.
    stored: Option<(String, u64)>,
    /// Whether every tombstone statement ran.
    tombstoned: bool,
    /// The DELETE's error, when it failed.
    delete_error: Option<String>,
    /// What governance evidence the target was, and what is kept of it.
    governance: Option<&'static str>,
    /// For a removal whose record is not kept in a decision row (a spent
    /// kanban approval): the moderator's attestation and what it names, kept
    /// in the audit log row only.
    attestation: Option<serde_json::Value>,
    /// The decision was already removed by an earlier removal; this one
    /// changed nothing.
    already_removed: bool,
}

impl DeletionRecord {
    /// The record of a "delete" that found the decision already removed.
    fn already_removed(event_id: &str) -> Self {
        DeletionRecord {
            event_id: event_id.to_string(),
            stored: None,
            tombstoned: false,
            delete_error: None,
            governance: Some(crate::governance_evidence::EVIDENCE_DECISION_ALREADY_REMOVED),
            attestation: None,
            already_removed: true,
        }
    }
}

impl DeletionRecord {
    /// The record of a removal batch that changed something: the decision was
    /// redacted, or it had been removed before and was stored again since by a
    /// delivery that was under way, and this removed the copy. The row keeps
    /// the first attestation, so the second one goes to the audit row.
    fn decision(
        event_id: &str,
        stored: Option<(String, u64)>,
        done: &RemovalDone,
        attestation: serde_json::Value,
    ) -> Self {
        use crate::governance_evidence::{
            EVIDENCE_DECISION_COPY_REMOVED, EVIDENCE_DECISION_REDACTED,
        };
        DeletionRecord {
            event_id: event_id.to_string(),
            stored,
            tombstoned: done.tombstoned || !done.redacted,
            delete_error: None,
            governance: Some(if done.redacted {
                EVIDENCE_DECISION_REDACTED
            } else {
                EVIDENCE_DECISION_COPY_REMOVED
            }),
            attestation: (!done.redacted).then_some(attestation),
            already_removed: false,
        }
    }

    /// The record of a plain DELETE, or the `503` reply when it failed: the
    /// content is still stored, so the report must stay pending.
    fn plain(
        event_id: &str,
        stored: Option<(String, u64)>,
        tombstoned: bool,
        delete_error: Option<String>,
        governance: Option<&'static str>,
    ) -> std::result::Result<Self, serde_json::Value> {
        if let Some(error) = delete_error {
            let mut reply = removal_did_not_run_reply();
            reply["deleteError"] = json!(error);
            return Err(reply);
        }
        Ok(DeletionRecord {
            event_id: event_id.to_string(),
            stored,
            tombstoned,
            delete_error: None,
            governance,
            attestation: None,
            already_removed: false,
        })
    }

    /// `removed`: the row actually deleted, or `null` when no row was found or
    /// the DELETE failed.
    fn removed_json(&self) -> serde_json::Value {
        match (&self.stored, &self.delete_error) {
            (Some((author, kind)), None) => {
                json!({ "id": self.event_id, "author": author, "kind": kind })
            }
            _ => serde_json::Value::Null,
        }
    }

    /// The fields a deletion adds to the reply: `removed`, `tombstoned`, and
    /// `deleteError` when the DELETE failed.
    fn outcome_fields(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut fields = serde_json::Map::new();
        fields.insert("removed".into(), self.removed_json());
        fields.insert("tombstoned".into(), json!(self.tombstoned));
        if let Some(e) = &self.delete_error {
            fields.insert("deleteError".into(), json!(e));
        }
        if let Some(g) = self.governance {
            fields.insert("governanceEvidence".into(), json!(g));
        }
        if self.already_removed {
            fields.insert("alreadyRemoved".into(), json!(true));
        }
        fields
    }

    /// The `admin_log.new_value` details for a deletion: the reply's fields
    /// plus the resolution status and the reporter's claimed author.
    fn audit_details(&self, status: &str, reported_pubkey: &str) -> serde_json::Value {
        let mut fields = self.outcome_fields();
        fields.insert("status".into(), json!(status));
        fields.insert("reportedPubkey".into(), json!(reported_pubkey));
        if let Some(a) = &self.attestation {
            fields.insert("attestation".into(), a.clone());
        }
        serde_json::Value::Object(fields)
    }
}

#[cfg(test)]
mod deletion_record_tests {
    use super::*;

    #[test]
    fn a_found_row_reports_its_real_author_and_kind() {
        let d = DeletionRecord {
            event_id: "e1".into(),
            stored: Some(("real".into(), 30023)),
            tombstoned: true,
            delete_error: None,
            governance: None,
            attestation: None,
            already_removed: false,
        };
        assert_eq!(
            d.removed_json(),
            json!({ "id": "e1", "author": "real", "kind": 30023 })
        );
        assert_eq!(
            d.audit_details("resolved_approve", "claimed"),
            json!({
                "status": "resolved_approve",
                "removed": { "id": "e1", "author": "real", "kind": 30023 },
                "reportedPubkey": "claimed",
                "tombstoned": true,
            })
        );
    }

    #[test]
    fn a_missing_row_reports_nothing_removed() {
        let d = DeletionRecord {
            event_id: "e1".into(),
            stored: None,
            tombstoned: false,
            delete_error: None,
            governance: None,
            attestation: None,
            already_removed: false,
        };
        assert!(d.removed_json().is_null());
        assert_eq!(
            d.audit_details("resolved_approve", "claimed")["removed"],
            serde_json::Value::Null
        );
        assert!(!d.outcome_fields().contains_key("deleteError"));
    }

    #[test]
    fn a_failed_delete_claims_no_removal_and_says_why() {
        let d = DeletionRecord {
            event_id: "e1".into(),
            stored: Some(("real".into(), 1)),
            tombstoned: true,
            delete_error: Some("D1_ERROR: busy".into()),
            governance: None,
            attestation: None,
            already_removed: false,
        };
        assert!(d.removed_json().is_null());
        assert_eq!(
            serde_json::Value::Object(d.outcome_fields()),
            json!({ "removed": null, "tombstoned": true, "deleteError": "D1_ERROR: busy" })
        );
        let audit = d.audit_details("resolved_approve", "claimed");
        assert_eq!(audit["removed"], serde_json::Value::Null);
        assert_eq!(audit["deleteError"], "D1_ERROR: busy");
    }
}

#[cfg(test)]
mod removal_plan_tests {
    use super::*;
    use crate::relay_do::decision_gate::GovernanceIo;
    use crate::relay_do::governance_harness::{
        block_on, d1_batch, sign, tag, Relay, AGENT, DECIDER,
    };
    use nostr_bbs_core::governance;
    use rusqlite::{params, OptionalExtension};

    const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;

    /// What the route reads, over the harness, with the route's own SQL.
    fn facts(relay: &Relay, id: &str) -> RemovalFacts {
        use crate::governance_evidence as ge;
        let c = &relay.conn;
        let what = c
            .query_row(ge::EVIDENCE_KIND_SQL, [id], |r| r.get::<_, String>(0))
            .optional()
            .unwrap();
        let has_row = c
            .query_row(ge::HAS_DECISION_ROW_SQL, [id], |r| r.get::<_, i64>(0))
            .unwrap()
            != 0;
        let kanban_request = c
            .query_row(KANBAN_APPROVAL_FOR_DECISION_SQL, [id], |r| r.get(0))
            .optional()
            .unwrap();
        RemovalFacts {
            what,
            has_row,
            kanban_request,
            stored: None,
            kept: None,
        }
    }

    /// A kanban 31403 from before kanban approvals joined their case (a
    /// random `d`, so no decision row) whose approval admitted a card move.
    fn legacy_kanban_approval() -> (Relay, NostrEvent, NostrEvent) {
        let relay = Relay::new();
        let admin_log = crate::ENSURE_CREATE_STMTS
            .iter()
            .find(|sql| sql.contains("EXISTS admin_log"))
            .unwrap();
        relay.conn.execute(admin_log, []).unwrap();
        let request = sign(
            AGENT,
            governance::KIND_ACTION_REQUEST,
            50,
            vec![tag(&["d", "kanban-legacy-req"]), tag(&["k", "30302"])],
            "{}",
        );
        let approval = sign(
            DECIDER,
            governance::KIND_ACTION_RESPONSE,
            60,
            vec![tag(&["d", "kanban-random-7f3a"]), tag(&["e", &request.id])],
            APPROVE,
        );
        for e in [&request, &approval] {
            block_on(GovernanceIo::store_event(&relay, e));
        }
        relay
            .conn
            .execute(
                "INSERT INTO kanban_move_approvals (request_event_id, board, card_d, target_col, \
                 decision_event_id, card_event_id, gate_mode, consumed_at) \
                 VALUES (?1, 'board', 'card', 'done', ?2, ?3, 'enforce', 70)",
                params![request.id, approval.id, "c".repeat(64)],
            )
            .unwrap();
        (relay, request, approval)
    }

    use nostr_bbs_core::event::NostrEvent;

    /// The route's batch for `approval`, with an attestation to keep.
    fn removal(
        approval: &NostrEvent,
        request: &NostrEvent,
    ) -> Vec<(&'static str, Vec<crate::relay_do::decision_gate::Bind>)> {
        let record = DeletionRecord {
            event_id: approval.id.clone(),
            stored: Some((approval.pubkey.clone(), approval.kind)),
            tombstoned: true,
            delete_error: None,
            governance: Some(EVIDENCE_KANBAN_APPROVAL_REMOVED),
            attestation: Some(json!({
                "kanbanApprovalRequest": request.id,
                "moderationAction": { "sig": "the attestation" },
            })),
            already_removed: false,
        };
        kanban_removal_statements(&record, "admin", "resolved_approve", "claimed", 7, "", 900)
    }

    /// The audit row holds the only copy of the attestation. It used to be
    /// written on its own after the DELETE, and a failure was ignored: the
    /// approval was gone and the proof of who removed it with it.
    #[test]
    fn a_kanban_approval_is_deleted_only_together_with_its_attestation() {
        let (relay, request, approval) = legacy_kanban_approval();
        // The audit row cannot be written: nothing is deleted.
        relay
            .conn
            .execute_batch("ALTER TABLE admin_log RENAME TO away")
            .unwrap();
        assert!(d1_batch(&relay.conn, removal(&approval, &request)).is_err());
        assert!(relay.stored(&approval.id));

        relay
            .conn
            .execute_batch("ALTER TABLE away RENAME TO admin_log")
            .unwrap();
        assert_eq!(
            d1_batch(&relay.conn, removal(&approval, &request)).unwrap(),
            vec![1, 1]
        );
        assert!(!relay.stored(&approval.id));
        let kept: String = relay
            .conn
            .query_row(
                "SELECT json_extract(new_value, '$.attestation.moderationAction.sig') \
                 FROM admin_log WHERE action = 'report_resolve' AND target_id = '7'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, "the attestation");
        // Nothing left to delete: no second row claims a removal.
        assert_eq!(
            d1_batch(&relay.conn, removal(&approval, &request)).unwrap(),
            vec![0, 0]
        );
    }

    /// A spent legacy kanban approval used to be planned as a decision; the
    /// batch matched no row ([0, 0, 0, 0]), the route answered 200 and closed
    /// the report, and no route could remove it. It is now planned as an
    /// attested removal: tombstone and DELETE, the move's record kept.
    #[test]
    fn a_spent_legacy_kanban_approval_is_removable_with_an_attestation() {
        let (relay, request, approval) = legacy_kanban_approval();
        // What the decision batch did to it: nothing.
        let record = crate::governance_evidence::redacted_envelope(
            &approval,
            "admin",
            900,
            crate::governance_evidence::ROUTE_REPORT_DELETE,
        );
        assert_eq!(
            d1_batch(
                &relay.conn,
                crate::governance_evidence::decision_removal_statements(&approval.id, &record, 900)
            )
            .unwrap(),
            vec![0, 0, 0, 0]
        );
        let plan = plan_from(
            facts(&relay, &approval.id),
            &approval.id,
            "admin",
            900,
            None,
        );
        assert_eq!(
            plan,
            RemovalPlan::KanbanApproval {
                request_event_id: request.id.clone()
            }
        );
        assert!(plan.needs_attestation());
        // The route's removal for it: the tombstones, then the DELETE.
        for sql in [
            crate::TOMBSTONE_EVENT_ROW_SQL,
            crate::TOMBSTONE_EVENT_ROW_ADDRESS_SQL,
        ] {
            relay.conn.execute(sql, params![approval.id, 900]).unwrap();
        }
        assert_eq!(
            d1_batch(&relay.conn, removal(&approval, &request)).unwrap(),
            vec![1, 1]
        );
        assert!(!relay.stored(&approval.id));
        let tombstoned: i64 = relay
            .conn
            .query_row(
                crate::IS_DELETED_ID_SQL,
                params![approval.id, approval.pubkey],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tombstoned, 1, "a resend would be stored again");
        let kept: i64 = relay
            .conn
            .query_row(
                "SELECT count(*) FROM kanban_move_approvals WHERE decision_event_id = ?1",
                [&approval.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, 1, "the move's record stays");
    }

    #[test]
    fn a_decision_with_no_row_and_no_kanban_move_is_a_plain_removal() {
        let facts = RemovalFacts {
            what: Some("decision".into()),
            ..Default::default()
        };
        assert_eq!(
            plan_from(facts, "x", "admin", 1, None),
            RemovalPlan::Plain {
                governance: Some(EVIDENCE_DECISION_WITHOUT_ROW)
            }
        );
        // A decision row with no copy and nothing stored: nothing to remove.
        let facts = RemovalFacts {
            has_row: true,
            ..Default::default()
        };
        assert_eq!(
            plan_from(facts, "x", "admin", 1, None),
            RemovalPlan::NoCopy {
                governance: Some(crate::governance_evidence::EVIDENCE_DECISION_NO_COPY)
            }
        );
    }

    /// A copy stored again after a removal is removed too, and the second
    /// moderator's attestation is kept, as the row holds only the first.
    #[test]
    fn removing_a_copy_is_told_apart_from_the_first_removal() {
        let of = |redacted| {
            let done = RemovalDone {
                redacted,
                tombstoned: redacted,
                deleted: true,
            };
            let d = DeletionRecord::decision("e1", None, &done, json!({ "a": 1 }));
            assert!(d.tombstoned && !d.already_removed && d.delete_error.is_none());
            (d.governance.unwrap(), d.attestation)
        };
        use crate::governance_evidence as g;
        assert_eq!(of(true), (g::EVIDENCE_DECISION_REDACTED, None));
        assert_eq!(
            of(false),
            (g::EVIDENCE_DECISION_COPY_REMOVED, Some(json!({ "a": 1 })))
        );
    }

    /// A "delete" that removed nothing answers a non-success status and says
    /// the report is still pending (it used to answer 200 `success: true` and
    /// close the report).
    #[test]
    fn a_report_delete_that_removed_nothing_is_not_a_success() {
        assert_eq!(NOTHING_REMOVED_STATUS, 409);
        // A DELETE that failed used to answer 200 and close the report while
        // the content was still served.
        let plain = |error: Option<&str>| {
            DeletionRecord::plain("e1", None, true, error.map(Into::into), None)
        };
        assert!(plain(None).is_ok_and(|r| r.tombstoned && !r.already_removed));
        let reply = plain(Some("D1_ERROR: busy")).unwrap_err();
        assert_eq!(reply["deleteError"], "D1_ERROR: busy");
        assert!(reply["error"].as_str().unwrap().contains("still pending"));

        let reply = nothing_removed_reply("e1", crate::governance_evidence::EVIDENCE_DECISION_KEPT);
        assert_eq!(reply["success"], false);
        assert_eq!(reply["error"], NOTHING_REMOVED);
        assert!(reply["removed"].is_null());
        assert!(reply["detail"].as_str().unwrap().contains("still pending"));
        assert_eq!(
            reply["governanceEvidence"],
            crate::governance_evidence::EVIDENCE_DECISION_KEPT
        );
    }
}

#[cfg(test)]
mod already_removed_tests {
    use super::*;
    use crate::relay_do::governance_harness::d1_batch;

    /// A second moderator's "delete" of a removed decision: when the row's
    /// kept text is the removal record and nothing is stored, the plan is
    /// "already removed" (resolved, nothing changed), not "nothing to remove";
    /// after a race the route reads the same from the row.
    #[test]
    fn a_second_delete_is_acknowledged_as_already_removed() {
        let (relay, _, decision) = crate::relay_do::governance_evidence_tests::decided();
        let record = crate::governance_evidence::redacted_envelope(
            &decision,
            "first",
            900,
            crate::governance_evidence::ROUTE_REPORT_DELETE,
        );
        d1_batch(
            &relay.conn,
            crate::governance_evidence::decision_removal_statements(&decision.id, &record, 900),
        )
        .unwrap();
        let kept: Option<String> = relay
            .conn
            .query_row(
                crate::governance_evidence::DECISION_SIGNED_EVENT_SQL,
                [&decision.id],
                |r| r.get(0),
            )
            .unwrap();
        let facts = RemovalFacts {
            what: None,
            has_row: true,
            kept,
            ..Default::default()
        };
        assert_eq!(
            plan_from(facts, &decision.id, "second", 901, None),
            RemovalPlan::AlreadyRemoved
        );
        let found: i64 = relay
            .conn
            .query_row(
                crate::governance_evidence::ALREADY_REMOVED_SQL,
                [&decision.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, 1);
        let reply = DeletionRecord::already_removed(&decision.id).outcome_fields();
        assert_eq!(reply["alreadyRemoved"], true);
        assert!(reply["removed"].is_null());
    }
}
