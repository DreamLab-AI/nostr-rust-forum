//! A first-order kind-31403 is stored only as the decision its case takes.
//!
//! A first-order decision (a 31403 with no `supersedes` tag) used to be
//! checked before storage only for its admission (admin, or a delegated
//! reviewer), its binding (it cites the request its case holds) and its
//! rationale. Everything else its projection checks ran after the event had
//! been stored, acknowledged and broadcast: the case's state, the outcome, a
//! machine decider on a high case, self-review, an outcome's detail. Because a
//! 31403 is addressable by `(kind, pubkey, d)` and `d` is the case, a second
//! decision by the same signer on an already-decided case was stored and so
//! deleted the signer's earlier 31403 on the case, the decision in force,
//! whose projection row survived; and of two decisions racing on an open case
//! both were stored though only one was projected.
//!
//! Now, in the order the handler runs them:
//!
//! 1. [`admit`] runs every check the projection makes, before storage: the
//!    core rule [`governance::first_order_decision_refusal`] (the case is open
//!    to a decision, a recognised outcome, a human on a high case, no
//!    self-review, a complete outcome, a forward share move) against the case
//!    as it is, then that the decision was signed before the proposal expired
//!    ([`governance::expired_proposal_refusal`], ADR-2013), then the
//!    projection's own plan [`plan_action_response`]. A
//!    refusal is `OK false` with a `blocked:` reason, and nothing is stored.
//!    A repeat of a decision the relay has already projected is admitted.
//! 2. [`claim`] projects the decision BEFORE storing it. The projection batch
//!    (`receipts::PROJECTION_DECISION_SQL` and the case update conditional on
//!    it) only writes while the case is still in the state the plan saw, holds
//!    the request, and has no newer decision; SQLite (D1) runs the batch as one
//!    transaction, so of two decisions racing on one open case exactly one
//!    batch changes a row. The loser is re-checked against the case as it now
//!    is and refused with the same reason a sequential loser gets
//!    ([`governance::DECISION_CASE_ALREADY_DECIDED`]), before it is stored.
//!    No column beyond the existing ones is needed: the batch that records the
//!    decision is the claim.
//! 3. [`store`] then stores the event, and only a stored decision is
//!    acknowledged. A store that fails undoes the projection
//!    ([`Undo::Decision`]: the receipt, the case's previous state and the
//!    decision row, guarded so nothing that has since built on the decision is
//!    touched) and answers `OK false`.
//!
//! The projection comes first, not the store, because storing a loser would
//! already have deleted the signer's earlier 31403 on the case, which a
//! withdrawal cannot restore. A projection with no stored event behind it (an
//! isolate lost between the batch and the store) is completed by sending the
//! same signed event again: [`admit`] recognises it by its committed receipt.
//!
//! The same module holds the D1 implementation of [`GovernanceIo`], which the
//! appeal gate (`appeal_gate`) also uses.

use async_trait::async_trait;
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::{governance, ontology_governance};
use wasm_bindgen::JsValue;

use super::broadcast::EventTreatment;
use super::decision_binding::{binds_by_request, response_binding_refusal, CaseRequest};
use super::nip_handlers::{
    plan_action_response, response_action_and_reasoning, response_admission, BrokerCaseRow,
};
use super::receipts::{self, Commit, ProjectionCommit, ReceiptCorrelation, ReceiptOutcome};
use super::storage::Stored;
use super::NostrRelayDO;

/// The case row the gates read. Binds `?1` case id.
pub(crate) const GATE_CASE_SQL: &str =
    "SELECT category, state, effective_tier, nostr_event_id, created_by, \
     from_share_state, to_share_state, assigned_to, updated_at, stale_after, \
     (SELECT e.tags FROM events e WHERE e.id = broker_cases.nostr_event_id) AS request_tags \
     FROM broker_cases WHERE id = ?1 LIMIT 1";

/// The case's latest decision, as the projection batch orders them. Binds
/// `?1` case id.
pub(crate) const LATEST_DECISION_SQL: &str = "SELECT decision_id FROM broker_decisions \
     WHERE case_id = ?1 ORDER BY decided_at DESC, decision_id DESC LIMIT 1";

/// The case of the decision projected from the event whose full id is `?1`
/// (an appeal's cited decision; the row key is a 64-bit
/// prefix of the id, so the full id is checked against the row).
pub(crate) const DECISION_CASE_SQL: &str = concat!(
    "SELECT d.case_id AS case_id FROM broker_decisions d \
     WHERE d.decision_id = 'dec-' || substr(?1, 1, 16) AND ",
    decision_row_names_event!("?1"),
    " LIMIT 1"
);

/// The delegatee a projected `delegate` decision names. Binds `?1` decision id.
pub(crate) const DECISION_DELEGATE_SQL: &str = "SELECT outcome_detail FROM broker_decisions \
     WHERE decision_id = ?1 AND outcome = 'delegate' AND outcome_detail IS NOT NULL \
     AND trim(outcome_detail) <> '' LIMIT 1";

/// The receipt stage of a signed event. Binds `?1` event id.
pub(crate) const RECEIPT_STAGE_SQL: &str =
    "SELECT stage FROM governance_receipts WHERE event_id = ?1 LIMIT 1";

/// Undo a committed first-order decision whose event could not be stored:
/// first the receipt, carrying every guard (it is still `projection-committed`
/// for this decision, the case is still in the state the decision moved it
/// to, the decision is still the case's latest and nothing supersedes it).
/// Binds `?1` event id, `?2` case id, `?3` decision id, `?4` the state the
/// decision moved the case to.
///
/// And, in the same statement, the event is not stored: a store that
/// committed but reported an error (with a read-back that did not answer)
/// used to be undone, leaving the envelope stored with no projection and the
/// case open, so a second decision could be projected and stored on it
/// (the double-failure case). An undo is conditional on the
/// thing it undoes not having taken effect.
///
/// Nor is a decision undone whose content a moderator removed before it could
/// be stored: it stands as the case's outcome, and its row is the only record
/// of the removal.
pub(crate) const DECISION_UNDO_RECEIPT_SQL: &str = "DELETE FROM governance_receipts \
     WHERE event_id = ?1 AND stage = 'projection-committed' AND decision_id = ?3 \
     AND NOT EXISTS (SELECT 1 FROM events WHERE id = ?1) \
     AND EXISTS (SELECT 1 FROM broker_cases WHERE id = ?2 AND state = ?4) \
     AND (SELECT decision_id FROM broker_decisions WHERE case_id = ?2 \
          ORDER BY decided_at DESC, decision_id DESC LIMIT 1) = ?3 \
     AND EXISTS (SELECT 1 FROM broker_decisions WHERE decision_id = ?3 AND superseded_by IS NULL \
         AND json_extract(CASE WHEN json_valid(signed_event) THEN signed_event ELSE '{}' END, \
                          '$.removed') IS NULL)";

/// Then the case's previous state, only if the receipt went. Binds `?1`
/// state, `?2` assigned_to, `?3` updated_at, `?4` case id.
pub(crate) const DECISION_UNDO_CASE_SQL: &str =
    "UPDATE broker_cases SET state = ?1, assigned_to = ?2, updated_at = ?3 \
     WHERE id = ?4 AND changes() = 1";

/// Then the decision row, only if the case went back. Binds `?1` decision id.
pub(crate) const DECISION_UNDO_ROW_SQL: &str =
    "DELETE FROM broker_decisions WHERE decision_id = ?1 AND changes() = 1";

/// Undo a committed appeal whose event could not be stored: the receipt, only
/// while it is `projection-committed`, the appeal is not stored (a store can
/// commit and still report an error), and the case is still in the state THIS
/// appeal put it in: `reopened` at this appeal's own time, with the decision
/// it cited still the case's latest. Binds `?1` event id, `?2` case id, `?3`
/// the appeal's reopening time, `?4` the cited decision id.
///
/// Guarded only on `reopened`, the undo of an appeal whose
/// store stalled across a new decision and a second, acknowledged appeal took
/// back the second appeal's reopening. A decision on the reopened case makes
/// it the latest, so the cited decision is no longer, and the undo refuses.
pub(crate) const APPEAL_UNDO_RECEIPT_SQL: &str = "DELETE FROM governance_receipts \
     WHERE event_id = ?1 AND stage = 'projection-committed' \
     AND NOT EXISTS (SELECT 1 FROM events WHERE id = ?1) \
     AND EXISTS (SELECT 1 FROM broker_cases WHERE id = ?2 AND state = 'reopened' AND updated_at = ?3) \
     AND (SELECT decision_id FROM broker_decisions WHERE case_id = ?2 \
          ORDER BY decided_at DESC, decision_id DESC LIMIT 1) = ?4";

/// Then the case's previous state. Binds `?1` state, `?2` updated_at, `?3` case.
pub(crate) const APPEAL_UNDO_CASE_SQL: &str =
    "UPDATE broker_cases SET state = ?1, updated_at = ?2 WHERE id = ?3 AND changes() = 1";

/// The reason sent when the case or a receipt could not be read (nothing is
/// stored; retryable). The same words as the binding gate's.
pub(crate) const DECISION_LOOKUP_FAILED: &str =
    "error: could not look up the decision's case; retry";

/// The reason sent when the projection did not commit for a reason the
/// checks cannot name (nothing is stored; retryable).
pub(crate) const DECISION_NOT_RECORDED: &str =
    "error: the relay could not record the decision; retry";

/// The reason sent when the store refused the event (the projection, if this
/// delivery made it, is undone).
pub(crate) const SAVE_FAILED: &str = "error: failed to save event";

/// The `broker_cases` columns the gates read.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct GateCaseRow {
    pub(crate) category: String,
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) effective_tier: Option<String>,
    pub(crate) nostr_event_id: Option<String>,
    pub(crate) created_by: String,
    pub(crate) from_share_state: Option<String>,
    pub(crate) to_share_state: Option<String>,
    #[serde(default)]
    pub(crate) assigned_to: Option<String>,
    pub(crate) updated_at: f64,
    /// When the proposal the case holds expires (ADR-2013); `None` for never.
    #[serde(default)]
    pub(crate) stale_after: Option<f64>,
    /// The tags (JSON) of the request the case holds; `None` when it is not
    /// stored.
    #[serde(default)]
    pub(crate) request_tags: Option<String>,
}

/// [`ontology_governance::decision_level_refusal`] for `event` on a case whose
/// request has `request_tags` (JSON). A request the relay no longer stores has
/// no level to compare: the consumer's own rule still stands.
pub(crate) fn level_refusal(
    event: &NostrEvent,
    request_tags: Option<&str>,
) -> Option<&'static str> {
    let tags: Vec<Vec<String>> = serde_json::from_str(request_tags?).ok()?;
    ontology_governance::decision_level_refusal(&tags, &event.content)
}

impl GateCaseRow {
    /// [`governance::expired_proposal_refusal`] for `event` on this case.
    pub(crate) fn expiry_refusal(&self, event: &NostrEvent) -> Option<&'static str> {
        governance::expired_proposal_refusal(event, self.stale_after.map(|t| t as i64))
    }

    /// The projection's view of the row.
    pub(crate) fn as_broker_row(&self) -> BrokerCaseRow {
        BrokerCaseRow {
            category: self.category.clone(),
            state: self.state.clone(),
            effective_tier: self.effective_tier.clone(),
            nostr_event_id: self.nostr_event_id.clone(),
            created_by: self.created_by.clone(),
            from_share_state: self.from_share_state.clone(),
            to_share_state: self.to_share_state.clone(),
        }
    }
}

/// A bound value of an undo statement.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Bind {
    Text(String),
    OptText(Option<String>),
    Number(f64),
}

/// A projection this delivery committed and must take back because its event
/// could not be stored.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Undo {
    /// A first-order decision.
    Decision {
        event_id: String,
        case_id: String,
        decision_id: String,
        new_state: String,
        prior_state: String,
        prior_assigned_to: Option<String>,
        prior_updated_at: f64,
    },
    /// An appeal's reopening.
    Appeal {
        event_id: String,
        case_id: String,
        prior_state: String,
        prior_updated_at: f64,
        /// The reopening's time (`updated_at` it wrote).
        at: u64,
        /// The decision the appeal cited.
        cited_decision_id: String,
    },
}

impl Undo {
    /// The statements, in batch order. Each after the first changes a row only
    /// if the one before it did, so the undo is all or nothing.
    pub(crate) fn statements(&self) -> Vec<(&'static str, Vec<Bind>)> {
        let t = |s: &str| Bind::Text(s.to_string());
        match self {
            Undo::Decision {
                event_id,
                case_id,
                decision_id,
                new_state,
                prior_state,
                prior_assigned_to,
                prior_updated_at,
            } => vec![
                (
                    DECISION_UNDO_RECEIPT_SQL,
                    vec![t(event_id), t(case_id), t(decision_id), t(new_state)],
                ),
                (
                    DECISION_UNDO_CASE_SQL,
                    vec![
                        t(prior_state),
                        Bind::OptText(prior_assigned_to.clone()),
                        Bind::Number(*prior_updated_at),
                        t(case_id),
                    ],
                ),
                (DECISION_UNDO_ROW_SQL, vec![t(decision_id)]),
            ],
            Undo::Appeal {
                event_id,
                case_id,
                prior_state,
                prior_updated_at,
                at,
                cited_decision_id,
            } => vec![
                (
                    APPEAL_UNDO_RECEIPT_SQL,
                    vec![
                        t(event_id),
                        t(case_id),
                        Bind::Number(*at as f64),
                        t(cited_decision_id),
                    ],
                ),
                (
                    APPEAL_UNDO_CASE_SQL,
                    vec![t(prior_state), Bind::Number(*prior_updated_at), t(case_id)],
                ),
            ],
        }
    }
}

/// The reads and writes the first-order decision and appeal paths need, so
/// the order in which they run them is one piece of code for the relay and
/// for its SQLite tests.
#[async_trait(?Send)]
pub(crate) trait GovernanceIo {
    /// The receipt stage of `event_id`; `Err` when the database did not answer.
    async fn receipt_stage(&self, event_id: &str) -> Result<Option<String>, ()>;
    /// The case row [`GATE_CASE_SQL`] reads.
    async fn read_case(&self, case_id: &str) -> Result<Option<GateCaseRow>, ()>;
    /// The case's latest decision id ([`LATEST_DECISION_SQL`]).
    async fn latest_decision(&self, case_id: &str) -> Result<Option<String>, ()>;
    /// The case of the decision projected from the event `event_id`
    /// ([`DECISION_CASE_SQL`]).
    async fn decision_case(&self, event_id: &str) -> Result<Option<String>, ()>;
    /// The text the decision row keyed by the 31403 `event_id` keeps
    /// (`governance_evidence::DECISION_SIGNED_EVENT_SQL`): its signed event,
    /// or the redacted record a moderator's removal left; `Ok(None)` for no
    /// row or no copy, `Err` when the database did not answer.
    async fn decision_record(&self, event_id: &str) -> Result<Option<String>, ()>;
    /// The content of the kind-31400 held at `(pubkey, d)`
    /// ([`PANEL_DEFINITION_SQL`]).
    async fn panel_definition(&self, pubkey: &str, d: &str) -> Result<Option<String>, ()>;
    /// The tags and content of every 31403 `pubkey` holds at `d`
    /// ([`HELD_RESPONSES_SQL`]).
    async fn held_responses(&self, pubkey: &str, d: &str) -> Result<Vec<HeldResponse>, ()>;
    /// Whether `pubkey` holds the `reviewer` role.
    async fn reviewer(&self, pubkey: &str) -> bool;
    /// Whether an admin has delegated `case_id` to `pubkey`.
    async fn delegated(&self, case_id: &str, pubkey: &str) -> bool;
    /// The request the case holds.
    async fn held_request(&self, case_id: &str) -> CaseRequest;
    /// The case's effective tier, when it has one.
    async fn effective_tier(&self, case_id: &str) -> Option<governance::RiskTier>;
    /// Run the ADR-2010 stage machine with this commit.
    async fn commit(&self, correlation: &ReceiptCorrelation, commit: Commit<'_>) -> ReceiptOutcome;
    /// Run an undo batch: whether its first statement changed a row.
    async fn undo(&self, undo: &Undo) -> bool;
    /// Store the event as the addressable kind it is.
    async fn store_event(&self, event: &NostrEvent) -> Stored;
    /// Whether the event is stored (`None` when the database did not answer).
    async fn holds_event(&self, event_id: &str) -> Option<bool>;
    /// Record why a refused event's receipt did not commit (best effort).
    async fn note_refusal(&self, event_id: &str, reason: &str);
    /// The delegatee of the projected `delegate` decision `decision_id`
    /// ([`DECISION_DELEGATE_SQL`]); `None` for another outcome, or when the
    /// database did not answer.
    async fn decision_delegate(&self, decision_id: &str) -> Option<String>;
    /// Record an admin's `Delegate{to}` (FR6.2; best effort).
    async fn record_delegation(
        &self,
        case_id: &str,
        delegate: &str,
        delegated_by: &str,
        decision_id: &str,
        at: u64,
    );
}

/// A 31403 row of [`HELD_RESPONSES_SQL`]: its tags (JSON) and content.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct HeldResponse {
    pub(crate) tags: String,
    pub(crate) content: String,
}

/// Every 31403 a signer holds at a `d`. Binds `?1` pubkey, `?2` d.
pub(crate) const HELD_RESPONSES_SQL: &str =
    "SELECT tags, content FROM events WHERE kind = 31403 AND pubkey = ?1 AND d_tag = ?2";

/// The first checks of a kind-31403, before every other gate: who may send it,
/// that it cites its case's request, and that it carries the rationale its
/// case needs. `Some(reason)` refuses it before storage.
///
/// - Only an admin may decide, or a reviewer on a case an admin delegated to
///   them (FR6.2). A panel's own action names no case, so no delegation covers
///   it: only an admin's is taken.
/// - A first-order decision must cite the request its case holds. Storing a
///   31403 evicts the signer's earlier one with the same `d`, so one that
///   cites another request would replace their real decision on that case.
/// - A decision on a consequential case carries the human's own words (FR2.2).
///   Any client can publish a 31403, so the forum's own form is not enough.
pub(crate) async fn response_ingest_refusal<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    is_admin: bool,
) -> Option<&'static str> {
    let case_id = governance::extract_d_tag(&event.tags).unwrap_or_default();
    let panel_action = governance::panel_action(event).is_some();
    let (is_reviewer, delegated) = if is_admin || case_id.is_empty() || panel_action {
        (false, false)
    } else {
        (
            io.reviewer(&event.pubkey).await,
            io.delegated(case_id, &event.pubkey).await,
        )
    };
    let admission = response_admission(is_admin, is_reviewer, delegated);
    if !admission.is_admitted() {
        return Some(admission.reason());
    }
    // `admit` checks a panel action.
    if !panel_action && binds_by_request(event) {
        let held = io.held_request(case_id).await;
        if let Some(reason) = response_binding_refusal(event, &held) {
            return Some(reason);
        }
    }
    if case_id.is_empty() {
        return None;
    }
    let tier = io.effective_tier(case_id).await?;
    let (action, reasoning) = response_action_and_reasoning(&event.content);
    governance::check_rationale(tier, &action?, reasoning.as_deref())
        .err()
        .map(|e| e.reason())
}

/// The panel definition held at an address. Binds `?1` pubkey, `?2` d.
pub(crate) const PANEL_DEFINITION_SQL: &str =
    "SELECT content FROM events WHERE kind = 31400 AND pubkey = ?1 AND d_tag = ?2 \
     ORDER BY created_at DESC, id LIMIT 1";

/// Whether a receipt stage means the projection already committed.
fn committed(stage: Option<&str>) -> bool {
    stage
        .and_then(receipts::ReceiptStage::parse)
        .is_some_and(|s| !s.awaits_projection())
}

/// A first-order decision [`admit`] let through.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AdmittedDecision {
    /// The relay has already projected this very event: store it (again) and
    /// acknowledge it, change nothing.
    Repeat,
    /// A decision to project.
    Fresh(Box<FreshDecision>),
}

/// The projection a fresh first-order decision will commit, and what undoing
/// it would restore.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FreshDecision {
    pub(crate) correlation: ReceiptCorrelation,
    pub(crate) commit: ProjectionCommit,
    pub(crate) prior_assigned_to: Option<String>,
    pub(crate) prior_updated_at: f64,
    /// The delegatee of a `delegate` outcome.
    pub(crate) delegate_to: Option<String>,
}

impl FreshDecision {
    pub(super) fn undo(&self) -> Undo {
        Undo::Decision {
            event_id: self.commit.event_id.clone(),
            case_id: self.commit.case_id.clone(),
            decision_id: self.commit.decision_id.clone(),
            new_state: self.commit.new_state.clone(),
            prior_state: self.commit.expected_state.clone(),
            prior_assigned_to: self.prior_assigned_to.clone(),
            prior_updated_at: self.prior_updated_at,
        }
    }
}

/// The checks before storage. `Ok(None)` for an event that is not a
/// first-order kind-31403, and for a panel's own action
/// ([`governance::panel_action`]), which is stored and projects nothing;
/// `Err(reason)` refuses it with `OK false`.
pub(crate) async fn admit<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
) -> Result<Option<AdmittedDecision>, String> {
    if !binds_by_request(event) {
        return Ok(None);
    }
    let Some(correlation) = receipts::correlate(event) else {
        return Err("invalid: decision names no case (missing d tag)".to_string());
    };
    let stage = io
        .receipt_stage(&event.id)
        .await
        .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
    let case_id = correlation.case_id.clone();
    let case = io
        .read_case(&case_id)
        .await
        .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
    // A panel's button answers the panel and names no case. With a case of
    // that id it stays under the decision rules, because storing it would
    // replace the signer's decision there.
    if case.is_none() {
        if let Some(action) = governance::panel_action(event) {
            let definition = io
                .panel_definition(action.panel.pubkey, action.panel.d)
                .await
                .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
            let refusal =
                governance::panel_action_refusal(&action, &event.pubkey, definition.as_deref());
            if let Some(reason) = refusal {
                return Err(reason.to_string());
            }
            // No case, but the signer can hold another kind of response there
            // (a kanban approval, a decision whose case row is gone).
            let held = io
                .held_responses(&event.pubkey, action.panel.d)
                .await
                .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
            let evicts = held.iter().any(|h| {
                serde_json::from_str::<Vec<Vec<String>>>(&h.tags).map_or(true, |tags| {
                    governance::panel_action_would_evict(&tags, &h.content)
                })
            });
            return if evicts {
                Err(governance::PANEL_ACTION_REPLACES_RESPONSE.to_string())
            } else {
                Ok(None)
            };
        }
    }
    // The projection's view of the row: the plan below reads it, and the
    // binding reads the request it holds.
    let row = case.as_ref().map(GateCaseRow::as_broker_row);
    let held = match &row {
        Some(row) => CaseRequest::Held(row.nostr_event_id.clone()),
        None => CaseRequest::NoCase,
    };
    if let Some(reason) = response_binding_refusal(event, &held) {
        return Err(reason.to_string());
    }
    let (Some(case), Some(row)) = (case, row) else {
        return Err("blocked: decision_case_missing".to_string());
    };
    let decided_by_this = committed(stage.as_deref());
    let decidable = governance::DecidableCase {
        state: &case.state,
        created_by: &case.created_by,
        category: &case.category,
        effective_tier: case.effective_tier.as_deref(),
        from_share_state: case.from_share_state.as_deref(),
        to_share_state: case.to_share_state.as_deref(),
        decided_by_this,
    };
    if let Some(reason) = governance::first_order_decision_refusal(event, &decidable) {
        return Err(reason.to_string());
    }
    if decided_by_this {
        return Ok(Some(AdmittedDecision::Repeat));
    }
    // The case can be past its expiry and still open: the sweep that closes it
    // runs on a timer. A re-posted request changes the expiry together with
    // the request the case holds, which the projection batch checks.
    if let Some(reason) = case.expiry_refusal(event) {
        return Err(reason.to_string());
    }
    if let Some(reason) = level_refusal(event, case.request_tags.as_deref()) {
        return Err(reason.to_string());
    }

    // The projection's own plan, against the same row: it must agree with the
    // core rule, and it yields the batch.
    let latest = io
        .latest_decision(&case_id)
        .await
        .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
    let plan = plan_action_response(
        &case_id,
        Some(&row),
        &event.id,
        &event.content,
        &event.pubkey,
        latest,
        event.created_at,
    )
    // A plan that refuses what the core rule admitted is a disagreement
    // between the two (a test holds them together); nothing is stored.
    .map_err(|_| DECISION_NOT_RECORDED.to_string())?;
    let delegate_to = (plan.outcome == "delegate")
        .then(|| plan.outcome_detail.clone())
        .flatten()
        .filter(|d| !d.trim().is_empty());
    let commit = ProjectionCommit {
        event_id: event.id.clone(),
        case_id: case_id.clone(),
        request_event_id: row.nostr_event_id.clone().unwrap_or_default(),
        expected_state: case.state.clone(),
        decision_id: plan.decision_id,
        outcome: plan.outcome,
        outcome_detail: plan.outcome_detail,
        prior_decision_id: plan.prior_decision_id,
        reasoning: plan.reasoning,
        broker_pubkey: event.pubkey.clone(),
        new_state: plan.new_state.as_str().to_string(),
        decided_at: event.created_at,
        signed_event: receipts::signed_event_json(event),
    };
    Ok(Some(AdmittedDecision::Fresh(Box::new(FreshDecision {
        correlation,
        commit,
        prior_assigned_to: case.assigned_to.clone(),
        prior_updated_at: case.updated_at,
        delegate_to,
    }))))
}

/// A 31403 whose content a moderator removed is never stored again, whatever
/// the tombstones hold (a database reset empties them, and an orphan's removal
/// before this check wrote none): the decision row's removal record outlives
/// both. Runs before every other 31403 gate. `Err(reason)` refuses the event
/// with `OK false` ([`moderation_events::DECISION_REMOVED_BY_MODERATION`], or
/// a retryable lookup failure); any other kind passes.
///
/// [`moderation_events::DECISION_REMOVED_BY_MODERATION`]: nostr_bbs_core::moderation_events::DECISION_REMOVED_BY_MODERATION
pub(crate) async fn removed_decision_refusal<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
) -> Result<(), String> {
    if event.kind != governance::KIND_ACTION_RESPONSE {
        return Ok(());
    }
    let record = io
        .decision_record(&event.id)
        .await
        .map_err(|()| DECISION_LOOKUP_FAILED.to_string())?;
    match nostr_bbs_core::moderation_events::removed_decision_refusal(event, record.as_deref()) {
        Some(reason) => Err(reason.to_string()),
        None => Ok(()),
    }
}

/// Project an admitted decision before it is stored. `Ok(true)` when this
/// delivery committed the projection, `Ok(false)` when it was already
/// committed (a repeat); `Err(reason)` refuses the event, which is not stored.
pub(crate) async fn claim<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedDecision,
) -> Result<bool, String> {
    let AdmittedDecision::Fresh(fresh) = admitted else {
        return Ok(false);
    };
    let outcome = io
        .commit(&fresh.correlation, Commit::Response(&fresh.commit))
        .await;
    match outcome {
        ReceiptOutcome::Committed { .. } | ReceiptOutcome::Reconciled { .. } => return Ok(true),
        ReceiptOutcome::DuplicateIgnored { .. } => return Ok(false),
        _ => {}
    }
    // The batch changed nothing: the case moved since the checks (another
    // decision won it), or D1 failed. Ask the checks again, against the case
    // as it is now, so the loser gets the reason a sequential loser gets.
    match admit(io, event).await {
        Err(reason) => {
            io.note_refusal(&event.id, &reason).await;
            Err(reason)
        }
        Ok(Some(AdmittedDecision::Repeat)) => Ok(false),
        Ok(_) => Err(DECISION_NOT_RECORDED.to_string()),
    }
}

/// Store a decision [`claim`] projected (or found projected), and undo this
/// delivery's projection when the store fails. `Ok(stored)` is `OK true`.
pub(crate) async fn store<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedDecision,
    projected_here: bool,
) -> Result<Stored, String> {
    let stored = match io.store_event(event).await {
        // The addressable insert changes nothing for an id it already holds.
        Stored::Failed if io.holds_event(&event.id).await == Some(true) => Stored::Known,
        other => other,
    };
    let fresh = match admitted {
        AdmittedDecision::Fresh(fresh) if projected_here => Some(fresh),
        _ => None,
    };
    if !stored.is_saved() {
        // A moderator removed it between the checks and the store, and the
        // store refused it. The projection stands (as does the undo's guard).
        let removed = nostr_bbs_core::moderation_events::DECISION_REMOVED_BY_MODERATION;
        if removed_decision_refusal(io, event).await == Err(removed.to_string()) {
            return Err(removed.to_string());
        }
        if let Some(fresh) = fresh {
            // An undo its guards refuse (something has since built on the
            // decision) leaves the projection; sending the same signed event
            // again stores it as a repeat.
            io.undo(&fresh.undo()).await;
        }
        return Err(SAVE_FAILED.to_string());
    }
    // FR6.2: only a delegation whose decision is projected AND stored opens
    // the reviewer gate. A delivery that did not project it (a resend of a
    // decision projected before, perhaps by an isolate lost before it could
    // record the delegation) reads the delegatee from the decision row:
    // recording is an insert-or-ignore, so a repeat changes nothing.
    let (case_id, decision_id, delegate) = match fresh {
        Some(fresh) => (
            fresh.commit.case_id.clone(),
            fresh.commit.decision_id.clone(),
            fresh.delegate_to.clone(),
        ),
        None => {
            let decision_id = super::nip_handlers::decision_id_for_event(&event.id);
            let delegate = io.decision_delegate(&decision_id).await;
            (
                governance::extract_d_tag(&event.tags)
                    .unwrap_or_default()
                    .to_string(),
                decision_id,
                delegate,
            )
        }
    };
    if let Some(delegate) = delegate.as_deref() {
        io.record_delegation(
            &case_id,
            delegate,
            &event.pubkey,
            &decision_id,
            event.created_at,
        )
        .await;
    }
    Ok(stored)
}

/// From the checks' verdict to the `OK`: project, then store.
pub(crate) async fn project_and_store<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedDecision,
) -> Result<Stored, String> {
    let projected_here = claim(io, event, admitted).await?;
    store(io, event, admitted, projected_here).await
}

pub(crate) fn js(bind: &Bind) -> JsValue {
    match bind {
        Bind::Text(s) => JsValue::from_str(s),
        Bind::OptText(Some(s)) => JsValue::from_str(s),
        Bind::OptText(None) => JsValue::NULL,
        Bind::Number(n) => JsValue::from_f64(*n),
    }
}

/// The relay's own [`GovernanceIo`]: D1, the existing store and the receipt
/// stage machine.
#[async_trait(?Send)]
impl GovernanceIo for NostrRelayDO {
    async fn receipt_stage(&self, event_id: &str) -> Result<Option<String>, ()> {
        #[derive(serde::Deserialize)]
        struct Row {
            stage: String,
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(RECEIPT_STAGE_SQL)
            .bind(&[JsValue::from_str(event_id)])
            .map_err(|_| ())?
            .first::<Row>(None)
            .await
            .map(|row| row.map(|r| r.stage))
            .map_err(|_| ())
    }

    async fn read_case(&self, case_id: &str) -> Result<Option<GateCaseRow>, ()> {
        if case_id.is_empty() {
            return Ok(None);
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(GATE_CASE_SQL)
            .bind(&[JsValue::from_str(case_id)])
            .map_err(|_| ())?
            .first::<GateCaseRow>(None)
            .await
            .map_err(|_| ())
    }

    async fn latest_decision(&self, case_id: &str) -> Result<Option<String>, ()> {
        #[derive(serde::Deserialize)]
        struct Row {
            decision_id: String,
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(LATEST_DECISION_SQL)
            .bind(&[JsValue::from_str(case_id)])
            .map_err(|_| ())?
            .first::<Row>(None)
            .await
            .map(|row| row.map(|r| r.decision_id))
            .map_err(|_| ())
    }

    async fn panel_definition(&self, pubkey: &str, d: &str) -> Result<Option<String>, ()> {
        #[derive(serde::Deserialize)]
        struct Row {
            content: String,
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(PANEL_DEFINITION_SQL)
            .bind(&[JsValue::from_str(pubkey), JsValue::from_str(d)])
            .map_err(|_| ())?
            .first::<Row>(None)
            .await
            .map(|row| row.map(|r| r.content))
            .map_err(|_| ())
    }

    async fn held_responses(&self, pubkey: &str, d: &str) -> Result<Vec<HeldResponse>, ()> {
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(HELD_RESPONSES_SQL)
            .bind(&[JsValue::from_str(pubkey), JsValue::from_str(d)])
            .map_err(|_| ())?
            .all()
            .await
            .and_then(|r| r.results())
            .map_err(|_| ())
    }

    async fn reviewer(&self, pubkey: &str) -> bool {
        self.is_reviewer(pubkey).await
    }

    async fn delegated(&self, case_id: &str, pubkey: &str) -> bool {
        self.is_delegated_for_case(case_id, pubkey).await
    }

    async fn held_request(&self, case_id: &str) -> CaseRequest {
        self.case_request(case_id).await
    }

    async fn effective_tier(&self, case_id: &str) -> Option<governance::RiskTier> {
        self.case_effective_tier(case_id).await
    }

    async fn decision_record(&self, event_id: &str) -> Result<Option<String>, ()> {
        #[derive(serde::Deserialize)]
        struct Row {
            signed_event: Option<String>,
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(crate::governance_evidence::DECISION_SIGNED_EVENT_SQL)
            .bind(&[JsValue::from_str(event_id)])
            .map_err(|_| ())?
            .first::<Row>(None)
            .await
            .map(|row| row.and_then(|r| r.signed_event))
            .map_err(|_| ())
    }

    async fn decision_case(&self, event_id: &str) -> Result<Option<String>, ()> {
        #[derive(serde::Deserialize)]
        struct Row {
            case_id: String,
        }
        let db = self.env.d1("DB").map_err(|_| ())?;
        db.prepare(DECISION_CASE_SQL)
            .bind(&[JsValue::from_str(event_id)])
            .map_err(|_| ())?
            .first::<Row>(None)
            .await
            .map(|row| row.map(|r| r.case_id))
            .map_err(|_| ())
    }

    async fn commit(&self, correlation: &ReceiptCorrelation, commit: Commit<'_>) -> ReceiptOutcome {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => {
                return ReceiptOutcome::NotRecorded {
                    error: "DB binding missing".to_string(),
                }
            }
        };
        let store = receipts::D1ReceiptStore::new(db);
        let outcome =
            receipts::apply_with_receipt(&store, correlation, commit, crate::auth::js_now_secs())
                .await;
        match &outcome {
            ReceiptOutcome::ProjectionFailed { error } | ReceiptOutcome::NotRecorded { error } => {
                worker::console_warn!(
                    "governance receipt {}: not committed: {}",
                    correlation.event_id,
                    error
                );
            }
            _ => {}
        }
        outcome
    }

    async fn undo(&self, undo: &Undo) -> bool {
        let Ok(db) = self.env.d1("DB") else {
            return false;
        };
        let mut statements = Vec::new();
        for (sql, binds) in undo.statements() {
            let binds: Vec<JsValue> = binds.iter().map(js).collect();
            match db.prepare(sql).bind(&binds) {
                Ok(stmt) => statements.push(stmt),
                Err(_) => return false,
            }
        }
        match db.batch(statements).await {
            Ok(results) => {
                let undone = results
                    .first()
                    .and_then(|r| r.meta().ok().flatten())
                    .and_then(|m| m.changes)
                    == Some(1);
                if !undone {
                    worker::console_error!(
                        "governance undo refused by its guards: {undo:?}; the projection \
                         stands until the same event is sent again"
                    );
                }
                undone
            }
            Err(e) => {
                worker::console_error!("governance undo failed: {e:?}");
                false
            }
        }
    }

    async fn store_event(&self, event: &NostrEvent) -> Stored {
        self.save_event(event, EventTreatment::ParameterizedReplaceable)
            .await
    }

    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        self.kanban_event_known(event_id).await
    }

    async fn note_refusal(&self, event_id: &str, reason: &str) {
        let Ok(db) = self.env.d1("DB") else {
            return;
        };
        let store = receipts::D1ReceiptStore::new(db);
        use receipts::ReceiptStore;
        if let Err(e) = store
            .mark_projection_failed(event_id, reason, crate::auth::js_now_secs())
            .await
        {
            worker::console_warn!("governance receipt {event_id}: refusal not noted: {e}");
        }
    }

    async fn decision_delegate(&self, decision_id: &str) -> Option<String> {
        #[derive(serde::Deserialize)]
        struct Row {
            outcome_detail: String,
        }
        let db = self.env.d1("DB").ok()?;
        db.prepare(DECISION_DELEGATE_SQL)
            .bind(&[JsValue::from_str(decision_id)])
            .ok()?
            .first::<Row>(None)
            .await
            .ok()
            .flatten()
            .map(|r| r.outcome_detail)
    }

    async fn record_delegation(
        &self,
        case_id: &str,
        delegate: &str,
        delegated_by: &str,
        decision_id: &str,
        at: u64,
    ) {
        self.record_case_delegation(case_id, delegate, delegated_by, decision_id, at)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::governance_harness::{
        block_on, decide, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER, OTHER_ADMIN, OWNER,
    };
    use crate::relay_do::supersession_gate;

    const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;
    const REJECT: &str = r#"{"action":"reject","reasoning":"the grant does not hold"}"#;

    /// The handler's checks before storage.
    fn admit_(r: &Relay, e: &NostrEvent) -> Result<AdmittedDecision, String> {
        block_on(super::admit(r, e)).map(|a| a.expect("a first-order decision"))
    }

    /// The projection before the store.
    fn claim_(r: &Relay, e: &NostrEvent, a: &AdmittedDecision) -> Result<bool, String> {
        block_on(super::claim(r, e, a))
    }

    /// The store and the `OK`.
    fn store_(
        r: &Relay,
        e: &NostrEvent,
        a: &AdmittedDecision,
        here: bool,
    ) -> Result<Stored, String> {
        block_on(super::store(r, e, a, here))
    }

    /// The relay's EVENT path for a first-order 31403: `Ok` is `OK true`.
    fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
        let admitted = admit_(r, e)?;
        let here = claim_(r, e, &admitted)?;
        store_(r, e, &admitted, here)
    }

    /// The relay's EVENT path for a superseding 31403 (`supersession_gate`).
    fn supersede(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
        let admitted = block_on(supersession_gate::admit(r, e))?.expect("a supersession");
        block_on(supersession_gate::store_and_project(r, e, &admitted))
    }

    fn superseding(secret: [u8; 32], at: u64, target: &NostrEvent) -> NostrEvent {
        sign(
            secret,
            governance::KIND_ACTION_RESPONSE,
            at,
            vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
            r#"{"action":"reject","reasoning":"the grant was withdrawn"}"#,
        )
    }

    fn dec(e: &NostrEvent) -> String {
        governance::decision_id_for_event(&e.id)
    }

    #[test]
    fn a_second_decision_by_the_same_signer_on_a_decided_case_is_refused_and_the_decision_in_force_keeps_its_envelope(
    ) {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(relay.state(), "decided");

        // Newer, same signer, same `d`: stored, it would replace `first`.
        let second = decide(DECIDER, 200, &request, REJECT);
        assert_eq!(
            ingest(&relay, &second),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        assert!(!relay.stored(&second.id), "OK false means not stored");
        assert!(
            relay.stored(&first.id),
            "the decision in force keeps its signed envelope"
        );
        assert_eq!(relay.decisions(), vec![dec(&first)]);
        assert_eq!(
            relay.receipt(&second.id),
            None,
            "a refusal mints no receipt"
        );
    }

    #[test]
    fn a_decision_by_another_admin_on_a_decided_case_is_refused_and_not_stored() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        ingest(&relay, &first).unwrap();
        let other = decide(OTHER_ADMIN, 200, &request, REJECT);
        assert_eq!(
            ingest(&relay, &other),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        assert!(!relay.stored(&other.id));
        assert_eq!(relay.decisions(), vec![dec(&first)]);
    }

    #[test]
    fn every_decided_state_refuses_a_first_order_decision_and_an_unknown_state_says_so() {
        for state in governance::CASE_STATES_DECIDED {
            let (relay, request) = Relay::with_case(state, None);
            let d = decide(DECIDER, 100, &request, APPROVE);
            assert_eq!(
                ingest(&relay, &d),
                Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string()),
                "{state}"
            );
            assert!(!relay.stored(&d.id), "{state}");
        }
        let (relay, request) = Relay::with_case("approved", None);
        let d = decide(DECIDER, 100, &request, APPROVE);
        assert_eq!(
            ingest(&relay, &d),
            Err(governance::DECISION_CASE_STATE_UNKNOWN.to_string())
        );
        for state in governance::CASE_STATES_OPEN_TO_DECISION {
            let (relay, request) = Relay::with_case(state, None);
            let d = decide(DECIDER, 100, &request, APPROVE);
            assert_eq!(ingest(&relay, &d), Ok(Stored::New), "{state}");
        }
    }

    #[test]
    fn a_supersession_still_changes_a_decided_cases_outcome() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        ingest(&relay, &first).unwrap();
        // The owner supersedes it: the one way to change a decided outcome.
        let revoke = superseding(OWNER, 200, &first);
        assert_eq!(supersede(&relay, &revoke), Ok(Stored::New));
        assert_eq!(relay.state(), "superseded");
        assert_eq!(relay.decisions(), vec![dec(&first), dec(&revoke)]);
        assert!(relay.stored(&first.id) && relay.stored(&revoke.id));
        // The signer supersedes the head in their turn? No: the owner holds it
        // and an admin ranks lower. The owner chains it forward.
        let again = superseding(OWNER, 300, &revoke);
        assert_eq!(supersede(&relay, &again), Ok(Stored::New));
        // A first-order decision on the superseded case is still refused.
        let late = decide(OTHER_ADMIN, 400, &request, APPROVE);
        assert_eq!(
            ingest(&relay, &late),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
    }

    #[test]
    fn a_repeat_of_the_decision_in_force_is_acknowledged_and_changes_nothing() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(ingest(&relay, &first), Ok(Stored::Known));
        assert_eq!(relay.decisions(), vec![dec(&first)]);
        assert_eq!(relay.state(), "decided");
        assert_eq!(
            relay.receipt(&first.id).as_deref(),
            Some("projection-committed")
        );
        // Still a repeat after the decision has been superseded.
        let revoke = superseding(DECIDER, 200, &first);
        supersede(&relay, &revoke).unwrap();
        assert!(matches!(
            admit_(&relay, &first),
            Ok(AdmittedDecision::Repeat)
        ));
    }

    #[test]
    fn of_two_first_order_decisions_racing_on_an_open_case_exactly_one_is_stored() {
        let (relay, request) = Relay::with_case("open", None);
        let a = decide(DECIDER, 100, &request, APPROVE);
        let b = decide(OTHER_ADMIN, 101, &request, REJECT);
        // Both pass the checks before either is projected, as two EVENT
        // frames interleaving across the handler's awaits do.
        let admitted_a = admit_(&relay, &a).unwrap();
        let admitted_b = admit_(&relay, &b).unwrap();
        let a_here = claim_(&relay, &a, &admitted_a).unwrap();
        let lost = claim_(&relay, &b, &admitted_b);
        assert_eq!(store_(&relay, &a, &admitted_a, a_here), Ok(Stored::New));
        // The loser gets the reason a sequential loser gets.
        let sequential = decide(OTHER_ADMIN, 102, &request, REJECT);
        assert_eq!(lost, ingest(&relay, &sequential).map(|_| true));
        assert_eq!(
            lost,
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        assert_eq!(relay.stored_of_kind(31403), vec![a.id.clone()]);
        assert_eq!(relay.decisions(), vec![dec(&a)]);
        assert_eq!(
            relay.receipt(&b.id).as_deref(),
            Some("projection-failed"),
            "the loser's receipt says it never projected"
        );
    }

    #[test]
    fn of_two_racing_decisions_by_one_signer_the_loser_never_deletes_the_winners_envelope() {
        // The newer event loses: storing it would replace the older winner.
        let (relay, request) = Relay::with_case("open", None);
        let older = decide(DECIDER, 100, &request, APPROVE);
        let newer = decide(DECIDER, 200, &request, REJECT);
        let admitted_old = admit_(&relay, &older).unwrap();
        let admitted_new = admit_(&relay, &newer).unwrap();
        let here = claim_(&relay, &older, &admitted_old).unwrap();
        assert_eq!(store_(&relay, &older, &admitted_old, here), Ok(Stored::New));
        assert_eq!(
            claim_(&relay, &newer, &admitted_new),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        assert_eq!(relay.stored_of_kind(31403), vec![older.id.clone()]);
        assert_eq!(relay.decisions(), vec![dec(&older)]);

        // The other interleaving: the newer one is projected first.
        let (relay, request) = Relay::with_case("open", None);
        let older = decide(DECIDER, 100, &request, APPROVE);
        let newer = decide(DECIDER, 200, &request, REJECT);
        let admitted_old = admit_(&relay, &older).unwrap();
        let admitted_new = admit_(&relay, &newer).unwrap();
        let here = claim_(&relay, &newer, &admitted_new).unwrap();
        assert_eq!(
            claim_(&relay, &older, &admitted_old),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        assert_eq!(store_(&relay, &newer, &admitted_new, here), Ok(Stored::New));
        assert_eq!(relay.stored_of_kind(31403), vec![newer.id.clone()]);
        assert_eq!(relay.decisions(), vec![dec(&newer)]);
    }

    #[test]
    fn a_decision_its_projection_would_refuse_is_refused_before_storage_with_its_reason() {
        /// Case state, effective tier, signer, content, the refusal.
        type Refused<'a> = (&'a str, Option<&'a str>, [u8; 32], &'a str, &'a str);
        let cases: Vec<Refused<'_>> = vec![
            (
                "open",
                None,
                DECIDER,
                r#"{"action":"bless"}"#,
                governance::DECISION_OUTCOME_MALFORMED,
            ),
            (
                "open",
                Some("high"),
                DECIDER,
                r#"{"action":"approve","reasoning":"the reasoner checked every cited source","decided_by":"system:whelk-gate"}"#,
                governance::DECISION_HUMAN_REQUIRED,
            ),
            (
                "open",
                None,
                AGENT,
                APPROVE,
                governance::DECISION_SELF_REVIEW,
            ),
            (
                "open",
                None,
                DECIDER,
                r#"{"action":"amend","diff":" ","reasoning":"tidy"}"#,
                governance::DECISION_OUTCOME_INCOMPLETE,
            ),
            (
                "open",
                None,
                DECIDER,
                r#"{"action":"delegate","delegate_to":"","reasoning":"over to you"}"#,
                governance::DECISION_OUTCOME_INCOMPLETE,
            ),
        ];
        for (state, tier, secret, content, reason) in cases {
            let (relay, request) = Relay::with_case(state, tier);
            let d = decide(secret, 100, &request, content);
            assert_eq!(ingest(&relay, &d), Err(reason.to_string()), "{content}");
            assert!(!relay.stored(&d.id), "{content}");
            assert_eq!(relay.state(), state);
            assert!(relay.decisions().is_empty());
        }
    }

    #[test]
    fn a_decision_the_store_refuses_is_undone_and_the_case_stays_open() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        relay.fail_next_store.set(true);
        assert_eq!(ingest(&relay, &first), Err(SAVE_FAILED.to_string()));
        assert!(!relay.stored(&first.id));
        assert_eq!(relay.state(), "open");
        assert!(relay.decisions().is_empty());
        assert_eq!(relay.receipt(&first.id), None);
        // Anyone entitled may still decide; the retry of the same event works too.
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(relay.decisions(), vec![dec(&first)]);
    }

    #[test]
    fn a_decision_whose_projection_does_not_commit_is_not_stored_and_can_be_retried() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        relay.fail_next_projection.set(true);
        assert_eq!(
            ingest(&relay, &first),
            Err(DECISION_NOT_RECORDED.to_string())
        );
        assert!(!relay.stored(&first.id));
        assert_eq!(relay.state(), "open");
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(relay.state(), "decided");
    }

    #[test]
    fn a_projection_whose_event_was_never_stored_is_completed_by_resending_that_event() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        let admitted = admit_(&relay, &first).unwrap();
        // The isolate is lost after the batch and before the store.
        assert_eq!(claim_(&relay, &first, &admitted), Ok(true));
        assert!(!relay.stored(&first.id));
        // Another decision is refused: the case is decided.
        let other = decide(OTHER_ADMIN, 150, &request, REJECT);
        assert_eq!(
            ingest(&relay, &other),
            Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
        );
        // The same signed event, sent again, is stored.
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(relay.decisions(), vec![dec(&first)]);
    }

    #[test]
    fn the_undo_never_takes_back_a_decision_something_has_built_on() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        let admitted = admit_(&relay, &first).unwrap();
        assert_eq!(claim_(&relay, &first, &admitted), Ok(true));
        // A supersession lands on the decision before the store fails.
        let AdmittedDecision::Fresh(fresh) = &admitted else {
            panic!("fresh")
        };
        relay
            .conn
            .execute(
                "UPDATE broker_decisions SET superseded_by = 'dec-next' WHERE decision_id = ?1",
                [&fresh.commit.decision_id],
            )
            .unwrap();
        relay.fail_next_store.set(true);
        assert_eq!(
            store_(&relay, &first, &admitted, true),
            Err(SAVE_FAILED.to_string())
        );
        assert_eq!(relay.decisions(), vec![dec(&first)], "nothing undone");
        assert_eq!(relay.state(), "decided");
        assert!(!block_on(relay.undo(&fresh.undo())));
    }

    #[test]
    fn a_delegation_opens_the_reviewer_gate_only_once_its_decision_is_stored() {
        let delegate = pubkey([0x77; 32]);
        let content = format!(
            r#"{{"action":"delegate","delegate_to":"{delegate}","reasoning":"over to the reviewer"}}"#
        );
        let delegations = |r: &Relay| -> i64 {
            r.conn
                .query_row("SELECT count(*) FROM case_delegations", [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        let (relay, request) = Relay::with_case("open", None);
        let d = decide(DECIDER, 100, &request, &content);
        relay.fail_next_store.set(true);
        assert_eq!(ingest(&relay, &d), Err(SAVE_FAILED.to_string()));
        assert_eq!(delegations(&relay), 0);
        assert_eq!(ingest(&relay, &d), Ok(Stored::New));
        assert_eq!(delegations(&relay), 1);
        assert_eq!(relay.state(), "delegated");
    }

    /// KF-45, pinned as it is until the owner rules what delegation is for
    /// (ADR-2010, note of 2026-12-21): the reviewer gate admits the delegatee
    /// for the case (FR6.2), but `delegated` is a decided state, so their
    /// decision is refused before storage and nothing of it is kept. Whichever
    /// option is chosen changes this test on purpose.
    #[test]
    fn kf45_pending_owner_ruling_a_delegatees_decision_on_a_delegated_case_is_refused() {
        const DELEGATEE: [u8; 32] = [0x77; 32];
        let content = format!(
            r#"{{"action":"delegate","delegate_to":"{}","reasoning":"over to the reviewer"}}"#,
            pubkey(DELEGATEE)
        );
        let (relay, request) = Relay::with_case("open", None);
        let handover = decide(DECIDER, 100, &request, &content);
        assert_eq!(ingest(&relay, &handover), Ok(Stored::New));

        // The reviewer gate lets the delegatee through for this case...
        let delegated: bool = relay
            .conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM case_delegations \
                 WHERE case_id = ?1 AND lower(delegate_pubkey) = ?2)",
                [CASE, &pubkey(DELEGATEE)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(delegated);
        assert_eq!(
            crate::relay_do::nip_handlers::response_admission(false, true, delegated),
            crate::relay_do::nip_handlers::ResponseAdmission::Admit
        );

        // ...and the case's state refuses what they decide, either way.
        for (at, verdict) in [(200, APPROVE), (300, REJECT)] {
            let decision = decide(DELEGATEE, at, &request, verdict);
            assert_eq!(
                ingest(&relay, &decision),
                Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
            );
            assert!(!relay.stored(&decision.id));
            assert_eq!(relay.receipt(&decision.id), None);
        }
        assert_eq!(relay.state(), "delegated");
        assert_eq!(relay.decisions(), vec![dec(&handover)]);
        assert!(relay.stored(&handover.id));
    }

    #[test]
    fn the_core_rule_and_the_projection_plan_agree() {
        let contents = [
            APPROVE,
            REJECT,
            r#"{"action":"bless"}"#,
            r#"{"action":"amend","diff":"","reasoning":"x"}"#,
            r#"{"action":"amend","diff":"-a +b","reasoning":"x"}"#,
            r#"{"action":"delegate","delegate_to":"","reasoning":"x"}"#,
            r#"{"action":"approve","decided_by":"system:whelk-gate"}"#,
        ];
        let states = [
            "open",
            "under_review",
            "reopened",
            "decided",
            "superseded",
            "closed",
            "resolved",
            "approved",
        ];
        for state in states {
            for tier in [None, Some("low"), Some("high"), Some("critical")] {
                for secret in [DECIDER, AGENT] {
                    for content in contents {
                        let (relay, request) = Relay::with_case(state, tier);
                        let e = decide(secret, 100, &request, content);
                        let row = block_on(GovernanceIo::read_case(&relay, CASE))
                            .unwrap()
                            .unwrap();
                        let core = governance::first_order_decision_refusal(
                            &e,
                            &governance::DecidableCase {
                                state: &row.state,
                                created_by: &row.created_by,
                                category: &row.category,
                                effective_tier: row.effective_tier.as_deref(),
                                from_share_state: None,
                                to_share_state: None,
                                decided_by_this: false,
                            },
                        );
                        let plan = plan_action_response(
                            CASE,
                            Some(&row.as_broker_row()),
                            &e.id,
                            &e.content,
                            &e.pubkey,
                            None,
                            e.created_at,
                        );
                        assert_eq!(
                            core.is_none(),
                            plan.is_ok(),
                            "{state} {tier:?} {content}: core {core:?}, plan {plan:?}"
                        );
                    }
                }
            }
        }
    }

    /// In the EVENT handler the checks run before the save, the projection
    /// and store replace it, and a first-order decision is not projected
    /// again after the `OK`.
    #[test]
    fn the_handler_checks_and_projects_a_decision_before_the_ok() {
        let src = include_str!("nip_handlers.rs");
        let admit = src
            .find("super::decision_gate::admit(self, &event).await")
            .expect("the handler runs the checks");
        let project = src
            .find("super::decision_gate::project_and_store(self, &event, admitted).await")
            .expect("the handler projects, then stores");
        let save = src
            .find("None => self.save_event(&event, treatment).await,")
            .expect("other events are saved as before");
        let ok = src
            .find("Self::send_ok(ws, &event.id, true, \"\");\n            self.broadcast_event(&event).await;\n            // Activity")
            .expect("the handler acknowledges a stored event");
        assert!(admit < project && project < save && save < ok);
        assert!(
            !src.contains("let receipt = self.project_action_response(&event).await;"),
            "no projection of a first-order decision after the OK"
        );
    }

    #[test]
    fn the_undo_statements_are_all_or_nothing() {
        let undo = Undo::Decision {
            event_id: "e".into(),
            case_id: "c".into(),
            decision_id: "dec-x".into(),
            new_state: "decided".into(),
            prior_state: "open".into(),
            prior_assigned_to: None,
            prior_updated_at: 5.0,
        };
        let statements = undo.statements();
        assert_eq!(statements[0].0, DECISION_UNDO_RECEIPT_SQL);
        for (sql, _) in &statements[1..] {
            assert!(sql.contains("changes() = 1"), "{sql}");
        }
    }
}
