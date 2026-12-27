//! A superseding kind-31403 is stored only as its target's one successor.
//!
//! A decision is superseded at most once: only the head of a case's decision
//! chain may be superseded, and its successor becomes the new head. The relay
//! used to check the target's `superseded_by` before storing a supersession,
//! but only the projection wrote that mark, and the projection ran after the
//! event had been stored, acknowledged and broadcast. A supersession whose
//! projection was then refused (no stated reason, a machine decider on a high
//! case, ...) left the mark unset, so a second supersession of the same
//! decision passed the gate too; and two supersessions arriving together both
//! passed it before either was projected. Either way the relay stored and
//! broadcast two successors of one decision, of which at most one was
//! projected, and a consumer following `supersedes` tags could not tell which
//! one the relay held to be in force.
//!
//! Now, in the order the handler runs them:
//!
//! 1. [`admit`] runs every check the projection would run (the core rule
//!    [`governance::supersession_refusal`], then [`plan_supersession`]) before
//!    storage, so a supersession the projection would refuse is answered
//!    `OK false` with the projection's own token and never stored.
//! 2. [`store_and_project`] takes the target's successor slot with one
//!    conditional `UPDATE` ([`SUPERSESSION_CLAIM_SQL`]): it sets
//!    `superseded_by` to this event's decision id only where it is still
//!    NULL, and the affected-row count decides. SQLite runs the statement
//!    atomically, so the check and the write cannot be separated by another
//!    supersession of the same target; the loser is refused with
//!    [`governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED`] before it is
//!    stored. Only then is the event stored, and it is projected before the
//!    `OK`: a projection that does not commit withdraws the event this
//!    delivery stored and gives the slot back
//!    ([`SUPERSESSION_RELEASE_SQL`]), and the publisher gets `OK false`.
//!
//! The claim is taken before storage, not read back afterwards as for a
//! kind-31402 (`case_holding`), because a 31403 is addressable by `(kind,
//! pubkey, d)` and `d` is the case: storing a loser would already have evicted
//! the signer's earlier 31403 on the case, which a withdrawal cannot restore,
//! and when one signer raced two supersessions the evicted envelope could be
//! the winner's. A claim with no stored event behind it (an isolate lost
//! between the claim and the store) leaves the target marked with a decision
//! id that has no row; resending the same signed event completes it, since a
//! slot already holding the event's own decision id counts as taken by it.

use async_trait::async_trait;
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;

use super::broadcast::EventTreatment;
use super::decision_gate::level_refusal;
use super::nip_handlers::{
    decision_id_for_event, plan_supersession, BrokerCaseRow, SupersededDecisionRow,
    SupersessionContext,
};
use super::receipts::ReceiptOutcome;
use super::storage::Stored;
use super::NostrRelayDO;

/// The decision row a supersession names. Binds `?1` decision id.
pub(crate) const SUPERSEDED_DECISION_SQL: &str = concat!(
    "SELECT d.broker_pubkey AS broker_pubkey, d.case_id AS case_id, \
            d.superseded_by AS superseded_by, \
            (SELECT c.stale_after FROM broker_cases c WHERE c.id = d.case_id) AS stale_after, \
            (SELECT e.tags FROM broker_cases c JOIN events e ON e.id = c.nostr_event_id \
             WHERE c.id = d.case_id) AS request_tags \
     FROM broker_decisions d \
     WHERE d.decision_id = ?1 AND (?2 IS NULL OR ",
    decision_row_names_event!("?2"),
    ") LIMIT 1"
);

/// Take the target's successor slot for a supersession. Binds `?1` the
/// superseding decision id, `?2` the target decision id, `?3` the case id. One
/// row changes only while the target belongs to the case and has no
/// successor; zero rows means another supersession holds it (or holds it for
/// this very event already: read the mark back to tell).
pub(crate) const SUPERSESSION_CLAIM_SQL: &str = "UPDATE broker_decisions SET superseded_by = ?1 \
     WHERE decision_id = ?2 AND case_id = ?3 AND superseded_by IS NULL";

/// Give a slot back. Binds `?1` the superseding decision id, `?2` the target
/// decision id, `?3` the superseding event id. Changes nothing once the
/// superseding decision row exists, so it can never undo a committed
/// supersession; nor while the superseding event is stored (a store can
/// commit and still report an error), so the target can never end up with a
/// stored successor and a free slot for a second one.
pub(crate) const SUPERSESSION_RELEASE_SQL: &str =
    "UPDATE broker_decisions SET superseded_by = NULL \
     WHERE decision_id = ?2 AND superseded_by = ?1 \
     AND NOT EXISTS (SELECT 1 FROM broker_decisions WHERE decision_id = ?1) \
     AND NOT EXISTS (SELECT 1 FROM events WHERE id = ?3)";

/// Withdraw a supersession the relay stored but could not project. Binds `?1`
/// event id, `?2` author: it can remove nothing but that author's 31403, and
/// nothing once the event has a decision row (a projection
/// batch can commit and the call still report an error; the case is then
/// superseded by this very event, whose envelope must stay). The same guard
/// as [`SUPERSESSION_RELEASE_SQL`], in the same statement as the delete.
pub(crate) const WITHDRAW_RESPONSE_SQL: &str =
    "DELETE FROM events WHERE id = ?1 AND pubkey = ?2 AND kind = 31403 \
     AND NOT EXISTS (SELECT 1 FROM broker_decisions WHERE decision_id = 'dec-' || substr(?1, 1, 16))";

/// The reason sent when the target or its case could not be read, or the
/// slot could not be taken (nothing is stored; retryable).
pub(crate) const SUPERSESSION_LOOKUP_FAILED: &str =
    "error: could not look up the superseded decision; retry";

/// The reason sent when a stored supersession's projection did not commit
/// (the event is withdrawn and the slot given back; retryable).
pub(crate) const SUPERSESSION_NOT_RECORDED: &str =
    "error: the relay could not record the supersession; retry";

/// The reason sent when the store refused the event outright.
pub(crate) const SAVE_FAILED: &str = "error: failed to save event";

/// A supersession [`admit`] let through: the slot it will take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedSupersession {
    /// The case named by the event's `d`.
    pub(crate) case_id: String,
    /// The target's decision id.
    pub(crate) superseded_decision_id: String,
    /// The event's own decision id, written to the target's `superseded_by`.
    pub(crate) decision_id: String,
    /// The event's id (the slot is never released while it is stored).
    pub(crate) event_id: String,
}

/// What the successor-slot claim found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// This delivery took the slot.
    Taken,
    /// The slot already holds this event (a repeat, or a claim whose event
    /// was never stored).
    AlreadyOurs,
}

/// Decide a claim from the rows the `UPDATE` changed and, when it changed
/// none, the target's `superseded_by` read back (`Err` if that read failed).
pub(crate) fn claim_verdict(
    changed: usize,
    read_back: Result<Option<&str>, ()>,
    own: &str,
) -> Result<Claim, &'static str> {
    if changed == 1 {
        return Ok(Claim::Taken);
    }
    match read_back {
        Ok(Some(by)) if by == own => Ok(Claim::AlreadyOurs),
        Ok(_) => Err(governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED),
        Err(()) => Err(SUPERSESSION_LOOKUP_FAILED),
    }
}

/// The reads and writes the supersession path needs, so the order in which
/// it runs them is one piece of code for the relay and for its SQLite tests.
#[async_trait(?Send)]
pub(crate) trait SupersessionIo {
    /// The decision row `decision_id`, when `named` is given only if the row
    /// was projected from the event with that full id; `Err` when the
    /// database did not answer.
    async fn read_decision(
        &self,
        decision_id: &str,
        named: Option<&str>,
    ) -> Result<Option<SupersededDecisionRow>, ()>;
    /// The case row `case_id`; `Err` when the database did not answer.
    async fn read_case(&self, case_id: &str) -> Result<Option<BrokerCaseRow>, ()>;
    /// The governance-role rank of `pubkey`.
    async fn rank_of(&self, pubkey: &str) -> u8;
    /// Run [`SUPERSESSION_CLAIM_SQL`]: the rows it changed.
    async fn claim_slot(&self, admitted: &AdmittedSupersession) -> Result<usize, ()>;
    /// Run [`SUPERSESSION_RELEASE_SQL`] (best effort).
    async fn release_slot(&self, admitted: &AdmittedSupersession);
    /// Store the event as the addressable kind it is.
    async fn store_event(&self, event: &NostrEvent) -> Stored;
    /// Whether the event is stored (`None` when the database did not answer).
    async fn holds_event(&self, event_id: &str) -> Option<bool>;
    /// Project the stored supersession through the ADR-2010 stage machine.
    async fn project(&self, event: &NostrEvent) -> ReceiptOutcome;
    /// Run [`WITHDRAW_RESPONSE_SQL`] (best effort).
    async fn withdraw(&self, event: &NostrEvent);
}

/// The checks before storage. `Ok(None)` for an event that is not a
/// superseding kind-31403; `Err(reason)` refuses it with `OK false`.
pub(crate) async fn admit<I: SupersessionIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
) -> Result<Option<AdmittedSupersession>, String> {
    if event.kind != governance::KIND_ACTION_RESPONSE {
        return Ok(None);
    }
    let Some(target_event_id) = governance::extract_supersedes_target(&event.tags) else {
        return Ok(None);
    };
    let case_id = governance::extract_d_tag(&event.tags).unwrap_or("");
    let superseded_decision_id = decision_id_for_event(target_event_id);
    let target = io
        .read_decision(&superseded_decision_id, Some(target_event_id))
        .await
        .map_err(|()| SUPERSESSION_LOOKUP_FAILED.to_string())?;
    let (original_rank, superseder_rank) = match &target {
        Some(t) => (
            io.rank_of(&t.broker_pubkey).await,
            io.rank_of(&event.pubkey).await,
        ),
        None => (0, 0),
    };
    let held = target.as_ref().map(|t| governance::SupersededDecision {
        signer: &t.broker_pubkey,
        case_id: &t.case_id,
        superseded_by: t.superseded_by.as_deref(),
    });
    if let Some(reason) =
        governance::supersession_refusal(event, held.as_ref(), original_rank, superseder_rank)
    {
        return Err(reason.to_string());
    }
    let Some(target) = target else {
        return Err(governance::SUPERSESSION_TARGET_MISSING.to_string());
    };
    let case_row = io
        .read_case(case_id)
        .await
        .map_err(|()| SUPERSESSION_LOOKUP_FAILED.to_string())?;
    let ctx = SupersessionContext {
        case_id,
        superseded_case_id: &target.case_id,
        superseded_by: target.superseded_by.as_deref(),
        case_row: case_row.as_ref(),
    };
    let plan = plan_supersession(
        &event.id,
        Some(target_event_id),
        &event.content,
        &event.pubkey,
        &target.broker_pubkey,
        original_rank,
        superseder_rank,
        &ctx,
        event.created_at,
    )
    .map_err(|e| format!("blocked: {}", e.token()))?;
    // A target already marked with this very event was superseded by it: a
    // repeat, or a delivery to complete. Otherwise an expired proposal can
    // still be rejected, but not adopted, and the verb must be the
    // proposal's own (ADR-2013).
    if target.superseded_by.as_deref() != Some(plan.decision_id.as_str()) {
        let stale_after = target.stale_after.map(|t| t as i64);
        if let Some(reason) = governance::expired_proposal_refusal(event, stale_after) {
            return Err(reason.to_string());
        }
        if let Some(reason) = level_refusal(event, target.request_tags.as_deref()) {
            return Err(reason.to_string());
        }
    }
    Ok(Some(AdmittedSupersession {
        case_id: case_id.to_string(),
        superseded_decision_id: plan.superseded_decision_id,
        decision_id: plan.decision_id,
        event_id: event.id.clone(),
    }))
}

/// From storage to the `OK`: take the slot, store, project, and undo both
/// when the projection does not commit. `Ok(stored)` is `OK true`; a repeat of
/// a stored supersession answers `Ok(Stored::Known)`.
pub(crate) async fn store_and_project<I: SupersessionIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedSupersession,
) -> Result<Stored, String> {
    let changed = io
        .claim_slot(admitted)
        .await
        .map_err(|()| SUPERSESSION_LOOKUP_FAILED.to_string())?;
    if changed != 1 {
        let read_back = io
            .read_decision(&admitted.superseded_decision_id, None)
            .await;
        let holder = read_back
            .as_ref()
            .map(|row| row.as_ref().and_then(|r| r.superseded_by.as_deref()))
            .map_err(|_| ());
        claim_verdict(changed, holder, &admitted.decision_id).map_err(str::to_string)?;
    }

    let stored = match io.store_event(event).await {
        // The addressable insert changes nothing for an id it already holds.
        Stored::Failed if io.holds_event(&event.id).await == Some(true) => Stored::Known,
        other => other,
    };
    if !stored.is_saved() {
        // The store may have committed and still reported an error, with a
        // read-back that did not answer. The withdraw removes such a copy
        // (nothing projected it); the release frees the slot only once the
        // event is not stored. Both are guarded in their own statements.
        io.withdraw(event).await;
        io.release_slot(admitted).await;
        return Err(SAVE_FAILED.to_string());
    }

    if io.project(event).await.is_applied() {
        return Ok(stored);
    }
    if stored == Stored::New {
        io.withdraw(event).await;
    }
    io.release_slot(admitted).await;
    Err(SUPERSESSION_NOT_RECORDED.to_string())
}

/// The relay's own [`SupersessionIo`]: D1, the role ranks and the existing
/// store and projection.
#[async_trait(?Send)]
impl SupersessionIo for NostrRelayDO {
    async fn read_decision(
        &self,
        decision_id: &str,
        named: Option<&str>,
    ) -> Result<Option<SupersededDecisionRow>, ()> {
        let db = self.env.d1("DB").map_err(|_| ())?;
        Self::load_superseded_decision(&db, decision_id, named).await
    }

    async fn read_case(&self, case_id: &str) -> Result<Option<BrokerCaseRow>, ()> {
        let db = self.env.d1("DB").map_err(|_| ())?;
        Self::load_broker_case(&db, case_id).await
    }

    async fn rank_of(&self, pubkey: &str) -> u8 {
        self.governance_rank(pubkey).await
    }

    async fn claim_slot(&self, a: &AdmittedSupersession) -> Result<usize, ()> {
        let db = self.env.d1("DB").map_err(|_| ())?;
        let result = db
            .prepare(SUPERSESSION_CLAIM_SQL)
            .bind(&[
                JsValue::from_str(&a.decision_id),
                JsValue::from_str(&a.superseded_decision_id),
                JsValue::from_str(&a.case_id),
            ])
            .map_err(|_| ())?
            .run()
            .await
            .map_err(|_| ())?;
        // A count D1 did not report is read as "not taken": the read-back
        // then decides, and never lets a second successor through.
        Ok(result
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0))
    }

    async fn release_slot(&self, a: &AdmittedSupersession) {
        let Ok(db) = self.env.d1("DB") else {
            worker::console_error!(
                "supersession {} slot not released: no database",
                a.decision_id
            );
            return;
        };
        let run = match db.prepare(SUPERSESSION_RELEASE_SQL).bind(&[
            JsValue::from_str(&a.decision_id),
            JsValue::from_str(&a.superseded_decision_id),
            JsValue::from_str(&a.event_id),
        ]) {
            Ok(stmt) => stmt.run().await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = run {
            worker::console_error!("supersession {} slot not released: {e}", a.decision_id);
        }
    }

    async fn store_event(&self, event: &NostrEvent) -> Stored {
        self.save_event(event, EventTreatment::ParameterizedReplaceable)
            .await
    }

    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        self.kanban_event_known(event_id).await
    }

    async fn project(&self, event: &NostrEvent) -> ReceiptOutcome {
        self.project_supersession(event).await
    }

    async fn withdraw(&self, event: &NostrEvent) {
        let Ok(db) = self.env.d1("DB") else {
            worker::console_error!("supersession {} not withdrawn: no database", event.id);
            return;
        };
        let run = match db.prepare(WITHDRAW_RESPONSE_SQL).bind(&[
            JsValue::from_str(&event.id),
            JsValue::from_str(&event.pubkey),
        ]) {
            Ok(stmt) => stmt.run().await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = run {
            worker::console_error!("supersession {} not withdrawn: {e}", event.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::receipts::test_support::governance_db;
    use crate::relay_do::receipts::{
        self, AcceptOutcome, AppealCommit, ProjectionCommit, ReceiptOutcome, ReceiptStage,
        ReceiptStore, SupersessionCommit, PROJECTION_RECEIPT_SQL, SUPERSESSION_CASE_SQL,
        SUPERSESSION_DECISION_SQL, SUPERSESSION_MARK_SQL,
    };
    use crate::relay_do::storage::{addressable_insert_sql, ADDRESSABLE_PRUNE_SQL};
    use nostr_bbs_core::event::{sign_event_deterministic, UnsignedEvent};
    use nostr_bbs_core::keys::signing_key_from_bytes;
    use rusqlite::{params, Connection, OptionalExtension};
    use std::collections::HashMap;

    const AGENT: [u8; 32] = [0x11; 32];
    const DECIDER: [u8; 32] = [0x22; 32];
    const OWNER: [u8; 32] = [0x23; 32];
    const OTHER_ADMIN: [u8; 32] = [0x24; 32];
    const CASE: &str = "vc-elev-golden-example";

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("test future parked"),
        }
    }

    fn pubkey(secret: [u8; 32]) -> String {
        hex::encode(
            signing_key_from_bytes(&secret)
                .unwrap()
                .verifying_key()
                .to_bytes(),
        )
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn sign(secret: [u8; 32], at: u64, tags: Vec<Vec<String>>, content: &str) -> NostrEvent {
        let sk = signing_key_from_bytes(&secret).unwrap();
        sign_event_deterministic(
            UnsignedEvent {
                pubkey: pubkey(secret),
                created_at: at,
                kind: governance::KIND_ACTION_RESPONSE,
                tags,
                content: content.into(),
            },
            &sk,
        )
        .unwrap()
    }

    /// A reasoned superseding decision on [`CASE`].
    fn supersede(secret: [u8; 32], at: u64, target: &NostrEvent) -> NostrEvent {
        supersede_with(
            secret,
            at,
            target,
            r#"{"action":"reject","reasoning":"the grant no longer holds"}"#,
        )
    }

    fn supersede_with(secret: [u8; 32], at: u64, target: &NostrEvent, content: &str) -> NostrEvent {
        sign(
            secret,
            at,
            vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
            content,
        )
    }

    /// The relay's tables, the role ranks it would read, and one switch that
    /// makes the next projection batch fail as a D1 error would.
    struct Relay {
        conn: Connection,
        ranks: HashMap<String, u8>,
        fail_next_projection: std::cell::Cell<bool>,
        fail_next_store: std::cell::Cell<bool>,
    }

    /// A relay holding a decided case whose first-order decision `DECIDER`
    /// signed, stored and projected. Returns the relay and that decision.
    fn relay() -> (Relay, NostrEvent) {
        let conn = governance_db();
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        let request = format!("{:0>64}", "1");
        conn.execute(
            "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
             created_by, nostr_event_id, created_at, updated_at, effective_tier) \
             VALUES (?1, 'manual_submission', 'opaque', 'x', 't', 'decided', ?2, ?3, 1, 1, 'medium')",
            params![CASE, pubkey(AGENT), request],
        )
        .unwrap();
        let decision = sign(
            DECIDER,
            100,
            vec![tag(&["d", CASE]), tag(&["e", &request])],
            r#"{"action":"approve","reasoning":"the grant holds"}"#,
        );
        conn.execute(
            "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, \
             reasoning, decided_at) VALUES (?1, ?2, 'approve', ?3, 'the grant holds', 100)",
            params![decision_id_for_event(&decision.id), CASE, decision.pubkey],
        )
        .unwrap();
        let ranks = HashMap::from([
            (pubkey(DECIDER), 3),
            (pubkey(OTHER_ADMIN), 3),
            (pubkey(OWNER), 4),
        ]);
        let relay = Relay {
            conn,
            ranks,
            fail_next_projection: std::cell::Cell::new(false),
            fail_next_store: std::cell::Cell::new(false),
        };
        assert!(relay.store(&decision));
        (relay, decision)
    }

    impl Relay {
        fn rank(&self, pubkey: &str) -> u8 {
            self.ranks.get(pubkey).copied().unwrap_or(0)
        }

        fn target(&self, decision_id: &str) -> Option<SupersededDecisionRow> {
            self.conn
                .query_row(
                    SUPERSEDED_DECISION_SQL,
                    rusqlite::params![decision_id, None::<String>],
                    |r| {
                        Ok(SupersededDecisionRow {
                            broker_pubkey: r.get(0)?,
                            case_id: r.get(1)?,
                            superseded_by: r.get(2)?,
                            stale_after: r.get::<_, Option<i64>>(3)?.map(|t| t as f64),
                            request_tags: r.get(4)?,
                        })
                    },
                )
                .optional()
                .unwrap()
        }

        fn case_row(&self, case_id: &str) -> Option<BrokerCaseRow> {
            self.conn
                .query_row(
                    "SELECT category, state, effective_tier, nostr_event_id, created_by, \
                     from_share_state, to_share_state FROM broker_cases WHERE id = ?1",
                    [case_id],
                    |r| {
                        Ok(BrokerCaseRow {
                            category: r.get(0)?,
                            state: r.get(1)?,
                            effective_tier: r.get(2)?,
                            nostr_event_id: r.get(3)?,
                            created_by: r.get(4)?,
                            from_share_state: r.get(5)?,
                            to_share_state: r.get(6)?,
                        })
                    },
                )
                .optional()
                .unwrap()
        }

        /// `save_event`'s addressable arm, against SQLite.
        fn store(&self, e: &NostrEvent) -> bool {
            let d = governance::extract_d_tag(&e.tags).unwrap_or("").to_string();
            let landed = self
                .conn
                .execute(
                    addressable_insert_sql(e.kind),
                    params![
                        e.id,
                        e.pubkey,
                        e.created_at as i64,
                        e.kind as i64,
                        serde_json::to_string(&e.tags).unwrap(),
                        e.content,
                        e.sig,
                        d,
                        0
                    ],
                )
                .unwrap();
            self.conn
                .execute(
                    ADDRESSABLE_PRUNE_SQL,
                    params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
                )
                .unwrap();
            landed > 0
        }

        /// `project_supersession`, against SQLite: the plan against the rows
        /// as they are now, then the ADR-2010 stage machine over the real
        /// batch statements.
        fn project(&self, e: &NostrEvent) -> ReceiptOutcome {
            let Some(correlation) = receipts::correlate(e) else {
                return ReceiptOutcome::Uncorrelated;
            };
            let target_event = governance::extract_supersedes_target(&e.tags).unwrap();
            let target = self.target(&decision_id_for_event(target_event));
            let case_row = self.case_row(&correlation.case_id);
            let Some(target) = target else {
                return ReceiptOutcome::ProjectionFailed {
                    error: "supersession_target_missing".into(),
                };
            };
            let ctx = SupersessionContext {
                case_id: &correlation.case_id,
                superseded_case_id: &target.case_id,
                superseded_by: target.superseded_by.as_deref(),
                case_row: case_row.as_ref(),
            };
            let proj = match plan_supersession(
                &e.id,
                Some(target_event),
                &e.content,
                &e.pubkey,
                &target.broker_pubkey,
                self.rank(&target.broker_pubkey),
                self.rank(&e.pubkey),
                &ctx,
                e.created_at,
            ) {
                Ok(p) => p,
                Err(err) => {
                    let _ = block_on(self.record_accepted(&correlation, 1));
                    let _ = block_on(self.mark_projection_failed(&e.id, &err.token(), 1));
                    return ReceiptOutcome::ProjectionFailed { error: err.token() };
                }
            };
            let commit = SupersessionCommit {
                event_id: e.id.clone(),
                case_id: correlation.case_id.clone(),
                superseded_event_id: target_event.to_string(),
                superseded_decision_id: proj.superseded_decision_id,
                expected_state: case_row.map(|r| r.state).unwrap_or_default(),
                decision_id: proj.decision_id,
                outcome: proj.outcome,
                outcome_detail: proj.outcome_detail,
                reasoning: proj.reasoning,
                broker_pubkey: e.pubkey.clone(),
                decided_at: e.created_at,
                signed_event: receipts::signed_event_json(e),
            };
            block_on(receipts::apply_with_receipt(
                self,
                &correlation,
                receipts::Commit::Supersession(&commit),
                1,
            ))
        }

        fn stored(&self, id: &str) -> bool {
            self.conn
                .query_row("SELECT count(*) FROM events WHERE id = ?1", [id], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
                == 1
        }

        fn superseded_by(&self, e: &NostrEvent) -> Option<String> {
            self.target(&decision_id_for_event(&e.id))
                .and_then(|t| t.superseded_by)
        }

        /// Stored 31403s that name `target` as the decision they supersede.
        fn stored_successors(&self, target: &NostrEvent) -> Vec<String> {
            let mut stmt = self
                .conn
                .prepare("SELECT id, tags FROM events WHERE kind = 31403")
                .unwrap();
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap();
            rows.map(Result::unwrap)
                .filter(|(_, tags)| {
                    let tags: Vec<Vec<String>> = serde_json::from_str(tags).unwrap();
                    governance::extract_supersedes_target(&tags) == Some(target.id.as_str())
                })
                .map(|(id, _)| id)
                .collect()
        }

        /// Decision rows that name `target` as their prior decision.
        fn projected_successors(&self, target: &NostrEvent) -> Vec<String> {
            let mut stmt = self
                .conn
                .prepare("SELECT decision_id FROM broker_decisions WHERE prior_decision_id = ?1")
                .unwrap();
            stmt.query_map([decision_id_for_event(&target.id)], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }
    }

    #[async_trait(?Send)]
    impl ReceiptStore for Relay {
        async fn record_accepted(
            &self,
            c: &receipts::ReceiptCorrelation,
            at: u64,
        ) -> Result<AcceptOutcome, String> {
            let n = self
                .conn
                .execute(
                    "INSERT OR IGNORE INTO governance_receipts (event_id, kind, case_id, \
                     request_event_id, signer_pubkey, decision_outcome, target_operation, \
                     supersedes_event_id, stage, signed_at, accepted_at, replays) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'relay-accepted', ?9, ?10, 0)",
                    params![
                        c.event_id,
                        c.kind as i64,
                        c.case_id,
                        c.request_event_id,
                        c.signer_pubkey,
                        c.decision_outcome,
                        c.target_operation,
                        c.supersedes_event_id,
                        c.signed_at as i64,
                        at as i64
                    ],
                )
                .map_err(|e| e.to_string())?;
            if n == 1 {
                return Ok(AcceptOutcome::Fresh);
            }
            let (stage, replays): (String, i64) = self
                .conn
                .query_row(
                    "UPDATE governance_receipts SET replays = replays + 1 WHERE event_id = ?1 \
                     RETURNING stage, replays",
                    [&c.event_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| e.to_string())?;
            Ok(AcceptOutcome::Replay {
                stage: ReceiptStage::parse(&stage).unwrap(),
                replays: replays as u32,
            })
        }

        async fn commit_projection(&self, _: &ProjectionCommit) -> Result<(), String> {
            Err("not a first-order decision".into())
        }

        async fn commit_appeal(&self, _: &AppealCommit) -> Result<(), String> {
            Err("not an appeal".into())
        }

        /// `D1ReceiptStore::commit_supersession`: one transaction, every
        /// statement required to change exactly one row.
        async fn commit_supersession(&self, c: &SupersessionCommit) -> Result<(), String> {
            if self.fail_next_projection.replace(false) {
                return Err("D1_ERROR: projection batch aborted".into());
            }
            let tx = self.conn.unchecked_transaction().unwrap();
            let changes = [
                tx.execute(
                    SUPERSESSION_DECISION_SQL,
                    params![
                        c.decision_id,
                        c.case_id,
                        c.outcome,
                        c.outcome_detail,
                        c.broker_pubkey,
                        c.reasoning,
                        c.superseded_decision_id,
                        c.decided_at as i64,
                        c.expected_state,
                        c.event_id,
                        c.signed_event
                    ],
                )
                .unwrap(),
                tx.execute(
                    SUPERSESSION_MARK_SQL,
                    params![c.decision_id, c.superseded_decision_id],
                )
                .unwrap(),
                tx.execute(
                    SUPERSESSION_CASE_SQL,
                    params![c.broker_pubkey, c.decided_at as i64, c.case_id],
                )
                .unwrap(),
                tx.execute(
                    PROJECTION_RECEIPT_SQL,
                    params![
                        ReceiptStage::ProjectionCommitted.as_str(),
                        c.decided_at as i64,
                        c.decision_id,
                        c.event_id
                    ],
                )
                .unwrap(),
            ];
            tx.commit().unwrap();
            if changes.iter().all(|n| *n == 1) {
                Ok(())
            } else {
                Err(format!("projection conflict: {changes:?}"))
            }
        }

        async fn mark_projection_failed(
            &self,
            event_id: &str,
            error: &str,
            at: u64,
        ) -> Result<(), String> {
            self.conn
                .execute(
                    "UPDATE governance_receipts SET stage = 'projection-failed', \
                     stage_error = ?1, accepted_at = COALESCE(accepted_at, ?2) \
                     WHERE event_id = ?3 AND stage != 'projection-committed'",
                    params![error, at as i64, event_id],
                )
                .map_err(|e| e.to_string())?;
            Ok(())
        }
    }

    #[async_trait(?Send)]
    impl SupersessionIo for Relay {
        async fn read_decision(
            &self,
            decision_id: &str,
            _named: Option<&str>,
        ) -> Result<Option<SupersededDecisionRow>, ()> {
            Ok(self.target(decision_id))
        }

        async fn read_case(&self, case_id: &str) -> Result<Option<BrokerCaseRow>, ()> {
            Ok(self.case_row(case_id))
        }

        async fn rank_of(&self, pubkey: &str) -> u8 {
            self.rank(pubkey)
        }

        async fn claim_slot(&self, a: &AdmittedSupersession) -> Result<usize, ()> {
            self.conn
                .execute(
                    SUPERSESSION_CLAIM_SQL,
                    params![a.decision_id, a.superseded_decision_id, a.case_id],
                )
                .map_err(|_| ())
        }

        async fn release_slot(&self, a: &AdmittedSupersession) {
            self.conn
                .execute(
                    SUPERSESSION_RELEASE_SQL,
                    params![a.decision_id, a.superseded_decision_id, a.event_id],
                )
                .unwrap();
        }

        async fn store_event(&self, event: &NostrEvent) -> Stored {
            if self.fail_next_store.replace(false) {
                return Stored::Failed;
            }
            if self.store(event) {
                Stored::New
            } else {
                Stored::Failed
            }
        }

        async fn holds_event(&self, event_id: &str) -> Option<bool> {
            Some(self.stored(event_id))
        }

        async fn project(&self, event: &NostrEvent) -> ReceiptOutcome {
            Relay::project(self, event)
        }

        async fn withdraw(&self, event: &NostrEvent) {
            self.conn
                .execute(WITHDRAW_RESPONSE_SQL, params![event.id, event.pubkey])
                .unwrap();
        }
    }

    /// The handler's checks before storage (`handle_event` calls [`admit`]).
    fn admit(r: &Relay, e: &NostrEvent) -> Result<AdmittedSupersession, String> {
        block_on(super::admit(r, e)).map(|a| a.expect("a supersession"))
    }

    /// The handler from storage to the `OK` (`handle_event` calls
    /// [`store_and_project`] in place of `save_event`).
    fn store_and_project(
        r: &Relay,
        e: &NostrEvent,
        admitted: &AdmittedSupersession,
    ) -> Result<Stored, String> {
        block_on(super::store_and_project(r, e, admitted))
    }

    /// The relay's EVENT path for a superseding 31403: `Ok` is `OK true`.
    fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
        let admitted = admit(r, e)?;
        store_and_project(r, e, &admitted)
    }

    #[test]
    fn after_a_committed_supersession_a_second_one_is_refused_and_not_stored() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        ingest(&relay, &first).unwrap();
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&first.id))
        );
        let second = supersede(OWNER, 300, &decision);
        assert_eq!(
            ingest(&relay, &second),
            Err("blocked: supersession_target_already_superseded".to_string())
        );
        assert!(!relay.stored(&second.id));
        assert_eq!(relay.stored_successors(&decision), vec![first.id.clone()]);
        assert_eq!(relay.projected_successors(&decision).len(), 1);
    }

    #[test]
    fn a_supersession_its_projection_would_refuse_is_not_stored_so_a_second_one_is_the_only_successor(
    ) {
        let (relay, decision) = relay();
        // No stated reason: the projection refuses it (DDD §7a.2 point 3),
        // so before this change it was stored, acknowledged and broadcast
        // while the decision stayed effective for the next supersession.
        let unreasoned = supersede_with(DECIDER, 200, &decision, r#"{"action":"reject"}"#);
        assert_eq!(
            ingest(&relay, &unreasoned),
            Err("blocked: supersession_reason_missing".to_string())
        );
        assert!(!relay.stored(&unreasoned.id), "a refusal stores nothing");
        assert_eq!(relay.superseded_by(&decision), None);

        let second = supersede(OWNER, 300, &decision);
        ingest(&relay, &second).unwrap();
        assert_eq!(relay.stored_successors(&decision), vec![second.id.clone()]);
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&second.id))
        );
    }

    #[test]
    fn of_two_concurrent_supersessions_of_one_decision_only_one_is_stored() {
        let (relay, decision) = relay();
        let a = supersede(DECIDER, 200, &decision);
        let b = supersede(OWNER, 201, &decision);
        // Both pass the checks before either reaches storage, as two
        // EVENT frames interleaving across the handler's awaits do.
        let admitted_a = admit(&relay, &a).unwrap();
        let admitted_b = admit(&relay, &b).unwrap();
        let first = store_and_project(&relay, &a, &admitted_a);
        let second = store_and_project(&relay, &b, &admitted_b);
        assert_eq!(first, Ok(Stored::New));
        assert_eq!(
            second,
            Err("blocked: supersession_target_already_superseded".to_string())
        );
        assert_eq!(relay.stored_successors(&decision), vec![a.id.clone()]);
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&a.id))
        );
        assert_eq!(relay.projected_successors(&decision).len(), 1);
    }

    #[test]
    fn a_chain_of_three_supersessions_is_stored_and_projected_link_by_link() {
        let (relay, decision) = relay();
        let one = supersede(DECIDER, 200, &decision);
        ingest(&relay, &one).unwrap();
        let two = supersede(OWNER, 300, &one);
        ingest(&relay, &two).unwrap();
        let three = supersede(OWNER, 400, &two);
        ingest(&relay, &three).unwrap();
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&one.id))
        );
        assert_eq!(
            relay.superseded_by(&one),
            Some(decision_id_for_event(&two.id))
        );
        assert_eq!(
            relay.superseded_by(&two),
            Some(decision_id_for_event(&three.id))
        );
        assert_eq!(relay.superseded_by(&three), None, "the head is effective");
        // Each signer's newer 31403 on the case replaces their older one
        // (NIP-33), so the owner's middle link is no longer held; the chain
        // itself lives in the decision rows.
        assert!(relay.stored(&one.id));
        assert!(!relay.stored(&two.id));
        assert!(relay.stored(&three.id));
        // A fourth supersession of a link that is no longer the head fails.
        let stale = supersede(OWNER, 500, &one);
        assert_eq!(
            ingest(&relay, &stale),
            Err("blocked: supersession_target_already_superseded".to_string())
        );
        assert!(!relay.stored(&stale.id));
        assert!(relay.stored(&three.id), "the head's envelope survives");
    }

    #[test]
    fn a_repeat_of_a_stored_supersession_is_acknowledged_and_changes_nothing() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(ingest(&relay, &first), Ok(Stored::Known));
        assert_eq!(relay.projected_successors(&decision).len(), 1);
        assert_eq!(relay.stored_successors(&decision), vec![first.id.clone()]);
    }

    #[test]
    fn a_supersession_the_store_refuses_gives_its_slot_back() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        relay.fail_next_store.set(true);
        assert_eq!(ingest(&relay, &first), Err(SAVE_FAILED.to_string()));
        assert_eq!(relay.superseded_by(&decision), None);
        // The decision can still be superseded, by anyone entitled to.
        let second = supersede(OWNER, 300, &decision);
        assert_eq!(ingest(&relay, &second), Ok(Stored::New));
    }

    #[test]
    fn a_projection_that_does_not_commit_withdraws_the_event_and_gives_the_slot_back() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        relay.fail_next_projection.set(true);
        assert_eq!(
            ingest(&relay, &first),
            Err(SUPERSESSION_NOT_RECORDED.to_string())
        );
        assert!(!relay.stored(&first.id), "OK false means not stored");
        assert_eq!(relay.superseded_by(&decision), None);
        assert!(relay.projected_successors(&decision).is_empty());
        // A retry of the same signed event goes through.
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&first.id))
        );
    }

    #[test]
    fn a_case_that_moves_between_the_checks_and_the_batch_refuses_and_withdraws() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        let admitted = admit(&relay, &first).unwrap();
        relay
            .conn
            .execute("UPDATE broker_cases SET state = 'open'", [])
            .unwrap();
        assert_eq!(
            store_and_project(&relay, &first, &admitted),
            Err(SUPERSESSION_NOT_RECORDED.to_string())
        );
        assert!(!relay.stored(&first.id));
        assert_eq!(relay.superseded_by(&decision), None);
    }

    #[test]
    fn a_slot_whose_event_was_never_stored_is_completed_by_resending_that_event() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        let admitted = admit(&relay, &first).unwrap();
        // The isolate is lost after the claim and before the store.
        block_on(relay.claim_slot(&admitted)).unwrap();
        assert!(!relay.stored(&first.id));
        // Another supersession is refused: the slot is taken.
        let other = supersede(OWNER, 300, &decision);
        assert_eq!(
            ingest(&relay, &other),
            Err(governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED.to_string())
        );
        // The same signed event, sent again, completes it.
        assert_eq!(ingest(&relay, &first), Ok(Stored::New));
        assert_eq!(relay.stored_successors(&decision), vec![first.id.clone()]);
        assert_eq!(relay.projected_successors(&decision).len(), 1);
    }

    #[test]
    fn a_supersession_the_projection_would_refuse_is_refused_with_its_token() {
        let (relay, decision) = relay();
        // A machine decider on a case whose effective tier is high.
        relay
            .conn
            .execute("UPDATE broker_cases SET effective_tier = 'high'", [])
            .unwrap();
        let machine = supersede_with(
            DECIDER,
            200,
            &decision,
            r#"{"action":"reject","reasoning":"auto","decided_by":"system:gate"}"#,
        );
        assert_eq!(
            ingest(&relay, &machine),
            Err("blocked: supersession_human_required".to_string())
        );
        // An equal-rank signer who did not sign the decision.
        let peer = supersede(OTHER_ADMIN, 210, &decision);
        assert_eq!(
            ingest(&relay, &peer),
            Err(governance::SUPERSESSION_UNAUTHORISED.to_string())
        );
        // The case's own requester (self-review).
        let mut ranked = relay;
        ranked.ranks.insert(pubkey(AGENT), 5);
        let own_case = supersede(AGENT, 220, &decision);
        assert_eq!(
            ingest(&ranked, &own_case),
            Err("blocked: self_review".to_string())
        );
        for e in [&machine, &peer, &own_case] {
            assert!(!ranked.stored(&e.id));
        }
        assert_eq!(ranked.superseded_by(&decision), None);
    }

    #[test]
    fn the_claim_verdict() {
        assert_eq!(claim_verdict(1, Ok(None), "dec-a"), Ok(Claim::Taken));
        assert_eq!(
            claim_verdict(0, Ok(Some("dec-a")), "dec-a"),
            Ok(Claim::AlreadyOurs)
        );
        assert_eq!(
            claim_verdict(0, Ok(Some("dec-b")), "dec-a"),
            Err(governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED)
        );
        // Zero rows and no mark: the target left its case or vanished between
        // the checks and the claim; it is not this event's to take.
        assert_eq!(
            claim_verdict(0, Ok(None), "dec-a"),
            Err(governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED)
        );
        assert_eq!(
            claim_verdict(0, Err(()), "dec-a"),
            Err(SUPERSESSION_LOOKUP_FAILED)
        );
    }

    #[test]
    fn the_release_never_undoes_a_committed_supersession() {
        let (relay, decision) = relay();
        let first = supersede(DECIDER, 200, &decision);
        let admitted = admit(&relay, &first).unwrap();
        store_and_project(&relay, &first, &admitted).unwrap();
        block_on(relay.release_slot(&admitted));
        assert_eq!(
            relay.superseded_by(&decision),
            Some(decision_id_for_event(&first.id))
        );
    }

    /// In the EVENT handler the checks run before the save, the claim, store
    /// and projection replace it, and a supersession is not projected again
    /// after the `OK`.
    #[test]
    fn the_handler_checks_before_storage_and_projects_before_the_ok() {
        let src = include_str!("nip_handlers.rs");
        let admit = src
            .find("super::supersession_gate::admit(self, &event).await")
            .expect("the handler runs the checks");
        let store = src
            .find("super::supersession_gate::store_and_project(self, &event, admitted).await")
            .expect("the handler claims, stores and projects");
        let save = src
            .find("None => self.save_event(&event, treatment).await,")
            .expect("other events are saved as before");
        let ok = src
            .find("Self::send_ok(ws, &event.id, true, \"\");\n            self.broadcast_event(&event).await;\n            // Activity")
            .expect("the handler acknowledges a stored event");
        assert!(admit < store && store < save && save < ok);
        assert!(
            !src.contains("let receipt = self.project_supersession(&event).await;"),
            "no projection of a supersession after the OK"
        );
    }
}
