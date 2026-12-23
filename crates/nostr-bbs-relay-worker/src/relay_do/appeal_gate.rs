//! An appeal (a kind-31402 with an `appeal`-marked `e` tag) is stored only as
//! the appeal its case takes.
//!
//! The relay used to check an appeal's shape (a `case` tag distinct from its
//! `d`) before storage and everything else after the `OK`: the appellant's
//! standing (the case's requester of record), the cited decision (it exists
//! and is on that case) and the case's state (decided). A refused appeal was
//! stored and broadcast, so a subscriber saw an appeal the relay never acted
//! on, and of two appeals of one case both were stored though only one
//! reopened it.
//!
//! Now, in the order the handler runs them (the same shape as
//! `decision_gate`):
//!
//! 1. [`admit`] runs every check the appeal projection makes, before storage:
//!    the core rule [`governance::appeal_refusal`] (case exists, standing,
//!    cited decision exists and is on the case, case decided), then the
//!    projection's own [`plan_appeal`]. A refusal is `OK false` with
//!    `blocked: <token>` and nothing is stored. A repeat of an appeal the
//!    relay has already projected is admitted.
//! 2. [`claim`] projects the appeal before storing it: `APPEAL_REOPEN_SQL`
//!    reopens the case only while it is decided, so of two appeals of one
//!    case exactly one changes a row. The loser is re-checked and refused with
//!    `blocked: case_not_appealable:reopened`, before it is stored.
//! 3. [`store`] stores the event; a store that fails puts the case back
//!    ([`Undo::Appeal`]) and answers `OK false`.
//!
//! Projection first for the same reason as a decision: two appeals are by the
//! same author (only the requester has standing), and when they share a `d`
//! storing the loser would delete the winner's envelope.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;

use super::decision_gate::{GovernanceIo, Undo, SAVE_FAILED};
use super::nip_handlers::{decision_id_for_event, plan_appeal};
use super::receipts::{self, AppealCommit, Commit, ReceiptCorrelation, ReceiptOutcome};
use super::storage::Stored;

/// The reason sent when the case or the cited decision could not be read
/// (nothing is stored; retryable).
pub(crate) const APPEAL_LOOKUP_FAILED: &str = "error: could not look up the appealed case; retry";

/// The reason sent when the reopening did not commit for a reason the checks
/// cannot name (nothing is stored; retryable).
pub(crate) const APPEAL_NOT_RECORDED: &str = "error: the relay could not record the appeal; retry";

/// An appeal [`admit`] let through.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AdmittedAppeal {
    /// The relay has already projected this very appeal.
    Repeat,
    /// An appeal to project, and what undoing it would restore.
    Fresh {
        correlation: Box<ReceiptCorrelation>,
        commit: AppealCommit,
        prior_state: String,
        prior_updated_at: f64,
    },
}

/// The case an appeal names: its `case` tag.
fn appealed_case(event: &NostrEvent) -> &str {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "case")
        .map_or("", |t| t[1].as_str())
}

/// The checks before storage. `Ok(None)` for an event that is not an appeal;
/// `Err(reason)` refuses it with `OK false`. The handler has already refused a
/// malformed shape (`blocked: appeal_shape`).
pub(crate) async fn admit<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
) -> Result<Option<AdmittedAppeal>, String> {
    if event.kind != governance::KIND_ACTION_REQUEST {
        return Ok(None);
    }
    let Some(cited_event_id) = governance::extract_appeal_target(&event.tags) else {
        return Ok(None);
    };
    let Some(correlation) = receipts::correlate(event) else {
        return Err("blocked: appeal_shape".to_string());
    };
    let stage = io
        .receipt_stage(&event.id)
        .await
        .map_err(|()| APPEAL_LOOKUP_FAILED.to_string())?;
    if stage
        .as_deref()
        .and_then(receipts::ReceiptStage::parse)
        .is_some_and(|s| !s.awaits_projection())
    {
        return Ok(Some(AdmittedAppeal::Repeat));
    }
    let case_id = appealed_case(event);
    // The appeal is stored at (31402, appellant, d); a `d` that is a
    // case's id would replace the appellant's request that case holds.
    let own_d = governance::extract_d_tag(&event.tags).unwrap_or("");
    let d_is_a_case = !own_d.is_empty()
        && io
            .read_case(own_d)
            .await
            .map_err(|()| APPEAL_LOOKUP_FAILED.to_string())?
            .is_some();
    if let Some(reason) = governance::appeal_d_refusal(event, d_is_a_case) {
        return Err(reason.to_string());
    }
    let case = io
        .read_case(case_id)
        .await
        .map_err(|()| APPEAL_LOOKUP_FAILED.to_string())?;
    let cited_decision_id = decision_id_for_event(cited_event_id);
    let cited_case = io
        .decision_case(cited_event_id)
        .await
        .map_err(|()| APPEAL_LOOKUP_FAILED.to_string())?;
    let held = case.as_ref().map(|c| governance::AppealedCase {
        created_by: &c.created_by,
        state: &c.state,
    });
    if let Some(reason) = governance::appeal_refusal(event, held.as_ref(), cited_case.as_deref()) {
        return Err(reason);
    }
    let row = case.as_ref().map(|c| c.as_broker_row());
    // The projection's own plan, which a test holds to the core rule; should
    // they ever disagree, the plan's token is the honest reason.
    plan_appeal(&event.pubkey, case_id, row.as_ref(), cited_case.as_deref())
        .map_err(|refusal| format!("blocked: {}", refusal.token()))?;
    let Some(case) = case else {
        return Err(governance::APPEAL_CASE_MISSING.to_string());
    };
    // Reopened after its proposal expired, the case could take no decision.
    if let Some(reason) = case.expiry_refusal(event) {
        return Err(reason.to_string());
    }
    Ok(Some(AdmittedAppeal::Fresh {
        correlation: Box::new(correlation),
        commit: AppealCommit {
            event_id: event.id.clone(),
            case_id: case_id.to_string(),
            appellant: event.pubkey.clone(),
            cited_event_id: cited_event_id.to_string(),
            cited_decision_id,
            at: event.created_at,
        },
        prior_state: case.state.clone(),
        prior_updated_at: case.updated_at,
    }))
}

/// Reopen the case before the appeal is stored. `Ok(true)` when this delivery
/// reopened it, `Ok(false)` for a repeat; `Err(reason)` refuses the appeal,
/// which is not stored.
pub(crate) async fn claim<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedAppeal,
) -> Result<bool, String> {
    let AdmittedAppeal::Fresh {
        correlation,
        commit,
        ..
    } = admitted
    else {
        return Ok(false);
    };
    match io.commit(correlation, Commit::Appeal(commit)).await {
        ReceiptOutcome::Committed { .. } | ReceiptOutcome::Reconciled { .. } => return Ok(true),
        ReceiptOutcome::DuplicateIgnored { .. } => return Ok(false),
        _ => {}
    }
    match admit(io, event).await {
        Err(reason) => {
            io.note_refusal(&event.id, &reason).await;
            Err(reason)
        }
        Ok(Some(AdmittedAppeal::Repeat)) => Ok(false),
        Ok(_) => Err(APPEAL_NOT_RECORDED.to_string()),
    }
}

/// Store an appeal [`claim`] projected, and put the case back when the store
/// fails. `Ok(stored)` is `OK true`.
pub(crate) async fn store<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedAppeal,
    projected_here: bool,
) -> Result<Stored, String> {
    let stored = match io.store_event(event).await {
        Stored::Failed if io.holds_event(&event.id).await == Some(true) => Stored::Known,
        other => other,
    };
    if stored.is_saved() {
        return Ok(stored);
    }
    if let (
        true,
        AdmittedAppeal::Fresh {
            commit,
            prior_state,
            prior_updated_at,
            ..
        },
    ) = (projected_here, admitted)
    {
        io.undo(&Undo::Appeal {
            event_id: commit.event_id.clone(),
            case_id: commit.case_id.clone(),
            prior_state: prior_state.clone(),
            prior_updated_at: *prior_updated_at,
            at: commit.at,
            cited_decision_id: commit.cited_decision_id.clone(),
        })
        .await;
    }
    Err(SAVE_FAILED.to_string())
}

/// From the checks' verdict to the `OK`: reopen, then store.
pub(crate) async fn project_and_store<I: GovernanceIo + ?Sized>(
    io: &I,
    event: &NostrEvent,
    admitted: &AdmittedAppeal,
) -> Result<Stored, String> {
    let projected_here = claim(io, event, admitted).await?;
    store(io, event, admitted, projected_here).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::decision_gate;
    use crate::relay_do::governance_harness::{
        block_on, decide, sign, tag, Relay, AGENT, CASE, DECIDER, OTHER_ADMIN,
    };

    const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;

    fn admit_(r: &Relay, e: &NostrEvent) -> Result<AdmittedAppeal, String> {
        block_on(super::admit(r, e)).map(|a| a.expect("an appeal"))
    }

    fn claim_(r: &Relay, e: &NostrEvent, a: &AdmittedAppeal) -> Result<bool, String> {
        block_on(super::claim(r, e, a))
    }

    fn store_(r: &Relay, e: &NostrEvent, a: &AdmittedAppeal, here: bool) -> Result<Stored, String> {
        block_on(super::store(r, e, a, here))
    }

    /// The relay's EVENT path for an appeal: `Ok` is `OK true`.
    fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
        let admitted = admit_(r, e)?;
        let here = claim_(r, e, &admitted)?;
        store_(r, e, &admitted, here)
    }

    /// The EVENT path for a first-order decision (`decision_gate`).
    fn decide_(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
        let admitted = block_on(decision_gate::admit(r, e))?.expect("a decision");
        block_on(decision_gate::project_and_store(r, e, &admitted))
    }

    /// An appeal of `cited` on `case`, under its own `d`.
    fn appeal(secret: [u8; 32], at: u64, d: &str, case: &str, cited: &str) -> NostrEvent {
        sign(
            secret,
            governance::KIND_ACTION_REQUEST,
            at,
            vec![
                tag(&["d", d]),
                tag(&["case", case]),
                tag(&["e", cited, "", "appeal"]),
            ],
            r#"{"fields":{"grounds":"the cited source was misread"}}"#,
        )
    }

    /// A relay whose case [`DECIDER`] decided; returns it and the decision.
    fn decided() -> (Relay, NostrEvent) {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision).unwrap();
        assert_eq!(relay.state(), "decided");
        (relay, decision)
    }

    #[test]
    fn an_appeal_by_anyone_but_the_requester_is_refused_and_not_stored() {
        let (relay, decision) = decided();
        let stranger = appeal(OTHER_ADMIN, 200, "appeal-1", CASE, &decision.id);
        assert_eq!(
            ingest(&relay, &stranger),
            Err(governance::APPEAL_NO_STANDING.to_string())
        );
        assert!(!relay.stored(&stranger.id), "OK false means not stored");
        assert_eq!(relay.state(), "decided");
        assert_eq!(relay.receipt(&stranger.id), None);
    }

    #[test]
    fn an_appeal_on_a_case_that_is_not_decided_is_refused_and_not_stored() {
        let (relay, request) = Relay::with_case("open", None);
        // A decision on another case, so the cited target exists (its kept
        // event names the full id the appeal cites).
        relay
            .conn
            .execute(
                "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, \
                 decided_at, signed_event) VALUES ('dec-0000000000000000', ?1, 'approve', 'x', 1, ?2)",
                rusqlite::params![CASE, format!(r#"{{"id":"{:0>64}"}}"#, "0")],
            )
            .unwrap();
        let early = appeal(AGENT, 200, "appeal-1", CASE, &format!("{:0>64}", "0"));
        assert_eq!(
            ingest(&relay, &early),
            Err(format!(
                "{}open",
                governance::APPEAL_CASE_NOT_APPEALABLE_PREFIX
            ))
        );
        assert!(!relay.stored(&early.id));
        let _ = request;
    }

    #[test]
    fn an_appeal_citing_no_decision_or_another_cases_decision_is_refused() {
        let (relay, decision) = decided();
        let missing = appeal(AGENT, 200, "appeal-1", CASE, &"f".repeat(64));
        assert_eq!(
            ingest(&relay, &missing),
            Err(governance::APPEAL_TARGET_MISSING.to_string())
        );
        relay
            .conn
            .execute(
                "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
                 created_by, nostr_event_id, created_at, updated_at) VALUES ('other-case', \
                 'manual_submission', 'opaque', 'x', 't', 'decided', ?1, 'r', 1, 1)",
                [crate::relay_do::governance_harness::pubkey(AGENT)],
            )
            .unwrap();
        let elsewhere = appeal(AGENT, 210, "appeal-2", "other-case", &decision.id);
        assert_eq!(
            ingest(&relay, &elsewhere),
            Err(governance::APPEAL_TARGET_MISMATCH.to_string())
        );
        let nowhere = appeal(AGENT, 220, "appeal-3", "no-such-case", &decision.id);
        assert_eq!(
            ingest(&relay, &nowhere),
            Err(governance::APPEAL_CASE_MISSING.to_string())
        );
        for e in [&missing, &elsewhere, &nowhere] {
            assert!(!relay.stored(&e.id));
        }
        assert_eq!(relay.state(), "decided");
    }

    #[test]
    fn a_valid_appeal_reopens_the_case_and_is_stored() {
        let (relay, decision) = decided();
        let a = appeal(AGENT, 200, "appeal-1", CASE, &decision.id);
        assert_eq!(ingest(&relay, &a), Ok(Stored::New));
        assert!(relay.stored(&a.id));
        assert_eq!(relay.state(), "reopened");
        assert_eq!(
            relay.receipt(&a.id).as_deref(),
            Some("projection-committed")
        );
        // A repeat is acknowledged and changes nothing.
        assert_eq!(ingest(&relay, &a), Ok(Stored::Known));
        assert_eq!(relay.state(), "reopened");
        // The reopened case takes a fresh first-order decision.
        let (_, request_id) = relay
            .conn
            .query_row(
                "SELECT id, nostr_event_id FROM broker_cases WHERE id = ?1",
                [CASE],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .unwrap();
        let fresh = sign(
            OTHER_ADMIN,
            governance::KIND_ACTION_RESPONSE,
            300,
            vec![tag(&["d", CASE]), tag(&["e", &request_id])],
            r#"{"action":"reject","reasoning":"on appeal the grant does not hold"}"#,
        );
        assert_eq!(decide_(&relay, &fresh), Ok(Stored::New));
        assert_eq!(relay.state(), "decided");
    }

    #[test]
    fn of_two_appeals_racing_on_one_case_exactly_one_is_stored() {
        let (relay, decision) = decided();
        // The requester sends two appeals under one `d`: the newer would
        // replace the older's envelope if it were stored.
        let older = appeal(AGENT, 200, "appeal-1", CASE, &decision.id);
        let newer = appeal(AGENT, 201, "appeal-1", CASE, &decision.id);
        let admitted_old = admit_(&relay, &older).unwrap();
        let admitted_new = admit_(&relay, &newer).unwrap();
        let here = claim_(&relay, &older, &admitted_old).unwrap();
        let lost = claim_(&relay, &newer, &admitted_new);
        assert_eq!(store_(&relay, &older, &admitted_old, here), Ok(Stored::New));
        assert_eq!(
            lost,
            Err(format!(
                "{}reopened",
                governance::APPEAL_CASE_NOT_APPEALABLE_PREFIX
            ))
        );
        // The same reason a sequential loser gets.
        let sequential = appeal(AGENT, 202, "appeal-2", CASE, &decision.id);
        assert_eq!(ingest(&relay, &sequential).map(|_| true), lost);
        assert_eq!(
            relay.stored_of_kind(31402).len(),
            2,
            "the request and one appeal"
        );
        assert!(relay.stored(&older.id) && !relay.stored(&newer.id));
    }

    #[test]
    fn an_appeal_the_store_refuses_puts_the_case_back() {
        let (relay, decision) = decided();
        let a = appeal(AGENT, 200, "appeal-1", CASE, &decision.id);
        relay.fail_next_store.set(true);
        assert_eq!(ingest(&relay, &a), Err(SAVE_FAILED.to_string()));
        assert!(!relay.stored(&a.id));
        assert_eq!(relay.state(), "decided");
        assert_eq!(relay.receipt(&a.id), None);
        assert_eq!(ingest(&relay, &a), Ok(Stored::New));
        assert_eq!(relay.state(), "reopened");
    }

    #[test]
    fn the_core_rule_and_the_appeal_plan_agree() {
        let (relay, decision) = decided();
        for state in ["open", "reopened", "closed", "decided", "superseded"] {
            relay
                .conn
                .execute("UPDATE broker_cases SET state = ?1", [state])
                .unwrap();
            for (secret, case, cited) in [
                (AGENT, CASE, Some(CASE)),
                (OTHER_ADMIN, CASE, Some(CASE)),
                (AGENT, CASE, None),
                (AGENT, CASE, Some("other")),
            ] {
                let e = appeal(secret, 200, "appeal-x", case, &decision.id);
                let row = block_on(GovernanceIo::read_case(&relay, CASE))
                    .unwrap()
                    .unwrap();
                let core = governance::appeal_refusal(
                    &e,
                    Some(&governance::AppealedCase {
                        created_by: &row.created_by,
                        state: &row.state,
                    }),
                    cited,
                );
                let plan = plan_appeal(&e.pubkey, case, Some(&row.as_broker_row()), cited);
                assert_eq!(core.is_none(), plan.is_ok(), "{state} {cited:?}");
                if let Err(refusal) = plan {
                    assert_eq!(core, Some(format!("blocked: {}", refusal.token())));
                }
            }
        }
    }

    /// Item 3 of the 2026-12-21 pass, pinned: which signed decision envelopes
    /// the relay still serves after a chain. A 31403 is addressable by
    /// `(kind, pubkey, d)`, so a signer's newer 31403 on a case replaces their
    /// older one; the decision rows keep the whole chain. No sequence here
    /// deletes the envelope of the decision in force: only superseded or
    /// appealed (historical) ones go, and only when the same signer publishes
    /// again on the case.
    #[test]
    fn only_historical_envelopes_are_replaced_and_the_rows_keep_the_whole_chain() {
        use crate::relay_do::governance_harness::OWNER;
        use crate::relay_do::supersession_gate;
        let (relay, first) = decided();
        let request_id: String = relay
            .conn
            .query_row(
                "SELECT nostr_event_id FROM broker_cases WHERE id = ?1",
                [CASE],
                |r| r.get(0),
            )
            .unwrap();
        // The requester appeals; the case reopens; the same admin decides again.
        let a = appeal(AGENT, 200, "appeal-1", CASE, &first.id);
        ingest(&relay, &a).unwrap();
        let second = sign(
            DECIDER,
            governance::KIND_ACTION_RESPONSE,
            300,
            vec![tag(&["d", CASE]), tag(&["e", &request_id])],
            r#"{"action":"reject","reasoning":"on appeal the grant does not hold"}"#,
        );
        decide_(&relay, &second).unwrap();
        assert!(relay.stored(&second.id), "the decision in force is served");
        assert!(
            !relay.stored(&first.id),
            "the appealed decision's envelope is replaced by the same signer's newer one"
        );
        // The owner supersedes the decision in force.
        let revoke = sign(
            OWNER,
            governance::KIND_ACTION_RESPONSE,
            400,
            vec![tag(&["d", CASE]), tag(&["e", &second.id, "", "supersedes"])],
            r#"{"action":"approve","reasoning":"the grant holds after all"}"#,
        );
        let admitted = block_on(supersession_gate::admit(&relay, &revoke))
            .unwrap()
            .unwrap();
        block_on(supersession_gate::store_and_project(
            &relay, &revoke, &admitted,
        ))
        .unwrap();
        // A different signer: the superseded envelope stays.
        assert!(relay.stored(&second.id) && relay.stored(&revoke.id));
        // The rows hold the whole chain, the superseded link marked.
        assert_eq!(
            relay.decisions(),
            vec![
                governance::decision_id_for_event(&first.id),
                governance::decision_id_for_event(&second.id),
                governance::decision_id_for_event(&revoke.id),
            ]
        );
        // The receipts carry every full event id, the evicted one included,
        // so a new subscriber learns the id it can no longer fetch.
        assert_eq!(
            relay.receipt(&first.id).as_deref(),
            Some("projection-committed")
        );
        // A repeat of the historical decision cannot be stored again: the
        // signer's newer 31403 on the case refuses it.
        assert_eq!(
            block_on(decision_gate::project_and_store(
                &relay,
                &first,
                &decision_gate::AdmittedDecision::Repeat
            )),
            Err(SAVE_FAILED.to_string())
        );
    }

    /// In the EVENT handler the appeal checks run before the save and the
    /// reopening before the `OK`; an appeal is not projected after it.
    #[test]
    fn the_handler_checks_and_projects_an_appeal_before_the_ok() {
        let src = include_str!("nip_handlers.rs");
        let shape = src
            .find("Self::send_ok(ws, &event.id, false, \"blocked: appeal_shape\");")
            .expect("the handler checks the shape");
        let admit = src
            .find("super::appeal_gate::admit(self, &event).await")
            .expect("the handler runs the appeal checks");
        let project = src
            .find("super::appeal_gate::project_and_store(self, &event, admitted).await")
            .expect("the handler reopens, then stores");
        let save = src
            .find("None => self.save_event(&event, treatment).await,")
            .expect("other events are saved as before");
        assert!(shape < admit && admit < project && project < save);
        assert!(!src.contains("let receipt = self.project_appeal(&event).await;"));
    }
}
