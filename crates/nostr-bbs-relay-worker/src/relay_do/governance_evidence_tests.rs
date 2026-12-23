//! A governance event that has taken effect is evidence.
//!
//! A request a case holds, a decision or supersession with a decision row, and
//! an admitted appeal must stay recoverable and verifiable for as long as their
//! effect stands, whatever path tries to remove them and whatever fails
//! between the steps that record them. These tests drive the gates' own
//! functions over the relay's SQLite harness ([`governance_harness`]), with a
//! wrapper that injects the failures D1 can produce: a write that commits and
//! still reports an error, and a read-back that does not answer.
//!
//! [`governance_harness`]: super::governance_harness

use std::cell::Cell;

use async_trait::async_trait;
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use rusqlite::params;

use super::decision_binding::CaseRequest;
use super::decision_gate::{self, GateCaseRow, GovernanceIo, Undo};
use super::governance_harness::{
    block_on, decide, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER, OTHER_ADMIN, OWNER,
};
use super::nip_handlers::{BrokerCaseRow, SupersededDecisionRow};
use super::receipts::{Commit, ReceiptCorrelation, ReceiptOutcome};
use super::storage::Stored;
use super::supersession_gate::{self, AdmittedSupersession, SupersessionIo};
use super::{appeal_gate, case_holding};

const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;
const REJECT: &str = r#"{"action":"reject","reasoning":"the grant was withdrawn"}"#;

/// The harness relay with D1's failure modes switched on one at a time.
pub(crate) struct Faulty<'a> {
    pub(crate) relay: &'a Relay,
    /// The next store commits, then reports `Failed`.
    pub(crate) store_commits_then_fails: Cell<bool>,
    /// The next supersession projection commits, then reports a failure.
    pub(crate) project_commits_then_fails: Cell<bool>,
    /// The read-back "is the event stored?" does not answer.
    pub(crate) holds_unknown: Cell<bool>,
    /// The next withdraw fails (D1 error): it removes nothing.
    pub(crate) withdraw_fails: Cell<bool>,
}

impl<'a> Faulty<'a> {
    pub(crate) fn new(relay: &'a Relay) -> Self {
        Self {
            relay,
            store_commits_then_fails: Cell::new(false),
            project_commits_then_fails: Cell::new(false),
            holds_unknown: Cell::new(false),
            withdraw_fails: Cell::new(false),
        }
    }

    async fn store(&self, event: &NostrEvent) -> Stored {
        let stored = GovernanceIo::store_event(self.relay, event).await;
        if self.store_commits_then_fails.replace(false) {
            Stored::Failed
        } else {
            stored
        }
    }

    fn holds(&self, event_id: &str) -> Option<bool> {
        (!self.holds_unknown.get()).then(|| self.relay.stored(event_id))
    }
}

#[async_trait(?Send)]
impl GovernanceIo for Faulty<'_> {
    async fn receipt_stage(&self, event_id: &str) -> Result<Option<String>, ()> {
        GovernanceIo::receipt_stage(self.relay, event_id).await
    }
    async fn read_case(&self, case_id: &str) -> Result<Option<GateCaseRow>, ()> {
        GovernanceIo::read_case(self.relay, case_id).await
    }
    async fn latest_decision(&self, case_id: &str) -> Result<Option<String>, ()> {
        GovernanceIo::latest_decision(self.relay, case_id).await
    }
    async fn decision_case(&self, event_id: &str) -> Result<Option<String>, ()> {
        GovernanceIo::decision_case(self.relay, event_id).await
    }
    async fn decision_record(&self, event_id: &str) -> Result<Option<String>, ()> {
        GovernanceIo::decision_record(self.relay, event_id).await
    }
    async fn panel_definition(&self, pubkey: &str, d: &str) -> Result<Option<String>, ()> {
        GovernanceIo::panel_definition(self.relay, pubkey, d).await
    }
    async fn held_responses(
        &self,
        pubkey: &str,
        d: &str,
    ) -> Result<Vec<decision_gate::HeldResponse>, ()> {
        GovernanceIo::held_responses(self.relay, pubkey, d).await
    }
    async fn reviewer(&self, pubkey: &str) -> bool {
        GovernanceIo::reviewer(self.relay, pubkey).await
    }
    async fn delegated(&self, case_id: &str, pubkey: &str) -> bool {
        GovernanceIo::delegated(self.relay, case_id, pubkey).await
    }
    async fn held_request(&self, case_id: &str) -> CaseRequest {
        GovernanceIo::held_request(self.relay, case_id).await
    }
    async fn effective_tier(&self, case_id: &str) -> Option<nostr_bbs_core::governance::RiskTier> {
        GovernanceIo::effective_tier(self.relay, case_id).await
    }
    async fn commit(&self, correlation: &ReceiptCorrelation, commit: Commit<'_>) -> ReceiptOutcome {
        GovernanceIo::commit(self.relay, correlation, commit).await
    }
    async fn undo(&self, undo: &Undo) -> bool {
        GovernanceIo::undo(self.relay, undo).await
    }
    async fn store_event(&self, event: &NostrEvent) -> Stored {
        self.store(event).await
    }
    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        self.holds(event_id)
    }
    async fn note_refusal(&self, event_id: &str, reason: &str) {
        GovernanceIo::note_refusal(self.relay, event_id, reason).await
    }
    async fn decision_delegate(&self, decision_id: &str) -> Option<String> {
        GovernanceIo::decision_delegate(self.relay, decision_id).await
    }
    async fn record_delegation(
        &self,
        case_id: &str,
        delegate: &str,
        delegated_by: &str,
        decision_id: &str,
        at: u64,
    ) {
        GovernanceIo::record_delegation(
            self.relay,
            case_id,
            delegate,
            delegated_by,
            decision_id,
            at,
        )
        .await
    }
}

#[async_trait(?Send)]
impl SupersessionIo for Faulty<'_> {
    async fn read_decision(
        &self,
        decision_id: &str,
        named: Option<&str>,
    ) -> Result<Option<SupersededDecisionRow>, ()> {
        SupersessionIo::read_decision(self.relay, decision_id, named).await
    }
    async fn read_case(&self, case_id: &str) -> Result<Option<BrokerCaseRow>, ()> {
        SupersessionIo::read_case(self.relay, case_id).await
    }
    async fn rank_of(&self, pubkey: &str) -> u8 {
        self.relay.rank_of(pubkey).await
    }
    async fn claim_slot(&self, admitted: &AdmittedSupersession) -> Result<usize, ()> {
        self.relay.claim_slot(admitted).await
    }
    async fn release_slot(&self, admitted: &AdmittedSupersession) {
        self.relay.release_slot(admitted).await
    }
    async fn store_event(&self, event: &NostrEvent) -> Stored {
        self.store(event).await
    }
    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        self.holds(event_id)
    }
    async fn project(&self, event: &NostrEvent) -> ReceiptOutcome {
        let outcome = self.relay.project(event).await;
        if self.project_commits_then_fails.replace(false) {
            ReceiptOutcome::ProjectionFailed {
                error: "D1_ERROR: network connection lost".into(),
            }
        } else {
            outcome
        }
    }
    async fn withdraw(&self, event: &NostrEvent) {
        if !self.withdraw_fails.replace(false) {
            self.relay.withdraw(event).await
        }
    }
}

/// A decided case: [`DECIDER`]'s first-order approval, projected and stored.
pub(crate) fn decided() -> (Relay, NostrEvent, NostrEvent) {
    let (relay, request) = Relay::with_case("open", None);
    let decision = decide(DECIDER, 100, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    block_on(decision_gate::project_and_store(
        &relay, &decision, &admitted,
    ))
    .unwrap();
    assert_eq!(relay.state(), "decided");
    (relay, request, decision)
}

/// A supersession of `target` on [`CASE`] by `secret`.
pub(crate) fn supersession(secret: [u8; 32], at: u64, target: &NostrEvent) -> NostrEvent {
    sign(
        secret,
        governance::KIND_ACTION_RESPONSE,
        at,
        vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
        REJECT,
    )
}

/// An appeal of `cited` on [`CASE`] by the requester.
pub(crate) fn appeal(at: u64, d: &str, cited: &NostrEvent) -> NostrEvent {
    sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        at,
        vec![
            tag(&["d", d]),
            tag(&["case", CASE]),
            tag(&["e", &cited.id, "", "appeal"]),
        ],
        r#"{"fields":{"grounds":"the cited source was misread"}}"#,
    )
}

fn superseded_by(relay: &Relay, decision: &NostrEvent) -> Option<String> {
    relay
        .conn
        .query_row(
            "SELECT superseded_by FROM broker_decisions WHERE decision_id = ?1",
            [super::nip_handlers::decision_id_for_event(&decision.id)],
            |r| r.get(0),
        )
        .unwrap()
}

// ── Every undo and withdraw is conditional ────────────────────────────────────

/// The supersession's projection committed but the call reported an
/// error. The withdraw used to delete the stored supersession unconditionally,
/// though the case was already superseded by it.
#[test]
fn a_supersession_committed_but_reported_failed_keeps_its_envelope() {
    let (relay, _, decision) = decided();
    let successor = supersession(OWNER, 200, &decision);
    let admitted = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    let io = Faulty::new(&relay);
    io.project_commits_then_fails.set(true);
    let answer = block_on(supersession_gate::store_and_project(
        &io, &successor, &admitted,
    ));
    assert!(answer.is_err(), "the publisher is told to retry");
    assert_eq!(relay.state(), "superseded");
    assert_eq!(
        superseded_by(&relay, &decision).as_deref(),
        Some(admitted.decision_id.as_str())
    );
    assert!(
        relay.stored(&successor.id),
        "the supersession in force lost its envelope"
    );
}

/// The supersession's withdraw still runs when nothing committed.
#[test]
fn a_supersession_whose_projection_did_not_commit_is_still_withdrawn() {
    let (relay, _, decision) = decided();
    let successor = supersession(OWNER, 200, &decision);
    let admitted = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    relay.fail_next_projection.set(true);
    assert!(block_on(supersession_gate::store_and_project(
        &relay, &successor, &admitted
    ))
    .is_err());
    assert!(!relay.stored(&successor.id));
    assert_eq!(relay.state(), "decided");
    assert_eq!(superseded_by(&relay, &decision), None, "the slot is free");
}

/// The store committed but D1 reported a failure, the read-back did not
/// answer, and the withdraw failed too, so the supersession stays stored: the
/// slot release used to free the target while it was stored, so a second
/// supersession could take it (two stored successors). A later review found that
/// without the failed withdraw this test passed with the release's guard
/// removed (the withdraw had already removed the copy); it now injects it.
#[test]
fn undo_audit_a_supersession_slot_is_not_released_while_its_event_is_stored() {
    let (relay, _, decision) = decided();
    let first = supersession(OWNER, 200, &decision);
    let admitted = block_on(supersession_gate::admit(&relay, &first))
        .unwrap()
        .unwrap();
    let io = Faulty::new(&relay);
    io.store_commits_then_fails.set(true);
    io.holds_unknown.set(true);
    io.withdraw_fails.set(true);
    assert!(block_on(supersession_gate::store_and_project(&io, &first, &admitted)).is_err());
    assert!(
        relay.stored(&first.id),
        "the failed withdraw left the copy, which the release's guard must see"
    );
    // Whatever happened to the stored copy, the relay never ends up holding
    // two successors of one decision.
    // The target's own signer: a different address from the first, so the
    // store of one cannot prune the other.
    let second = sign(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        201,
        vec![
            tag(&["d", CASE]),
            tag(&["e", &decision.id, "", "supersedes"]),
        ],
        r#"{"action":"reject","reasoning":"a second thought on the grant"}"#,
    );
    if let Ok(Some(admitted2)) = block_on(supersession_gate::admit(&relay, &second)) {
        let _ = block_on(supersession_gate::store_and_project(
            &relay, &second, &admitted2,
        ));
    }
    let successors: Vec<String> = relay
        .stored_of_kind(governance::KIND_ACTION_RESPONSE)
        .into_iter()
        .filter(|id| *id != decision.id)
        .collect();
    assert!(
        successors.len() <= 1,
        "two stored successors of one decision: {successors:?}"
    );
}

/// The double-failure row, closed by the undo audit: the decision's store
/// committed but D1 reported a failure and the read-back did not answer. The
/// undo used to run, leaving the event stored with no projection and the case
/// open, so a second decision was projected and stored: two first-order
/// 31403s on one case.
#[test]
fn store_committed_but_reported_failed_cannot_leave_two_decisions() {
    let (relay, request) = Relay::with_case("open", None);
    let first = decide(DECIDER, 100, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &first))
        .unwrap()
        .unwrap();
    let io = Faulty::new(&relay);
    io.store_commits_then_fails.set(true);
    io.holds_unknown.set(true);
    let _ = block_on(decision_gate::project_and_store(&io, &first, &admitted));
    let second = decide(OTHER_ADMIN, 101, &request, REJECT);
    if let Ok(Some(admitted2)) = block_on(decision_gate::admit(&relay, &second)) {
        let _ = block_on(decision_gate::project_and_store(
            &relay, &second, &admitted2,
        ));
    }
    assert_eq!(
        relay.stored_of_kind(governance::KIND_ACTION_RESPONSE).len(),
        1,
        "two first-order decisions stored on one case"
    );
    assert_eq!(relay.decisions().len(), 1);
    assert_eq!(relay.state(), "decided");
    assert!(
        relay.stored(&first.id),
        "the decision in force has its envelope"
    );
}

/// The appeal's undo is conditional on the appeal not being stored.
#[test]
fn undo_audit_an_appeal_whose_store_committed_is_not_undone() {
    let (relay, _, decision) = decided();
    let p = appeal(200, "appeal:one", &decision);
    let admitted = block_on(appeal_gate::admit(&relay, &p)).unwrap().unwrap();
    let io = Faulty::new(&relay);
    io.store_commits_then_fails.set(true);
    io.holds_unknown.set(true);
    let _ = block_on(appeal_gate::project_and_store(&io, &p, &admitted));
    assert!(relay.stored(&p.id));
    assert_eq!(
        relay.state(),
        "reopened",
        "a stored appeal must keep its reopening"
    );
}

/// A request the relay stored but whose case did not take it is withdrawn;
/// the withdraw must never remove a request a case holds (the case upsert
/// can commit and still report an error).
#[test]
fn undo_audit_a_request_withdraw_never_removes_a_request_a_case_holds() {
    let (relay, request) = Relay::with_case("open", None);
    let n = relay
        .conn
        .execute(
            case_holding::WITHDRAW_REQUEST_SQL,
            params![request.id, request.pubkey],
        )
        .unwrap();
    assert_eq!(n, 0, "the held request was withdrawn");
    assert!(relay.stored(&request.id));
    // A request no case holds is still withdrawn.
    let stray = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        60,
        vec![tag(&["d", "another-case"])],
        "{}",
    );
    block_on(GovernanceIo::store_event(&relay, &stray));
    let n = relay
        .conn
        .execute(
            case_holding::WITHDRAW_REQUEST_SQL,
            params![stray.id, stray.pubkey],
        )
        .unwrap();
    assert_eq!(n, 1);
    let _ = pubkey(AGENT);
}

// ── NIP-40 expiry ────────────────────────────────────────────────────

/// Give the harness the trigger-maintained `event_tags` table the expiry
/// sweep reads, filled for the rows already stored.
fn with_event_tags(relay: &Relay) {
    relay
        .conn
        .execute_batch(include_str!("../../migrations/0004_event_tags.sql"))
        .unwrap();
    relay
        .conn
        .execute_batch(
            "INSERT INTO event_tags (event_id, name, value) \
             SELECT e.id, json_extract(je.value, '$[0]'), COALESCE(json_extract(je.value, '$[1]'), '') \
             FROM events e, json_each(e.tags) je WHERE json_type(je.value) = 'array'",
        )
        .unwrap();
}

/// The ids the sweep would delete at `now`.
fn sweep_candidates(relay: &Relay, now: u64) -> Vec<String> {
    let mut st = relay
        .conn
        .prepare(crate::cron::EXPIRY_CANDIDATES_SQL)
        .unwrap();
    let mut ids: Vec<String> = st
        .query_map(params![now as i64, 1_000], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    ids.sort();
    ids
}

/// A decided case whose request, decision, supersession and appeal all carry
/// an `expiration` tag that has passed by `NOW` (VisionClaw's `vault propose`
/// puts a 14-day one on every request; a signer can put one on a decision).
const NOW: u64 = 1_000_000;

fn expiring(
    secret: [u8; 32],
    kind: u64,
    at: u64,
    mut tags: Vec<Vec<String>>,
    content: &str,
) -> NostrEvent {
    tags.push(tag(&["expiration", &(NOW - 1).to_string()]));
    sign(secret, kind, at, tags, content)
}

/// The cron's NIP-40 sweep deleted any kind whose `expiration` had
/// passed, governance events that have taken effect included.
#[test]
fn the_expiry_sweep_never_selects_a_governance_event_that_has_taken_effect() {
    let relay = Relay::new();
    with_event_tags(&relay);
    let request = expiring(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        50,
        vec![tag(&["d", CASE])],
        r#"{"fields":{}}"#,
    );
    block_on(GovernanceIo::store_event(&relay, &request));
    relay
        .conn
        .execute(
            "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
             created_by, nostr_event_id, created_at, updated_at) \
             VALUES (?1, 'manual_submission', 'opaque', 'x', 't', 'open', ?2, ?3, 50, 50)",
            params![CASE, request.pubkey, request.id],
        )
        .unwrap();
    // While the case is open and unanswered the request is already held.
    assert!(
        !sweep_candidates(&relay, NOW).contains(&request.id),
        "open case's request"
    );
    let decision = expiring(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        100,
        vec![tag(&["d", CASE]), tag(&["e", &request.id])],
        APPROVE,
    );
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    block_on(decision_gate::project_and_store(
        &relay, &decision, &admitted,
    ))
    .unwrap();
    let appeal_ev = expiring(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        200,
        vec![
            tag(&["d", "appeal:one"]),
            tag(&["case", CASE]),
            tag(&["e", &decision.id, "", "appeal"]),
        ],
        r#"{"fields":{"grounds":"misread"}}"#,
    );
    let admitted = block_on(appeal_gate::admit(&relay, &appeal_ev))
        .unwrap()
        .unwrap();
    block_on(appeal_gate::project_and_store(
        &relay, &appeal_ev, &admitted,
    ))
    .unwrap();
    let successor = expiring(
        OWNER,
        governance::KIND_ACTION_RESPONSE,
        300,
        vec![
            tag(&["d", CASE]),
            tag(&["e", &decision.id, "", "supersedes"]),
        ],
        REJECT,
    );
    let admitted = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    block_on(supersession_gate::store_and_project(
        &relay, &successor, &admitted,
    ))
    .unwrap();
    // Neighbours: an ordinary note and an unprojected 31403 still expire.
    let note = expiring(OTHER_ADMIN, 1, 10, vec![], "a note");
    let stray = expiring(
        OTHER_ADMIN,
        governance::KIND_ACTION_RESPONSE,
        10,
        vec![tag(&["d", "nowhere"])],
        APPROVE,
    );
    for e in [&note, &stray] {
        block_on(GovernanceIo::store_event(&relay, e));
    }
    let mut expected = vec![note.id.clone(), stray.id.clone()];
    expected.sort();
    assert_eq!(sweep_candidates(&relay, NOW), expected);
    // Before its expiry nothing is a candidate.
    assert!(sweep_candidates(&relay, NOW - 2).is_empty());
    // The read path's lookup names exactly the four in effect.
    let all = [&request, &decision, &appeal_ev, &successor, &note, &stray];
    let ids: Vec<&str> = all.iter().map(|e| e.id.as_str()).collect();
    let mut st = relay
        .conn
        .prepare(super::governance_deletion::TAKEN_EFFECT_AMONG_SQL)
        .unwrap();
    let mut kept: Vec<String> = st
        .query_map([serde_json::to_string(&ids).unwrap()], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    kept.sort();
    let mut in_force = vec![
        request.id.clone(),
        decision.id.clone(),
        appeal_ev.id.clone(),
        successor.id.clone(),
    ];
    in_force.sort();
    assert_eq!(kept, in_force);
    // The sweep's delete is guarded too, in case a row took effect after the
    // page was read.
    for e in [&request, &decision, &appeal_ev, &successor] {
        let n = relay
            .conn
            .execute(crate::cron::SWEEP_DELETE_SQL, [&e.id])
            .unwrap();
        assert_eq!(n, 0, "kind {} deleted by the sweep", e.kind);
    }
    assert_eq!(
        relay
            .conn
            .execute(crate::cron::SWEEP_DELETE_SQL, [&note.id])
            .unwrap(),
        1
    );
}

/// The REQ path hid every event whose `expiration` had passed.
#[test]
fn the_read_time_expiry_filter_keeps_a_governance_event_that_has_taken_effect() {
    use super::storage::hidden_at_read;
    let decision = expiring(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        100,
        vec![tag(&["d", CASE])],
        APPROVE,
    );
    assert!(
        !hidden_at_read(&decision, NOW, true),
        "a decision in force expired"
    );
    assert!(
        hidden_at_read(&decision, NOW, false),
        "an unprojected one still expires"
    );
    assert!(!hidden_at_read(&decision, NOW - 2, false));
    let note = expiring(OTHER_ADMIN, 1, 10, vec![], "a note");
    assert!(hidden_at_read(&note, NOW, false));
}

// ── a projection with no stored envelope ─────────────────────────────

/// An isolate lost between the projection batch and the store: the decision
/// is in force (row, receipt `projection-committed`, case decided) and its
/// envelope was never stored.
fn orphan() -> (Relay, NostrEvent) {
    let (relay, request) = Relay::with_case("open", None);
    let decision = decide(DECIDER, 100, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    assert!(block_on(decision_gate::claim(&relay, &decision, &admitted)).unwrap());
    assert_eq!(relay.state(), "decided");
    assert!(!relay.stored(&decision.id));
    (relay, decision)
}

fn kind5(secret: [u8; 32], tags: Vec<Vec<String>>) -> NostrEvent {
    sign(secret, 5, 1_000, tags, "")
}

/// The KF-44 gate looked the id up in `events`, so a kind-5 naming an
/// orphan by id or by address was admitted; it tombstoned the id, after which
/// "resend fixes it" could never work. "Has a decision row" is the test.
#[test]
fn an_orphan_projection_is_protected_by_id_and_by_address() {
    let (relay, decision) = orphan();
    let gate = super::governance_deletion::tests::gate;
    let by_id = kind5(DECIDER, vec![tag(&["e", &decision.id])]);
    assert_eq!(
        gate(&relay.conn, &by_id),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
    let by_address = kind5(
        DECIDER,
        vec![tag(&["a", &format!("31403:{}:{CASE}", decision.pubkey)])],
    );
    assert_eq!(
        gate(&relay.conn, &by_address),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
    // A decision row with no projected receipt (written before receipts
    // existed, or whose receipt was lost): the decision-row clause alone must
    // protect it. A later review found the receipt clause above satisfied this test
    // with the decision-row clause removed.
    relay
        .conn
        .execute(
            "DELETE FROM governance_receipts WHERE event_id = ?1",
            [&decision.id],
        )
        .unwrap();
    assert_eq!(
        gate(&relay.conn, &by_id),
        Some(governance::GOVERNANCE_EVENT_PROTECTED),
        "an orphan with no receipt is protected by its decision row"
    );
    // The request its case holds, were it lost, is protected too.
    let request_id: String = relay
        .conn
        .query_row(
            "SELECT nostr_event_id FROM broker_cases WHERE id = ?1",
            [CASE],
            |r| r.get(0),
        )
        .unwrap();
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&request_id])
        .unwrap();
    let by_id = kind5(AGENT, vec![tag(&["e", &request_id])]);
    assert_eq!(
        gate(&relay.conn, &by_id),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
    let by_address = kind5(
        AGENT,
        vec![tag(&["a", &format!("31402:{}:{CASE}", pubkey(AGENT))])],
    );
    assert_eq!(
        gate(&relay.conn, &by_address),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
    // Neighbours: an unrelated unknown id, and another case's address, pass.
    let stray = kind5(DECIDER, vec![tag(&["e", &"7".repeat(64)])]);
    assert_eq!(gate(&relay.conn, &stray), None);
    let other = kind5(
        DECIDER,
        vec![tag(&[
            "a",
            &format!("31403:{}:another-case", decision.pubkey),
        ])],
    );
    assert_eq!(gate(&relay.conn, &other), None);
}

/// A delegation was recorded only for a fresh admission, so an isolate
/// lost after the store left the case `delegated` with no delegation row, and
/// the resend (a repeat) recorded nothing.
#[test]
fn a_delegation_is_recorded_when_its_decision_is_resent() {
    let (relay, request) = Relay::with_case("open", None);
    let delegate = "d".repeat(64);
    let decision = decide(
        DECIDER,
        100,
        &request,
        &format!(
            r#"{{"action":"delegate","delegate_to":"{delegate}","reasoning":"over to the reviewer"}}"#
        ),
    );
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    assert!(block_on(decision_gate::claim(&relay, &decision, &admitted)).unwrap());
    // Stored, and the isolate is lost before the delegation is recorded.
    block_on(GovernanceIo::store_event(&relay, &decision));
    let delegations = |relay: &Relay| -> i64 {
        relay
            .conn
            .query_row(
                "SELECT count(*) FROM case_delegations WHERE case_id = ?1",
                [CASE],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(delegations(&relay), 0);
    // The publisher resends the same signed event.
    let again = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    block_on(decision_gate::project_and_store(&relay, &decision, &again)).unwrap();
    assert_eq!(delegations(&relay), 1, "the resend recorded no delegation");
    // A second resend changes nothing.
    block_on(decision_gate::project_and_store(&relay, &decision, &again)).unwrap();
    assert_eq!(delegations(&relay), 1);
}

/// What a test does to the relay in the middle of a repair pass.
type RelayHook<'a> = Box<dyn FnOnce(&Relay) + 'a>;

/// The repair pass over the harness, recording what it broadcasts.
pub(crate) struct Repairer<'a> {
    pub(crate) relay: &'a Relay,
    pub(crate) announced: std::cell::RefCell<Vec<String>>,
    /// The cursor the relay keeps in `settings`.
    pub(crate) cursor: std::cell::RefCell<Option<super::envelope_repair::RepairCursor>>,
    /// Runs once, after the page is read and before anything is stored.
    pub(crate) after_read: std::cell::RefCell<Option<RelayHook<'a>>>,
}

impl<'a> Repairer<'a> {
    pub(crate) fn new(relay: &'a Relay) -> Self {
        Self {
            relay,
            announced: Default::default(),
            cursor: Default::default(),
            after_read: Default::default(),
        }
    }
    pub(crate) fn run(&self, now: u64) -> super::envelope_repair::RepairReport {
        block_on(super::envelope_repair::repair_envelopes(self, now)).unwrap()
    }
}

#[async_trait(?Send)]
impl super::envelope_repair::RepairIo for Repairer<'_> {
    async fn orphaned(
        &self,
        accepted_before: u64,
        after: &super::envelope_repair::RepairCursor,
        limit: u32,
    ) -> Result<Vec<super::envelope_repair::OrphanRow>, String> {
        let mut st = self
            .relay
            .conn
            .prepare(super::envelope_repair::ORPHANED_DECISIONS_SQL)
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(
                params![
                    accepted_before as i64,
                    limit as i64,
                    after.0 as i64,
                    after.1
                ],
                |r| {
                    Ok(super::envelope_repair::OrphanRow {
                        decision_id: r.get(0)?,
                        case_id: r.get(1)?,
                        signed_event: r.get(2)?,
                        decided_at: r.get::<_, i64>(3)? as f64,
                    })
                },
            )
            .map_err(|e| e.to_string())?
            .map(Result::unwrap)
            .collect();
        if let Some(meanwhile) = self.after_read.take() {
            meanwhile(self.relay);
        }
        Ok(rows)
    }
    async fn cursor(&self) -> Option<super::envelope_repair::RepairCursor> {
        self.cursor.borrow().clone()
    }
    async fn set_cursor(&self, cursor: Option<&super::envelope_repair::RepairCursor>) {
        *self.cursor.borrow_mut() = cursor.cloned();
    }
    async fn restore(&self, event: &NostrEvent) -> Stored {
        GovernanceIo::store_event(self.relay, event).await
    }
    async fn announce(&self, event: &NostrEvent) {
        self.announced.borrow_mut().push(event.id.clone());
    }
}

/// An orphan is restored from its decision row and broadcast once; a
/// projection younger than a minute is left to its own delivery.
#[test]
fn the_repair_pass_restores_an_orphan_and_broadcasts_it_once() {
    let (relay, decision) = orphan();
    let repair = Repairer::new(&relay);
    // The harness stamps `accepted_at = 1`: at 30 the projection is too young.
    assert_eq!(repair.run(30).scanned, 0);
    assert!(!relay.stored(&decision.id));
    // Within the broadcast bound of its `created_at` (100): announced.
    let report = repair.run(1_000);
    assert_eq!((report.scanned, report.restored), (1, 1));
    assert!(relay.stored(&decision.id));
    assert_eq!(*repair.announced.borrow(), vec![decision.id.clone()]);
    // Nothing left to do, nothing announced again.
    assert_eq!(repair.run(1_000), Default::default());
    assert_eq!(repair.announced.borrow().len(), 1);
    // A resend of the same event is now a repeat, acknowledged.
    let again = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    assert!(block_on(decision_gate::project_and_store(&relay, &decision, &again)).is_ok());
}

/// The repair never restores an envelope its signer replaced by design, and
/// never one that does not verify.
#[test]
fn the_repair_pass_skips_replacement_by_design_and_tampered_rows() {
    let (relay, _, decision) = decided();
    // The signer supersedes their own decision: the store prunes the older
    // envelope at the same address, by design; the row keeps it.
    let successor = supersession(DECIDER, 200, &decision);
    let admitted = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    block_on(supersession_gate::store_and_project(
        &relay, &successor, &admitted,
    ))
    .unwrap();
    assert!(!relay.stored(&decision.id));
    let repair = Repairer::new(&relay);
    assert_eq!(
        repair.run(10_000).scanned,
        0,
        "a replaced envelope came back"
    );
    // A row whose kept event was tampered with is counted, not stored.
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&successor.id])
        .unwrap();
    relay
        .conn
        .execute(
            "UPDATE broker_decisions SET signed_event = json_set(signed_event, '$.content', 'forged') \
             WHERE decision_id = ?1",
            [super::nip_handlers::decision_id_for_event(&successor.id)],
        )
        .unwrap();
    let report = repair.run(10_000);
    assert_eq!(report.unverifiable, 1);
    assert!(!relay.stored(&successor.id));
    // The older decision is not restored though no newer one is stored: the
    // rows say the signer replaced it. It stays evidence
    // in its row, served by the decisions API.
    assert!(!relay.stored(&decision.id));
}

/// The backfill's scenario: a same-signer supersession prunes its target's envelope;
/// if its projection then fails, the withdraw leaves no 31403 by that signer
/// on the case. The target's row keeps the signed event and the repair
/// restores it.
#[test]
fn a_same_signer_supersession_whose_projection_failed_leaves_the_target_restorable() {
    let (relay, _, decision) = decided();
    let successor = supersession(DECIDER, 200, &decision);
    let admitted = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    relay.fail_next_projection.set(true);
    assert!(block_on(supersession_gate::store_and_project(
        &relay, &successor, &admitted
    ))
    .is_err());
    assert!(!relay.stored(&successor.id));
    assert!(
        !relay.stored(&decision.id),
        "the prune took the target's envelope"
    );
    let repair = Repairer::new(&relay);
    assert_eq!(repair.run(10_000).restored, 1);
    assert!(relay.stored(&decision.id));
    assert_eq!(relay.state(), "decided");
}

// ── an appeal's undo is bound to that appeal ─────────────────────────

/// Appeal P reopens the case and its store stalls; decision B decides
/// the case again; appeal P2, citing B, reopens it and is acknowledged; then
/// P's store fails. P's undo was guarded only on the case being `reopened`, so
/// it took back P2's reopening.
#[test]
fn an_appeal_undo_cannot_take_back_a_later_acknowledged_appeal() {
    let (relay, request, decision) = decided();
    let p = appeal(200, "appeal:p", &decision);
    let admitted_p = block_on(appeal_gate::admit(&relay, &p)).unwrap().unwrap();
    assert!(block_on(appeal_gate::claim(&relay, &p, &admitted_p)).unwrap());
    assert_eq!(relay.state(), "reopened");
    let b = decide(OTHER_ADMIN, 300, &request, REJECT);
    let admitted_b = block_on(decision_gate::admit(&relay, &b)).unwrap().unwrap();
    block_on(decision_gate::project_and_store(&relay, &b, &admitted_b)).unwrap();
    let p2 = appeal(400, "appeal:p2", &b);
    let admitted_p2 = block_on(appeal_gate::admit(&relay, &p2)).unwrap().unwrap();
    block_on(appeal_gate::project_and_store(&relay, &p2, &admitted_p2)).unwrap();
    assert_eq!(relay.state(), "reopened");
    // P's stalled store now fails.
    relay.fail_next_store.set(true);
    assert!(block_on(appeal_gate::store(&relay, &p, &admitted_p, true)).is_err());
    assert_eq!(
        relay.state(),
        "reopened",
        "P's undo took back P2's reopening"
    );
    assert_eq!(
        relay.receipt(&p2.id).as_deref(),
        Some("projection-committed")
    );
}

/// The neighbour: with nothing after it, P's undo still restores the case.
#[test]
fn an_appeal_whose_store_fails_with_nothing_after_it_is_undone() {
    let (relay, _, decision) = decided();
    let p = appeal(200, "appeal:p", &decision);
    let admitted = block_on(appeal_gate::admit(&relay, &p)).unwrap().unwrap();
    relay.fail_next_store.set(true);
    assert!(block_on(appeal_gate::project_and_store(&relay, &p, &admitted)).is_err());
    assert_eq!(relay.state(), "decided");
    assert_eq!(relay.receipt(&p.id), None);
}

// ── addressable replacement cannot evict a held request ─────────────

/// A second case opened by the agent, with its stored request.
fn second_case(relay: &Relay, id: &str) -> NostrEvent {
    let request = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        60,
        vec![tag(&["d", id])],
        r#"{"fields":{}}"#,
    );
    block_on(GovernanceIo::store_event(relay, &request));
    relay
        .conn
        .execute(
            "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
             created_by, nostr_event_id, created_at, updated_at) \
             VALUES (?1, 'manual_submission', 'opaque', 'x', 't', 'open', ?2, ?3, 60, 60)",
            params![id, request.pubkey, request.id],
        )
        .unwrap();
    request
}

/// An appeal of case X whose own `d` names case Y, which the
/// appellant also holds, used to be stored at (31402, appellant, Y) and so
/// prune Y's held request.
#[test]
fn an_appeal_whose_d_names_a_case_is_refused_and_evicts_nothing() {
    let (relay, _, decision) = decided();
    let y = second_case(&relay, "vc-elev-other-case");
    let p = appeal(200, "vc-elev-other-case", &decision);
    let answer = block_on(appeal_gate::admit(&relay, &p));
    assert_eq!(
        answer.err().as_deref(),
        Some(governance::APPEAL_D_NAMES_A_CASE)
    );
    assert!(relay.stored(&y.id));
    // Even a store that bypassed the gate cannot prune a held request.
    block_on(GovernanceIo::store_event(&relay, &p));
    assert!(relay.stored(&y.id), "the held request was evicted");
}

/// A re-post R2 by the case's author passes the pre-check while
/// the case is open; a decision citing R1 commits; R2's store pruned R1, the
/// request the decided case holds and the decision cites, and R2 was then
/// withdrawn. Storing a 31402 no longer evicts a request a case holds.
#[test]
fn a_request_repost_racing_a_decision_never_evicts_the_held_request() {
    let (relay, r1) = Relay::with_case("open", None);
    let r2 = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        70,
        vec![tag(&["d", CASE])],
        r#"{"fields":{"v":2}}"#,
    );
    let held = case_holding::CaseHolder::Held(case_holding::HeldRow {
        created_by: r1.pubkey.clone(),
        state: "open".into(),
        request_id: Some(r1.id.clone()),
        request_created_at: Some(r1.created_at),
    });
    assert_eq!(case_holding::request_ingest_refusal(&r2, &held), None);
    let d = decide(DECIDER, 100, &r1, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &d)).unwrap().unwrap();
    block_on(decision_gate::project_and_store(&relay, &d, &admitted)).unwrap();
    block_on(GovernanceIo::store_event(&relay, &r2));
    // The case did not take R2 (it is decided): the handler withdraws it.
    relay
        .conn
        .execute(
            case_holding::WITHDRAW_REQUEST_SQL,
            params![r2.id, r2.pubkey],
        )
        .unwrap();
    assert!(
        relay.stored(&r1.id),
        "the request the decision cites was evicted"
    );
    assert!(!relay.stored(&r2.id));
}

/// The neighbour: an ordinary re-post on an open case still replaces the
/// held request once the case takes it (the prune runs again after the
/// projection).
#[test]
fn an_ordinary_repost_replaces_the_request_once_the_case_takes_it() {
    let (relay, r1) = Relay::with_case("open", None);
    let r2 = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        70,
        vec![tag(&["d", CASE])],
        r#"{"fields":{"v":2}}"#,
    );
    block_on(GovernanceIo::store_event(&relay, &r2));
    assert!(relay.stored(&r1.id), "R1 is held until the case takes R2");
    relay
        .conn
        .execute(
            "UPDATE broker_cases SET nostr_event_id = ?1 WHERE id = ?2",
            params![r2.id, CASE],
        )
        .unwrap();
    block_on(GovernanceIo::store_event(&relay, &r2));
    assert!(!relay.stored(&r1.id), "the replaced request lingers");
    assert!(relay.stored(&r2.id));
}

// ── The exits table ────────────────────────────────────────────────────────

/// A relay holding one of each governance event that has taken effect: the
/// request its case holds, the decision the appeal cited, the admitted appeal,
/// the decision on the reopened case, and its supersession by the owner; plus
/// an ordinary note by the agent. Every one carries a passed `expiration`.
struct Fixture {
    relay: Relay,
    request: NostrEvent,
    first: NostrEvent,
    appeal: NostrEvent,
    second: NostrEvent,
    successor: NostrEvent,
    note: NostrEvent,
}

fn fixture() -> Fixture {
    let relay = Relay::new();
    with_event_tags(&relay);
    let request = expiring(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        50,
        vec![tag(&["d", CASE])],
        r#"{"fields":{}}"#,
    );
    block_on(GovernanceIo::store_event(&relay, &request));
    relay
        .conn
        .execute(
            "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
             created_by, nostr_event_id, created_at, updated_at) \
             VALUES (?1, 'manual_submission', 'opaque', 'x', 't', 'open', ?2, ?3, 50, 50)",
            params![CASE, request.pubkey, request.id],
        )
        .unwrap();
    let decide_ = |e: &NostrEvent| {
        let a = block_on(decision_gate::admit(&relay, e)).unwrap().unwrap();
        block_on(decision_gate::project_and_store(&relay, e, &a)).unwrap();
    };
    let first = expiring(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        100,
        vec![tag(&["d", CASE]), tag(&["e", &request.id])],
        APPROVE,
    );
    decide_(&first);
    let appeal = expiring(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        150,
        vec![
            tag(&["d", "appeal:one"]),
            tag(&["case", CASE]),
            tag(&["e", &first.id, "", "appeal"]),
        ],
        r#"{"fields":{"grounds":"misread"}}"#,
    );
    let a = block_on(appeal_gate::admit(&relay, &appeal))
        .unwrap()
        .unwrap();
    block_on(appeal_gate::project_and_store(&relay, &appeal, &a)).unwrap();
    let second = expiring(
        OTHER_ADMIN,
        governance::KIND_ACTION_RESPONSE,
        200,
        vec![tag(&["d", CASE]), tag(&["e", &request.id])],
        REJECT,
    );
    decide_(&second);
    let successor = expiring(
        OWNER,
        governance::KIND_ACTION_RESPONSE,
        300,
        vec![tag(&["d", CASE]), tag(&["e", &second.id, "", "supersedes"])],
        REJECT,
    );
    let a = block_on(supersession_gate::admit(&relay, &successor))
        .unwrap()
        .unwrap();
    block_on(supersession_gate::store_and_project(&relay, &successor, &a)).unwrap();
    let note = expiring(AGENT, 1, 10, vec![], "a note");
    block_on(GovernanceIo::store_event(&relay, &note));
    Fixture {
        relay,
        request,
        first,
        appeal,
        second,
        successor,
        note,
    }
}

impl Fixture {
    fn evidence(&self) -> [&NostrEvent; 5] {
        [
            &self.request,
            &self.first,
            &self.appeal,
            &self.second,
            &self.successor,
        ]
    }
    fn all_evidence_stored(&self) -> bool {
        self.evidence().iter().all(|e| self.relay.stored(&e.id))
    }
}

/// Every way an event row leaves the relay's store or stops being served,
/// against every governance event that has taken effect. The table is in the
/// ADR-2010 note of 2026-12-21; one row per block here.
#[test]
fn exits_table_every_way_out_of_the_store_leaves_evidence_in_force() {
    let gate = super::governance_deletion::tests::gate;

    // 1-3. kind-5 by `e`, by `a`, and with a malformed target: refused for
    // every signer (KF-44).
    let f = fixture();
    for e in f.evidence() {
        let by_id = kind5(DECIDER, vec![tag(&["e", &e.id])]);
        assert_eq!(
            gate(&f.relay.conn, &by_id),
            Some(governance::GOVERNANCE_EVENT_PROTECTED)
        );
        let d = governance::extract_d_tag(&e.tags).unwrap();
        let by_a = kind5(
            DECIDER,
            vec![tag(&["a", &format!("{}:{}:{d}", e.kind, e.pubkey)])],
        );
        assert!(
            gate(&f.relay.conn, &by_a).is_some(),
            "kind {} by address",
            e.kind
        );
        let bad = kind5(
            DECIDER,
            vec![tag(&["a", &format!("{}.0:{}:{d}", e.kind, e.pubkey)])],
        );
        assert!(gate(&f.relay.conn, &bad).unwrap().starts_with("invalid:"));
    }
    assert_eq!(
        gate(&f.relay.conn, &kind5(AGENT, vec![tag(&["e", &f.note.id])])),
        None
    );

    // 4. Addressable replacement of a 31402: never evicts the held request or
    // the admitted appeal.
    for (d, at) in [(CASE, 60), ("appeal:one", 160)] {
        let newer = sign(
            AGENT,
            governance::KIND_ACTION_REQUEST,
            at,
            vec![tag(&["d", d])],
            "{}",
        );
        block_on(GovernanceIo::store_event(&f.relay, &newer));
    }
    assert!(f.all_evidence_stored());

    // 5. Replacement of a 31403 by its signer's newer 31403 on the case: by
    // design. The envelope goes; the row keeps the signed event, and the
    // repair never restores a replaced one.
    let f = fixture();
    let own_successor = sign(
        OWNER,
        governance::KIND_ACTION_RESPONSE,
        400,
        vec![
            tag(&["d", CASE]),
            tag(&["e", &f.successor.id, "", "supersedes"]),
        ],
        r#"{"action":"approve","reasoning":"the owner reconsidered the grant"}"#,
    );
    let a = block_on(supersession_gate::admit(&f.relay, &own_successor))
        .unwrap()
        .unwrap();
    block_on(supersession_gate::store_and_project(
        &f.relay,
        &own_successor,
        &a,
    ))
    .unwrap();
    assert!(!f.relay.stored(&f.successor.id));
    let kept: String = f
        .relay
        .conn
        .query_row(
            "SELECT signed_event FROM broker_decisions WHERE decision_id = ?1",
            [super::nip_handlers::decision_id_for_event(&f.successor.id)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<NostrEvent>(&kept).unwrap().id,
        f.successor.id
    );
    assert_eq!(Repairer::new(&f.relay).run(10_000).restored, 0);

    // 6-7. NIP-40 expiry, the sweep and the read path.
    let f = fixture();
    assert_eq!(sweep_candidates(&f.relay, NOW), vec![f.note.id.clone()]);
    for e in f.evidence() {
        assert_eq!(
            f.relay
                .conn
                .execute(crate::cron::SWEEP_DELETE_SQL, [&e.id])
                .unwrap(),
            0
        );
        assert!(!super::storage::hidden_at_read(e, NOW, true));
    }
    // Retention windows: no finite window covers kinds 30000-39999.
    for rule in crate::nip11::RETENTION_POLICY {
        if rule.time.is_some() {
            let covers = match &rule.kinds {
                crate::nip11::RetentionKinds::Range(lo, hi) => (*lo..=*hi).contains(&31_402),
                crate::nip11::RetentionKinds::List(ks) => {
                    ks.contains(&31_402) || ks.contains(&31_403)
                }
            };
            assert!(!covers, "a retention window deletes governance kinds");
        }
    }

    // 8-9. The user purge: tombstones and deletes the user's other events,
    // keeps (and counts) their governance events that have taken effect.
    let f = fixture();
    let n: i64 = f
        .relay
        .conn
        .query_row(
            crate::governance_evidence::COUNT_AUTHOR_EVIDENCE_SQL,
            [pubkey(AGENT)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 2, "the held request and the admitted appeal");
    f.relay
        .conn
        .execute_batch(&format!(
            "{};{}",
            crate::DELETED_EVENTS_CREATE_SQL,
            crate::DELETED_ADDRESSES_CREATE_SQL
        ))
        .unwrap();
    for sql in [
        crate::TOMBSTONE_AUTHOR_ROWS_SQL,
        crate::TOMBSTONE_AUTHOR_ROWS_ADDRESS_SQL,
    ] {
        f.relay
            .conn
            .execute(sql, params![pubkey(AGENT), 1_000])
            .unwrap();
    }
    let tombstoned: Vec<String> = f
        .relay
        .conn
        .prepare("SELECT id FROM deleted_events")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(tombstoned, vec![f.note.id.clone()]);
    f.relay
        .conn
        .execute(
            crate::governance_evidence::PURGE_AUTHOR_EVENTS_SQL,
            [pubkey(AGENT)],
        )
        .unwrap();
    assert!(!f.relay.stored(&f.note.id));
    assert!(f.all_evidence_stored());

    // 10. A moderator's report "delete" of a decision for its content: the
    // event goes, the row keeps a redacted record (no content), the API
    // serves none, and the repair does not bring it back.
    let f = fixture();
    let what: String = f
        .relay
        .conn
        .query_row(
            crate::governance_evidence::EVIDENCE_KIND_SQL,
            [&f.successor.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(what, "decision");
    let record =
        crate::governance_evidence::redacted_envelope(&f.successor, "admin", 900, "report-delete");
    assert_eq!(
        f.relay
            .conn
            .execute(
                crate::governance_evidence::REDACT_DECISION_SQL,
                params![f.successor.id, record]
            )
            .unwrap(),
        1
    );
    f.relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&f.successor.id])
        .unwrap();
    let (kept, reasoning): (String, String) = f
        .relay
        .conn
        .query_row(
            "SELECT signed_event, reasoning FROM broker_decisions WHERE decision_id = ?1",
            [super::nip_handlers::decision_id_for_event(&f.successor.id)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(!kept.contains("the grant was withdrawn") && reasoning.is_empty());
    let v: serde_json::Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(v["sig"], f.successor.sig);
    assert_eq!(v["removed"]["by"], "admin");
    assert_eq!(Repairer::new(&f.relay).run(10_000).scanned, 0);

    // 10, the failure paths. The route's one batch: a
    // redaction that fails rolls the whole removal back; one that changes
    // nothing leaves the event stored and untombstoned.
    let f = fixture();
    let record =
        crate::governance_evidence::redacted_envelope(&f.second, "admin", 900, "report-delete");
    let removal =
        || crate::governance_evidence::decision_removal_statements(&f.second.id, &record, 900);
    f.relay
        .conn
        .execute_batch(
            "CREATE TRIGGER fail_redaction BEFORE UPDATE ON broker_decisions \
             BEGIN SELECT RAISE(ABORT, 'D1_ERROR'); END",
        )
        .unwrap();
    assert!(super::governance_harness::d1_batch(&f.relay.conn, removal()).is_err());
    f.relay
        .conn
        .execute_batch("DROP TRIGGER fail_redaction")
        .unwrap();
    assert!(f.all_evidence_stored());
    f.relay
        .conn
        .execute(
            "UPDATE broker_decisions SET signed_event = json_set(signed_event, '$.id', ?1) \
             WHERE decision_id = ?2",
            params![
                "f".repeat(64),
                super::nip_handlers::decision_id_for_event(&f.second.id)
            ],
        )
        .unwrap();
    assert_eq!(
        super::governance_harness::d1_batch(&f.relay.conn, removal()).unwrap(),
        vec![0, 0, 0, 0]
    );
    assert!(
        f.all_evidence_stored(),
        "deleted though the redaction did not land"
    );
    // And the route as it was before the removal batch (redaction failed, then the
    // tombstones and the DELETE ran): the repair does not bring it back.
    let f = fixture();
    for sql in [
        crate::TOMBSTONE_EVENT_ROW_SQL,
        crate::TOMBSTONE_EVENT_ROW_ADDRESS_SQL,
    ] {
        f.relay
            .conn
            .execute(sql, params![f.second.id, 900])
            .unwrap();
    }
    f.relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&f.second.id])
        .unwrap();
    assert_eq!(Repairer::new(&f.relay).run(10_000).restored, 0);
    assert!(!f.relay.stored(&f.second.id));
    // A held request removed this way has no copy anywhere: the reply says so.
    let what: String = f
        .relay
        .conn
        .query_row(
            crate::governance_evidence::EVIDENCE_KIND_SQL,
            [&f.request.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(what, "request");

    // 11. The database reset: removes every event and says how many were
    // governance evidence; the decision rows keep their signed events and the
    // repair restores them.
    let f = fixture();
    let removed: i64 = f
        .relay
        .conn
        .query_row(crate::governance_evidence::COUNT_EVIDENCE_SQL, [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        removed, 5,
        "the request, the appeal and the three decisions"
    );
    f.relay.conn.execute("DELETE FROM events", []).unwrap();
    let restorable: i64 = f
        .relay
        .conn
        .query_row(
            crate::governance_evidence::COUNT_RESTORABLE_DECISIONS_SQL,
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(restorable, 3);
    let report = Repairer::new(&f.relay).run(10_000);
    assert_eq!(
        report.restored, 3,
        "every decision in the chain, each a different signer"
    );

    // 12-13. The withdraws and undos this branch added: each refuses, in its
    // own statement, while what it undoes has taken effect (item 3).
    let f = fixture();
    let n = f
        .relay
        .conn
        .execute(
            super::supersession_gate::WITHDRAW_RESPONSE_SQL,
            params![f.successor.id, f.successor.pubkey],
        )
        .unwrap();
    assert_eq!(n, 0);
    let n = f
        .relay
        .conn
        .execute(
            case_holding::WITHDRAW_REQUEST_SQL,
            params![f.request.id, f.request.pubkey],
        )
        .unwrap();
    assert_eq!(n, 0);
    assert!(f.all_evidence_stored());

    // 14. Paths that delete only other kinds: the sealed-envelope purge
    // (kind 42) and the recipient's gift-wrap deletion (kind 1059).
    assert!(crate::SEALED_ENVELOPE_DELETE_SQL.contains("kind = 42"));

    // 15. "Hide" and the three-report auto-hide write `hidden_events`, which
    // the REQ path does not read: nothing stops being served.
    assert!(!include_str!("storage.rs").contains("hidden_events"));
    assert!(!include_str!("nip_handlers.rs").contains("hidden_events"));
}
