//! A governance event that has taken effect is evidence (review r13).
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
}

impl<'a> Faulty<'a> {
    pub(crate) fn new(relay: &'a Relay) -> Self {
        Self {
            relay,
            store_commits_then_fails: Cell::new(false),
            project_commits_then_fails: Cell::new(false),
            holds_unknown: Cell::new(false),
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
    async fn decision_case(&self, decision_id: &str) -> Result<Option<String>, ()> {
        GovernanceIo::decision_case(self.relay, decision_id).await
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
    async fn read_decision(&self, decision_id: &str) -> Result<Option<SupersededDecisionRow>, ()> {
        SupersessionIo::read_decision(self.relay, decision_id).await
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
        self.relay.withdraw(event).await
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

// ── R13-2 and every undo on the branch (brief item 3) ───────────────────────

/// R13-2: the supersession's projection committed but the call reported an
/// error. The withdraw used to delete the stored supersession unconditionally,
/// though the case was already superseded by it.
#[test]
fn r13_2_a_supersession_committed_but_reported_failed_keeps_its_envelope() {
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
fn r13_2_a_supersession_whose_projection_did_not_commit_is_still_withdrawn() {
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

/// The store committed but D1 reported a failure, and the read-back did not
/// answer: the slot release used to free the target while the supersession
/// was stored, so a second supersession could take it (two stored successors).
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
    assert!(block_on(supersession_gate::store_and_project(&io, &first, &admitted)).is_err());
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

/// R13-4's double-failure row, closed by the undo audit: the decision's store
/// committed but D1 reported a failure and the read-back did not answer. The
/// undo used to run, leaving the event stored with no projection and the case
/// open, so a second decision was projected and stored: two first-order
/// 31403s on one case.
#[test]
fn r13_4_store_committed_but_reported_failed_cannot_leave_two_decisions() {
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

// ── R13-3: NIP-40 expiry ────────────────────────────────────────────────────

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

/// R13-3: the cron's NIP-40 sweep deleted any kind whose `expiration` had
/// passed, governance events that have taken effect included.
#[test]
fn r13_3_the_expiry_sweep_never_selects_a_governance_event_that_has_taken_effect() {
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

/// R13-3: the REQ path hid every event whose `expiration` had passed.
#[test]
fn r13_3_the_read_time_expiry_filter_keeps_a_governance_event_that_has_taken_effect() {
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
