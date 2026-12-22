//! ADR-2013: nothing signed after a proposal expired takes effect on its case,
//! whether or not the expiry sweep has closed the case yet.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;

use super::governance_harness::{
    block_on, decide, sign, tag, Relay, AGENT, CASE, DECIDER, OTHER_ADMIN, OWNER,
};
use super::storage::Stored;
use super::{appeal_gate, decision_gate, supersession_gate};

const EXPIRED: &str = "blocked: proposal_expired";
const EXPIRES: u64 = 1_000;
const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;
const REJECT: &str = r#"{"action":"reject","reasoning":"the grant no longer holds"}"#;

/// The relay's EVENT path for a governance event: `Ok` is `OK true`.
fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
    if let Some(a) = block_on(supersession_gate::admit(r, e))? {
        return block_on(supersession_gate::store_and_project(r, e, &a));
    }
    if let Some(a) = block_on(decision_gate::admit(r, e))? {
        return block_on(decision_gate::project_and_store(r, e, &a));
    }
    let a = block_on(appeal_gate::admit(r, e))?.expect("a decision or an appeal");
    block_on(appeal_gate::project_and_store(r, e, &a))
}

fn set_expiry(r: &Relay, at: Option<u64>) {
    r.conn
        .execute(
            "UPDATE broker_cases SET stale_after = ?1 WHERE id = ?2",
            rusqlite::params![at.map(|t| t as i64), CASE],
        )
        .unwrap();
}

/// A case in `state` whose proposal expires at [`EXPIRES`].
fn expiring(state: &str) -> (Relay, NostrEvent) {
    let (relay, request) = Relay::with_case(state, None);
    set_expiry(&relay, Some(EXPIRES));
    (relay, request)
}

fn supersede(secret: [u8; 32], at: u64, target: &NostrEvent, content: &str) -> NostrEvent {
    sign(
        secret,
        governance::KIND_ACTION_RESPONSE,
        at,
        vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
        content,
    )
}

fn appeal(at: u64, cited: &NostrEvent) -> NostrEvent {
    sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        at,
        vec![
            tag(&["d", "appeal-1"]),
            tag(&["case", CASE]),
            tag(&["e", &cited.id, "", "appeal"]),
        ],
        r#"{"fields":{"grounds":"the cited source was misread"}}"#,
    )
}

/// The defect: the case is past its expiry and still open, because the sweep
/// runs on a timer.
#[test]
fn a_decision_signed_after_the_proposal_expired_is_refused_before_storage() {
    for state in ["open", "under_review", "reopened"] {
        for content in [APPROVE, REJECT] {
            let (relay, request) = expiring(state);
            let late = decide(DECIDER, EXPIRES + 1, &request, content);
            assert_eq!(ingest(&relay, &late), Err(EXPIRED.to_string()), "{state}");
            assert!(!relay.stored(&late.id));
            assert_eq!(relay.decisions(), Vec::<String>::new());
            assert_eq!(relay.receipt(&late.id), None);
            assert_eq!(relay.state(), state);
        }
    }
}

/// The boundary: the expiry second itself is in time, as it is for the sweep.
#[test]
fn a_decision_signed_at_or_before_the_expiry_is_taken() {
    for at in [EXPIRES - 1, EXPIRES] {
        let (relay, request) = expiring("open");
        let d = decide(DECIDER, at, &request, APPROVE);
        assert_eq!(ingest(&relay, &d), Ok(Stored::New), "{at}");
        assert_eq!(relay.state(), "decided");
    }
}

#[test]
fn a_case_without_an_expiry_takes_a_decision_at_any_time() {
    let (relay, request) = Relay::with_case("open", None);
    let d = decide(DECIDER, 4_000_000_000, &request, APPROVE);
    assert_eq!(ingest(&relay, &d), Ok(Stored::New));
}

/// Once the sweep has closed the case, the older answer stands.
#[test]
fn a_late_decision_on_a_swept_case_is_answered_as_decided() {
    let (relay, request) = expiring("closed");
    let late = decide(DECIDER, EXPIRES + 1, &request, APPROVE);
    assert_eq!(
        ingest(&relay, &late),
        Err(governance::DECISION_CASE_ALREADY_DECIDED.to_string())
    );
}

/// A late supersession may take a decision back; it may not adopt the expired
/// proposal, which would be a late decision under another name.
#[test]
fn after_expiry_a_supersession_may_only_reject() {
    let (relay, request) = expiring("open");
    let first = decide(DECIDER, 100, &request, REJECT);
    ingest(&relay, &first).unwrap();

    let adopting = supersede(DECIDER, EXPIRES + 1, &first, APPROVE);
    assert_eq!(ingest(&relay, &adopting), Err(EXPIRED.to_string()));
    assert!(!relay.stored(&adopting.id));
    assert!(relay.stored(&first.id), "the decision in force is kept");
    assert_eq!(relay.decisions().len(), 1);

    let in_time = supersede(DECIDER, EXPIRES, &first, APPROVE);
    assert_eq!(ingest(&relay, &in_time), Ok(Stored::New));
    let withdrawal = supersede(OWNER, EXPIRES + 1, &in_time, REJECT);
    assert_eq!(ingest(&relay, &withdrawal), Ok(Stored::New));
    assert_eq!(relay.decisions().len(), 3);
}

/// Reopening an expired case would leave it for the sweep to close: nobody
/// could decide it.
#[test]
fn an_appeal_signed_after_expiry_is_refused_and_the_decision_stands() {
    let (relay, request) = expiring("open");
    let first = decide(DECIDER, 100, &request, REJECT);
    ingest(&relay, &first).unwrap();

    let late = appeal(EXPIRES + 1, &first);
    assert_eq!(ingest(&relay, &late), Err(EXPIRED.to_string()));
    assert!(!relay.stored(&late.id));
    assert_eq!(relay.state(), "decided");

    assert_eq!(ingest(&relay, &appeal(EXPIRES, &first)), Ok(Stored::New));
    assert_eq!(relay.state(), "reopened");
    let late = decide(OTHER_ADMIN, EXPIRES + 1, &request, APPROVE);
    assert_eq!(ingest(&relay, &late), Err(EXPIRED.to_string()));
}

/// The repair reads the decision rows, so a late decision the relay took before
/// this rule is restored like any other.
#[test]
fn the_repair_restores_a_late_decision_taken_before_the_rule() {
    let (relay, request) = Relay::with_case("open", None);
    let d = decide(DECIDER, EXPIRES + 5, &request, APPROVE);
    ingest(&relay, &d).unwrap();
    set_expiry(&relay, Some(EXPIRES));
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&d.id])
        .unwrap();
    let report = super::governance_evidence_tests::Repairer::new(&relay).run(EXPIRES + 10_000);
    assert_eq!(report.restored, 1);
    assert!(relay.stored(&d.id));
}

/// The operator's read-only query finds exactly the late ones.
#[test]
fn the_operators_query_lists_stored_late_decisions() {
    const LATE: &str = include_str!("../../../../scripts/sql/decisions-signed-after-expiry.sql");
    let (relay, request) = Relay::with_case("open", None);
    let d = decide(DECIDER, EXPIRES + 5, &request, APPROVE);
    ingest(&relay, &d).unwrap();
    let late = || -> Vec<(String, i64, bool)> {
        let mut st = relay.conn.prepare(LATE).unwrap();
        st.query_map([], |r| {
            Ok((
                r.get("decision_id")?,
                r.get("seconds_late")?,
                r.get("in_force")?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    for on_time in [None, Some(EXPIRES + 5)] {
        set_expiry(&relay, on_time);
        assert_eq!(late(), []);
    }
    set_expiry(&relay, Some(EXPIRES));
    assert_eq!(late(), [(relay.decisions()[0].clone(), 5, true)]);
}

/// What the relay took before this rule stays: a repeat of it is acknowledged
/// and changes nothing.
#[test]
fn a_repeat_of_something_already_projected_is_still_acknowledged() {
    let (relay, request) = Relay::with_case("open", None);
    let first = decide(DECIDER, EXPIRES + 1, &request, REJECT);
    ingest(&relay, &first).unwrap();
    let second = supersede(DECIDER, EXPIRES + 2, &first, APPROVE);
    ingest(&relay, &second).unwrap();
    let appealed = appeal(EXPIRES + 3, &second);
    ingest(&relay, &appealed).unwrap();
    set_expiry(&relay, Some(EXPIRES));
    for e in [&second, &appealed] {
        assert_eq!(ingest(&relay, e), Ok(Stored::Known));
    }
    assert_eq!(relay.decisions().len(), 2);
    assert_eq!(relay.state(), "reopened");
}
