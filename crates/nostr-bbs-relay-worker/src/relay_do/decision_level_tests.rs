//! ADR-2013: the relay does not take a `promote` of a demotion proposal, nor a
//! `demote` of any other, first-order or superseding. Taken, it moved the case
//! to a state that said something was adopted when nothing could be, and only
//! a supersession could repair it.
//!
//! And the checks `response_ingest_refusal` makes before every other gate.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;

use super::governance_harness::{block_on, decide, sign, tag, Relay, AGENT, CASE, DECIDER};
use super::storage::Stored;
use super::{decision_gate, supersession_gate};

const MISMATCH: &str = "blocked: decision_level_mismatch";
const PROMOTE: &str =
    r#"{"action":"promote","iri":"urn:ngm:class:x","reasoning":"checked the sources by hand"}"#;
const DEMOTE: &str =
    r#"{"action":"demote","iri":"urn:ngm:class:x","reasoning":"checked the sources by hand"}"#;
const APPROVE: &str = r#"{"action":"approve","reasoning":"checked the sources by hand"}"#;
const REJECT: &str = r#"{"action":"reject","reasoning":"checked the sources by hand"}"#;

/// The relay's path for a kind-31403: `Ok` is `OK true`.
fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
    let is_admin = r.ranks.contains_key(&e.pubkey);
    if let Some(reason) = block_on(decision_gate::response_ingest_refusal(r, e, is_admin)) {
        return Err(reason.to_string());
    }
    if let Some(a) = block_on(supersession_gate::admit(r, e))? {
        return block_on(supersession_gate::store_and_project(r, e, &a));
    }
    let a = block_on(decision_gate::admit(r, e))?.expect("a decision");
    block_on(decision_gate::project_and_store(r, e, &a))
}

fn supersede(at: u64, target: &NostrEvent, content: &str) -> NostrEvent {
    sign(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        at,
        vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
        content,
    )
}

/// (level tag, `promote` taken, `demote` taken)
const RULE: [(Option<&str>, bool, bool); 5] = [
    (Some("content"), true, false),
    (Some("schema"), true, false),
    (Some("demotion"), false, true),
    (Some("retirement"), false, false),
    // No level tag, no ontology proposal: another panel's `promote` or
    // `demote` is not this rule's.
    (None, true, true),
];

fn case(level: Option<&str>) -> (Relay, NostrEvent) {
    match level {
        Some(level) => Relay::with_request("open", None, &[&["level", level]]),
        None => Relay::with_case("open", None),
    }
}

#[test]
fn a_verb_opposite_to_the_proposal_is_refused_before_storage() {
    for (level, promote, demote) in RULE {
        for (content, taken) in [(PROMOTE, promote), (DEMOTE, demote), (APPROVE, true)] {
            let (relay, request) = case(level);
            let d = decide(DECIDER, 100, &request, content);
            let answer = ingest(&relay, &d);
            if taken {
                assert_eq!(answer, Ok(Stored::New), "{level:?} {content}");
                continue;
            }
            assert_eq!(answer, Err(MISMATCH.to_string()), "{level:?} {content}");
            assert!(!relay.stored(&d.id));
            assert_eq!(relay.state(), "open");
            assert_eq!(relay.receipt(&d.id), None);
            // The case still takes the right decision.
            let right = decide(DECIDER, 101, &request, REJECT);
            assert_eq!(ingest(&relay, &right), Ok(Stored::New), "{level:?}");
        }
    }
}

#[test]
fn a_supersession_is_held_to_the_same_rule() {
    for (level, promote, demote) in RULE {
        for (content, taken) in [(PROMOTE, promote), (DEMOTE, demote), (APPROVE, true)] {
            let (relay, request) = case(level);
            let first = decide(DECIDER, 100, &request, REJECT);
            ingest(&relay, &first).unwrap();
            let second = supersede(101, &first, content);
            let expected = if taken {
                Ok(Stored::New)
            } else {
                Err(MISMATCH.to_string())
            };
            assert_eq!(ingest(&relay, &second), expected, "{level:?} {content}");
            assert_eq!(relay.stored(&second.id), taken);
            assert!(
                taken || relay.stored(&first.id),
                "the decision in force is kept"
            );
        }
    }
}

/// What the relay took before this rule stays, and a repeat of it is
/// acknowledged.
#[test]
fn a_repeat_of_a_decision_taken_before_the_rule_is_acknowledged() {
    let (relay, request) = case(None);
    let level = |level: &str| {
        relay
            .conn
            .execute(
                "UPDATE events SET tags = json_array(json_array('level', ?2)) WHERE id = ?1",
                [&request.id, level],
            )
            .unwrap();
    };
    let first = decide(DECIDER, 100, &request, PROMOTE);
    let second = supersede(101, &first, PROMOTE);
    for e in [&first, &second] {
        level("content");
        assert_eq!(ingest(&relay, e), Ok(Stored::New));
        level("demotion");
        assert_eq!(ingest(&relay, e), Ok(Stored::Known));
    }
    assert_eq!(relay.decisions().len(), 2);
}

/// FR2.2, at the only place the relay applies it.
#[test]
fn a_consequential_case_needs_the_humans_own_words() {
    const BARE: &str = r#"{"action":"approve"}"#;
    const SHORT: &str = r#"{"action":"approve","reasoning":"ok"}"#;
    for (tier, content, taken) in [
        (Some("high"), BARE, false),
        (Some("high"), SHORT, false),
        (Some("high"), APPROVE, true),
        (Some("critical"), SHORT, false),
        (Some("low"), BARE, true),
        (None, BARE, true),
    ] {
        let (relay, request) = Relay::with_case("open", tier);
        let d = decide(DECIDER, 100, &request, content);
        let reason = block_on(decision_gate::response_ingest_refusal(&relay, &d, true));
        assert_eq!(reason.is_none(), taken, "{tier:?} {content}: {reason:?}");
        if !taken {
            let expected = governance::check_rationale(
                governance::RiskTier::High,
                "approve",
                (content == SHORT).then_some("ok"),
            );
            assert_eq!(reason, Some(expected.unwrap_err().reason()));
        }
    }
}

/// The first gate itself refuses a stranger, and a decision on another
/// request, before anything reads the case.
#[test]
fn the_first_gate_refuses_a_stranger_and_an_unbound_decision() {
    let (relay, request) = Relay::with_case("open", None);
    let own = decide(AGENT, 100, &request, APPROVE);
    assert!(block_on(decision_gate::response_ingest_refusal(&relay, &own, false)).is_some());

    let mut other = request.clone();
    other.id = "ab".repeat(32);
    let unbound = decide(DECIDER, 100, &other, APPROVE);
    assert_eq!(
        block_on(decision_gate::response_ingest_refusal(
            &relay, &unbound, true
        )),
        Some("blocked: decision_request_not_case_request")
    );
}
