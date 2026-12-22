//! A panel's own button (the dream-machine panel's "Acknowledge all alerts")
//! answers the panel, not a case. The event under test is the one the forum
//! client builds, not a copy of it.

use nostr_bbs_client_core::utils::governance_view::{
    panel_action_response, PanelTarget, ACK_ALERTS_ACTION,
};
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;

use super::decision_gate::{self, GovernanceIo};
use super::governance_harness::{
    block_on, decide, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER, OTHER_ADMIN,
};
use super::storage::Stored;

const PANEL: &str = "dream-machine";

/// The relay's path for a first-order kind-31403: `Ok` is `OK true`.
fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
    let is_admin = r.ranks.contains_key(&e.pubkey);
    if let Some(reason) = block_on(decision_gate::response_ingest_refusal(r, e, is_admin)) {
        return Err(reason.to_string());
    }
    match block_on(decision_gate::admit(r, e))? {
        Some(admitted) => block_on(decision_gate::project_and_store(r, e, &admitted)),
        None => Ok(block_on(GovernanceIo::store_event(r, e))),
    }
}

/// The panel as its agent publishes it, stored.
fn publish_panel(r: &Relay, at: u64, d: &str, action: &str) -> NostrEvent {
    let panel = sign(
        AGENT,
        governance::KIND_PANEL_DEFINITION,
        at,
        vec![tag(&["d", d])],
        &serde_json::json!({
            "title": "Dream machine decisions",
            "description": "Questions and alerts",
            "version": "1.1.0",
            "schema": "action-inbox",
            "fields": [],
            "actions": [{"id": action, "label": "Acknowledge all alerts", "style": "secondary"}],
            "layout": "inbox-table",
            "capabilities": ["filter"],
            "refresh_secs": 300
        })
        .to_string(),
    );
    assert_eq!(block_on(GovernanceIo::store_event(r, &panel)), Stored::New);
    panel
}

/// What the panel button publishes for `action`, signed by `secret`.
fn press(secret: [u8; 32], at: u64, panel: &NostrEvent, d: &str, action: &str) -> NostrEvent {
    let unsigned = panel_action_response(
        &PanelTarget {
            agent_pubkey: &panel.pubkey,
            d_tag: d,
            event_id: &panel.id,
        },
        action,
        &pubkey(secret),
        at,
    );
    sign(secret, unsigned.kind, at, unsigned.tags, &unsigned.content)
}

#[test]
fn acknowledging_every_alert_is_stored_and_decides_nothing() {
    let (relay, _) = Relay::with_case("open", None);
    let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    let ack = press(DECIDER, 100, &panel, PANEL, ACK_ALERTS_ACTION);
    assert_eq!(ingest(&relay, &ack), Ok(Stored::New));
    assert!(relay.stored(&ack.id));
    assert_eq!(relay.state(), "open");
    assert_eq!(relay.decisions(), Vec::<String>::new());
    assert_eq!(relay.receipt(&ack.id), None);
}

/// The `a` address still names the panel after its agent republished it.
#[test]
fn an_acknowledgement_survives_a_republished_panel() {
    let relay = Relay::new();
    let old = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    publish_panel(&relay, 70, PANEL, ACK_ALERTS_ACTION);
    let ack = press(DECIDER, 100, &old, PANEL, ACK_ALERTS_ACTION);
    assert_eq!(ingest(&relay, &ack), Ok(Stored::New));
}

/// Only an action the stored panel declares, and never by the panel's agent.
#[test]
fn an_action_the_panel_does_not_offer_is_refused() {
    let relay = Relay::new();
    let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    let other = press(DECIDER, 100, &panel, PANEL, "drop-everything");
    assert_eq!(
        ingest(&relay, &other),
        Err("blocked: panel_action_unknown".to_string())
    );
    let elsewhere = press(DECIDER, 100, &panel, "no-such-panel", ACK_ALERTS_ACTION);
    assert_eq!(
        ingest(&relay, &elsewhere),
        Err("blocked: panel_action_unknown".to_string())
    );
    let own = press(AGENT, 100, &panel, PANEL, ACK_ALERTS_ACTION);
    assert_eq!(
        block_on(decision_gate::admit(&relay, &own)).map(|_| ()),
        Err(governance::DECISION_SELF_REVIEW.to_string())
    );
    assert!(relay
        .stored_of_kind(governance::KIND_ACTION_RESPONSE)
        .is_empty());
}

/// A panel that shares a case's id opens no way round the decision rules:
/// storing the action would replace the signer's decision on that case.
#[test]
fn a_panel_action_never_reaches_a_case() {
    let (relay, _) = Relay::with_case("open", None);
    let panel = publish_panel(&relay, 60, CASE, ACK_ALERTS_ACTION);
    let ack = press(DECIDER, 100, &panel, CASE, ACK_ALERTS_ACTION);
    assert_eq!(
        ingest(&relay, &ack),
        Err("blocked: decision_request_not_case_request".to_string())
    );
    assert!(!relay.stored(&ack.id));
}

/// A decision word on a panel is a decision, and must name a case.
#[test]
fn a_decision_word_is_not_a_panel_action() {
    let relay = Relay::new();
    let spelled = |w: &str| [w.to_string(), format!(" {w}\n"), w.to_uppercase()];
    for word in governance::DECISION_ACTIONS.into_iter().flat_map(spelled) {
        let word = word.as_str();
        let panel = publish_panel(&relay, 60, word, word);
        let d = press(DECIDER, 100, &panel, word, word);
        assert_eq!(
            ingest(&relay, &d),
            Err("blocked: decision_case_missing".to_string()),
            "{word}"
        );
    }
}

/// No case has the panel's `d`, but the signer holds a kanban approval there:
/// storing the action would delete it.
#[test]
fn a_panel_action_replaces_only_another_panel_action() {
    let held = |content: &str, tags: &[&[&str]]| {
        let relay = Relay::new();
        let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
        let mut all = vec![tag(&["d", PANEL])];
        all.extend(tags.iter().map(|t| tag(t)));
        let earlier = sign(DECIDER, governance::KIND_ACTION_RESPONSE, 90, all, content);
        assert_eq!(
            block_on(GovernanceIo::store_event(&relay, &earlier)),
            Stored::New
        );
        let ack = press(DECIDER, 100, &panel, PANEL, ACK_ALERTS_ACTION);
        let result = ingest(&relay, &ack);
        assert_eq!(relay.stored(&earlier.id), result.is_err(), "{content}");
        // Another admin holds nothing there.
        let other = press(OTHER_ADMIN, 100, &panel, PANEL, ACK_ALERTS_ACTION);
        assert_eq!(ingest(&relay, &other), Ok(Stored::New));
        result
    };
    let refused = Err("blocked: panel_action_replaces_response".to_string());
    assert_eq!(held(r#"{"action":"approve"}"#, &[]), refused);
    assert_eq!(held(r#"{"action":" Approve "}"#, &[]), refused);
    assert_eq!(held("not json", &[]), refused);
    let e = "5".repeat(64);
    assert_eq!(
        held(
            r#"{"action":"acknowledge-alerts"}"#,
            &[&["e", &e, "", "supersedes"]]
        ),
        refused
    );
    // An acknowledgement from before they named the panel by address.
    assert_eq!(
        held(r#"{"action":"acknowledge-alerts"}"#, &[&["e", &e]]),
        Ok(Stored::New)
    );
}

/// Pressing the button twice replaces the first press.
#[test]
fn a_second_press_replaces_the_first() {
    let relay = Relay::new();
    let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    let first = press(DECIDER, 100, &panel, PANEL, ACK_ALERTS_ACTION);
    let second = press(DECIDER, 101, &panel, PANEL, ACK_ALERTS_ACTION);
    assert_eq!(ingest(&relay, &first), Ok(Stored::New));
    assert_eq!(ingest(&relay, &second), Ok(Stored::New));
    assert!(relay.stored(&second.id) && !relay.stored(&first.id));
}

/// The `a` tag must name the panel the event itself is filed under, or an
/// action on one panel would replace the signer's response on another.
#[test]
fn a_panel_action_is_filed_under_the_panel_it_names() {
    let relay = Relay::new();
    let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    let good = press(DECIDER, 100, &panel, PANEL, ACK_ALERTS_ACTION);
    let with = |change: &dyn Fn(&mut Vec<Vec<String>>)| {
        let mut tags = good.tags.clone();
        change(&mut tags);
        ingest(&relay, &sign(DECIDER, good.kind, 100, tags, &good.content))
    };
    let missing = Err("blocked: decision_case_missing".to_string());
    assert_eq!(with(&|t| t[0][1] = "elsewhere".into()), missing);
    let address = format!("31400:{}:{PANEL}", panel.pubkey);
    assert_eq!(with(&|t| t.push(tag(&["a", &address]))), missing);
    let case = address.replacen("31400", "31402", 1);
    assert_eq!(
        with(&|t| t
            .iter_mut()
            .filter(|t| t[0] == "a")
            .for_each(|t| t[1] = case.clone())),
        missing
    );
    assert_eq!(with(&|_| ()), Ok(Stored::New));
}

/// A delegation covers one case, never a panel that shares its id.
#[test]
fn a_reviewer_cannot_press_a_panel_button() {
    const REVIEWER: [u8; 32] = [0x41; 32];
    let (mut relay, request) = Relay::with_case("open", None);
    relay.reviewers.insert(pubkey(REVIEWER));
    block_on(relay.record_delegation(CASE, &pubkey(REVIEWER), "admin", "d", 1));
    let panel = publish_panel(&relay, 60, CASE, ACK_ALERTS_ACTION);
    let ack = press(REVIEWER, 100, &panel, CASE, ACK_ALERTS_ACTION);
    assert_eq!(
        ingest(&relay, &ack),
        Err("blocked: admin-only governance action response".to_string())
    );
    // Control: the delegated case itself.
    let decision = decide(
        REVIEWER,
        100,
        &request,
        r#"{"action":"approve","reasoning":"checked"}"#,
    );
    assert_eq!(ingest(&relay, &decision), Ok(Stored::New));
}

/// A stored response whose tags cannot be read may be a decision: it is kept.
#[test]
fn a_response_with_unreadable_tags_is_not_replaced() {
    let (relay, _) = Relay::with_case("open", None);
    let panel = publish_panel(&relay, 60, PANEL, ACK_ALERTS_ACTION);
    let first = press(DECIDER, 100, &panel, PANEL, ACK_ALERTS_ACTION);
    let second = press(DECIDER, 101, &panel, PANEL, ACK_ALERTS_ACTION);
    let third = press(DECIDER, 102, &panel, PANEL, ACK_ALERTS_ACTION);
    assert_eq!(ingest(&relay, &first), Ok(Stored::New));
    assert_eq!(ingest(&relay, &second), Ok(Stored::New));
    let spoil = "UPDATE events SET tags = '[1]' WHERE id = ?1";
    assert_eq!(relay.conn.execute(spoil, [&second.id]).unwrap(), 1);
    assert_eq!(
        ingest(&relay, &third),
        Err(governance::PANEL_ACTION_REPLACES_RESPONSE.to_string())
    );
    assert!(relay.stored(&second.id));
}
