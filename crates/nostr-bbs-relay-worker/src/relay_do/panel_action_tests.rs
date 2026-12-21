//! A panel's own button (the dream-machine panel's "Acknowledge all alerts")
//! answers the panel, not a case. The event under test is the one the forum
//! client builds, not a copy of it.

use nostr_bbs_client_core::utils::governance_view::{
    panel_action_response, PanelTarget, ACK_ALERTS_ACTION,
};
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;

use super::decision_gate::{self, GovernanceIo};
use super::governance_harness::{block_on, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER};
use super::storage::Stored;

const PANEL: &str = "dream-machine";

/// The relay's path for a first-order kind-31403: `Ok` is `OK true`.
fn ingest(r: &Relay, e: &NostrEvent) -> Result<Stored, String> {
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
        ingest(&relay, &own),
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
    for word in governance::DECISION_ACTIONS {
        let panel = publish_panel(&relay, 60, word, word);
        let d = press(DECIDER, 100, &panel, word, word);
        assert_eq!(
            ingest(&relay, &d),
            Err("blocked: decision_case_missing".to_string()),
            "{word}"
        );
    }
}
