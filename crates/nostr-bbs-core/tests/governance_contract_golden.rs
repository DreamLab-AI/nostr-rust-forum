//! Golden-file contract for the governance event kinds 31400-31405.
//!
//! This crate is the single author of the governance wire contract. The files
//! under `contracts/governance/v1/` at the repository root are that contract
//! rendered as data, for consumers that cannot link this crate (agentbox is
//! JavaScript). This test builds one fully populated, deterministic example of
//! each kind with the crate's own types, validates it with the crate's own
//! validator, and compares it byte-for-byte with the checked-in file.
//!
//! * A stale or missing file fails the test.
//! * `UPDATE_GOVERNANCE_CONTRACT=1 cargo test -p nostr-bbs-core --test governance_contract_golden`
//!   regenerates every file.
//!
//! Keys and timestamps are fixed and signatures use zero aux randomness, so the
//! output is reproducible and a diff shows only what really changed.

use nostr_bbs_core::event::{sign_event_deterministic, verify_event, NostrEvent, UnsignedEvent};
use nostr_bbs_core::governance::broker::{CaseCategory, DecisionOutcome, SubjectKind};
use nostr_bbs_core::governance::{
    self, canonical_json_string, check_rationale, extract_d_tag, extract_tag,
    outcome_requires_rationale, validate_governance_event, ActionDef, ActionPriority,
    ActionRequest, ActionStyle, FieldDef, FieldType, LayoutHint, PanelCapability, PanelDefinition,
    PanelSchema, ReceiptStage, Reversibility, RiskTier, Stakes, TaskProperties, Verifiability,
};
use nostr_bbs_core::keys::signing_key_from_bytes;
use nostr_bbs_core::ontology_governance;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;

/// The agent key used by the crate's own fixtures (all-`0x11`).
const AGENT_SECRET: [u8; 32] = [0x11; 32];
/// The human key used by the crate's own fixtures (all-`0x22`).
const HUMAN_SECRET: [u8; 32] = [0x22; 32];
/// 2026-09-22T12:00:00Z, the instant the crate's own fixtures use.
const NOW: u64 = 1_790_078_400;

const PANEL_ID: &str = "ontology-governance";
const CASE_ID: &str = "urn:agentbox:thing:golden:proposal-0123456789ab";
const IRI: &str = "urn:ngm:class:golden-example";
const HUMAN_RATIONALE: &str =
    "The definition matches the cited sources and the diff is limited to the stated page.";

fn contract_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/governance/v1")
        .components()
        .collect()
}

fn signed(
    secret: [u8; 32],
    kind: u64,
    created_at: u64,
    tags: Vec<Vec<String>>,
    content: String,
) -> NostrEvent {
    let sk = signing_key_from_bytes(&secret).expect("valid fixture secret");
    let pubkey = hex::encode(sk.verifying_key().to_bytes());
    let event = sign_event_deterministic(
        UnsignedEvent {
            pubkey,
            created_at,
            kind,
            tags,
            content,
        },
        &sk,
    )
    .expect("key matches pubkey");
    assert!(verify_event(&event), "kind {kind} fixture must verify");
    validate_governance_event(&event).expect("kind {kind} fixture must pass the crate validator");
    event
}

fn tag(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn to_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("serialisable")
}

fn pubkey_of(secret: [u8; 32]) -> String {
    let sk = signing_key_from_bytes(&secret).unwrap();
    hex::encode(sk.verifying_key().to_bytes())
}

fn task_properties() -> TaskProperties {
    TaskProperties::new(
        Verifiability::Partial,
        Reversibility::Compensable,
        Stakes::Significant,
    )
}

fn panel_definition() -> NostrEvent {
    let panel = PanelDefinition {
        title: "Ontology governance".into(),
        description: "Human decisions on proposed changes to the shared ontology.".into(),
        version: "1.0.0".into(),
        schema: PanelSchema::ActionInbox,
        fields: vec![
            FieldDef {
                name: "term".into(),
                field_type: FieldType::String,
                label: "Term".into(),
            },
            FieldDef {
                name: "score".into(),
                field_type: FieldType::Float,
                label: "Score".into(),
            },
        ],
        actions: vec![
            ActionDef {
                id: "promote".into(),
                label: "Promote".into(),
                style: ActionStyle::Primary,
            },
            ActionDef {
                id: "reject".into(),
                label: "Reject".into(),
                style: ActionStyle::Destructive,
            },
        ],
        layout: LayoutHint::InboxTable,
        capabilities: vec![PanelCapability::Filter, PanelCapability::Search],
        refresh_secs: 30,
        task_properties: Some(task_properties()),
        calibration_sample_rate: Some(0.25),
        max_pending_hours: Some(48),
        probe_agent: Some(pubkey_of(AGENT_SECRET)),
    };
    let mut tags = vec![tag(&["d", PANEL_ID])];
    tags.extend(task_properties().to_tags());
    tags.extend(panel.policy().to_tags());
    signed(
        AGENT_SECRET,
        governance::KIND_PANEL_DEFINITION,
        NOW,
        tags,
        to_json(&panel),
    )
}

fn panel_state() -> NostrEvent {
    let state = canonical_json_string(
        &json!({ "open_cases": 1, "decided_cases": 0, "last_scan": "2026-09-22T11:59:00Z" }),
    );
    signed(
        AGENT_SECRET,
        governance::KIND_PANEL_STATE,
        NOW + 1,
        vec![tag(&["d", PANEL_ID])],
        state,
    )
}

fn action_request() -> NostrEvent {
    let request = ActionRequest {
        // Left in insertion order on purpose: `ActionRequest` itself writes
        // `fields` with sorted keys, which is what the golden file proves.
        fields: json!({
            "term": "Golden example",
            "score": 0.92,
            "proposal_urn": CASE_ID,
            "propose_iri": IRI,
        }),
        reasoning: Some("Three independent notes define the term identically.".into()),
        context_url: Some(IRI.into()),
        risk_tier: Some(RiskTier::High),
        confidence: Some(0.75),
        task_properties: Some(task_properties()),
        probe: None,
    };
    let mut tags = vec![
        tag(&["d", CASE_ID]),
        tag(&[
            "a",
            &format!("31400:{}:{PANEL_ID}", pubkey_of(AGENT_SECRET)),
        ]),
        tag(&["priority", "high"]),
        tag(&["category", "knowledge_enrichment"]),
        tag(&["subject-kind", "opaque"]),
        tag(&["subject-id", IRI]),
        tag(&["title", "Promote Golden example"]),
        tag(&["risk-tier", "high"]),
        tag(&["context_url", IRI]),
    ];
    tags.extend(task_properties().to_tags());
    signed(
        AGENT_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW + 2,
        tags,
        to_json(&request),
    )
}

fn action_response(request_id: &str) -> NostrEvent {
    // The signed human decision names its subject and carries the human's own
    // words; `DecisionOutcome` is internally tagged and ignores the extras.
    let mut content = serde_json::to_value(DecisionOutcome::Promote { iri: IRI.into() }).unwrap();
    let map = content.as_object_mut().unwrap();
    map.insert("case_id".into(), json!(CASE_ID));
    map.insert("reasoning".into(), json!(HUMAN_RATIONALE));
    let content = canonical_json_string(&content);

    // The same rules the relay applies, run over what the fixture contains.
    let parsed = DecisionOutcome::from_response_content(&content).expect("outcome parses");
    assert_eq!(parsed.action_str(), "promote");
    assert!(outcome_requires_rationale(parsed.action_str()));
    check_rationale(RiskTier::High, parsed.action_str(), Some(HUMAN_RATIONALE))
        .expect("fixture rationale satisfies the minimum");

    signed(
        HUMAN_SECRET,
        governance::KIND_ACTION_RESPONSE,
        NOW + 60,
        vec![tag(&["d", CASE_ID]), tag(&["e", request_id])],
        content,
    )
}

fn panel_update() -> NostrEvent {
    let diff = canonical_json_string(&json!({ "open_cases": 0, "decided_cases": 1 }));
    signed(
        AGENT_SECRET,
        governance::KIND_PANEL_UPDATE,
        NOW + 120,
        vec![tag(&["d", PANEL_ID])],
        diff,
    )
}

fn panel_retired() -> NostrEvent {
    signed(
        AGENT_SECRET,
        governance::KIND_PANEL_RETIRED,
        NOW + 180,
        vec![tag(&["d", PANEL_ID])],
        String::new(),
    )
}

/// Rebuild a JSON value with every object's keys in sorted order.
///
/// `serde_json` keeps object keys sorted by default, but any crate in the same
/// build that turns on its `preserve_order` feature switches every `Map` to
/// insertion order. Cargo unifies features across a workspace, so a
/// `--workspace` test run would otherwise produce differently ordered files
/// from a `-p nostr-bbs-core` run. Sorting here makes the golden text the same
/// in every build.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), canonical(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// Render an event as the golden file's text: pretty JSON with sorted keys,
/// trailing newline.
fn render(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(&canonical(value)).expect("serialisable");
    text.push('\n');
    text
}

/// Raw, deliberately unsorted inputs and the content text a producer must emit.
/// The last two keys of the third input differ in UTF-16 and code point order.
const CONTENT_ORDER_INPUTS: [(&str, &str); 3] = [
    (
        "nested-objects-and-arrays",
        r#"{"zeta":1,"alpha":{"y":true,"x":null,"m":{"b":2,"a":1}},"list":[{"b":1,"a":2},[{"d":4,"c":3}]],"Beta":"upper-case sorts first"}"#,
    ),
    (
        "scalars-keep-their-text",
        r#"{"b":0.92,"a":[1,2.5,"s",false,null],"c":""}"#,
    ),
    (
        "utf16-code-unit-order",
        r#"{"\uff61":1,"\ud800\udc00":2,"z":3}"#,
    ),
];

/// The content-ordering vectors: bare canonical strings, plus one signed 31402
/// built from unsorted `fields`, so an id is pinned as well as the text.
fn content_order_vectors() -> Value {
    let vectors: Vec<Value> = CONTENT_ORDER_INPUTS
        .iter()
        .map(|(name, input)| {
            let value: Value = serde_json::from_str(input).expect("vector input is JSON");
            json!({ "name": name, "input": input, "canonical": canonical_json_string(&value) })
        })
        .collect();

    let fields: Value = serde_json::from_str(CONTENT_ORDER_INPUTS[0].1).unwrap();
    let request = ActionRequest {
        fields,
        reasoning: Some("Key order must not change the event id.".into()),
        context_url: None,
        risk_tier: Some(RiskTier::Low),
        confidence: None,
        task_properties: None,
        probe: None,
    };
    let event = signed(
        AGENT_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW + 300,
        vec![tag(&[
            "d",
            "urn:agentbox:thing:golden:key-order-0123456789ab",
        ])],
        to_json(&request),
    );
    json!({
        "rule": CONTENT_ORDER_RULE,
        "vectors": vectors,
        "event": {
            "name": "action-request-with-unsorted-fields",
            "fields_input": CONTENT_ORDER_INPUTS[0].1,
            "event": event,
        },
    })
}

/// A member key, for the foreign request in the binding vectors (all-`0x33`).
const MEMBER_SECRET: [u8; 32] = [0x33; 32];

/// File name of the response-binding vectors in the contract directory.
const BINDING_FILE: &str = "response-binding-vectors.json";

/// The rule the binding vectors pin, repeated in the contract README.
const BINDING_RULE: &str = "A 31403 decides only the request its case holds: the case named by its d is the one the first 31402 with that d opened (followed only by that author's re-posts), and its e must cite that request. A 31402 by anyone else that reuses the d (any member may publish a kanban 31402) opens nothing, and a 31403 citing it decides nothing; a relay refuses such a 31403 before storing it, because storing a 31403 replaces the signer's earlier 31403 with the same d.";

/// Whether `response` binds `case_request` under [`BINDING_RULE`]: same `d`,
/// and the first unmarked (or `request`-marked) `e` is the request's id.
fn binds(response: &NostrEvent, case_request: &NostrEvent) -> bool {
    let e_tags = || response.tags.iter().filter(|t| t.len() >= 2 && t[0] == "e");
    let cited = e_tags()
        .find(|t| t.get(3).is_some_and(|m| m == "request"))
        .or_else(|| e_tags().find(|t| t.get(3).is_none_or(|m| m.is_empty())))
        .map(|t| t[1].as_str());
    extract_d_tag(&response.tags).is_some()
        && extract_d_tag(&response.tags) == extract_d_tag(&case_request.tags)
        && cited == Some(case_request.id.as_str())
}

/// The binding vectors: the golden request and decision (binds), and a
/// member's kanban-shaped 31402 reusing the case's `d` with a decision citing
/// it (must not bind, though its `d` equals that request's `d` too).
fn binding_vectors() -> Value {
    let case_request = action_request();
    let binding = action_response(&case_request.id);
    let foreign = signed(
        MEMBER_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW + 30,
        vec![
            tag(&["d", CASE_ID]),
            tag(&["k", "30302"]),
            tag(&["card_d", "golden-card"]),
            tag(&["target_col", "done"]),
        ],
        canonical_json_string(&json!({ "fields": { "card_d": "golden-card" } })),
    );
    let content = canonical_json_string(&json!({
        "action": "approve",
        "reasoning": HUMAN_RATIONALE,
    }));
    let unbound = signed(
        HUMAN_SECRET,
        governance::KIND_ACTION_RESPONSE,
        NOW + 90,
        vec![
            tag(&["d", CASE_ID]),
            tag(&["e", &foreign.id]),
            tag(&["k", "30302"]),
        ],
        content,
    );
    assert!(binds(&binding, &case_request), "the golden decision binds");
    assert!(
        !binds(&unbound, &case_request),
        "a decision citing a foreign request does not bind the case"
    );
    assert_eq!(
        extract_d_tag(&unbound.tags),
        extract_d_tag(&foreign.tags),
        "the unbound decision satisfies d-equals-request-d against the foreign request"
    );
    json!({
        "rule": BINDING_RULE,
        "case_request": case_request,
        "foreign_request": foreign,
        "vectors": [
            { "name": "decision-cites-the-case-request", "binds": true, "response": binding },
            {
                "name": "decision-cites-a-foreign-request-reusing-the-case-d",
                "binds": false,
                "response": unbound,
            },
        ],
    })
}

/// File name of the content-ordering vectors in the contract directory.
/// File name of the request-namespace vectors in the contract directory.
const NAMESPACE_FILE: &str = "request-namespace-vectors.json";

/// The rule the namespace vectors pin, repeated in the contract README.
const NAMESPACE_RULE: &str = "Who may open a case with a 31402: an active registered agent, with any d outside the kanban namespace; any whitelisted member, only with a kanban approval request (a k=30302 tag) whose d is \"kanban-approval:\" followed by at least one character. A kanban approval request with any other d is refused, and so is any other 31402 whose d starts with \"kanban-approval:\", whoever signs it. A relay refuses these at ingest, before storage, so a member cannot open a governance case id before the agent that needs it.";

/// The refusal a relay gives a 31402 under [`NAMESPACE_RULE`]: the namespace
/// rule from the crate, then the agent-registry rule for every request outside
/// the member (kanban) path.
fn namespace_refusal(request: &NostrEvent, registered_agent: bool) -> Option<&'static str> {
    nostr_bbs_core::kanban_namespace_refusal(request).or_else(|| {
        (!nostr_bbs_core::is_kanban_approval_request(request) && !registered_agent)
            .then_some("blocked: pubkey not in agent registry")
    })
}

/// The namespace vectors: one admitted request per author role, and the
/// negative cases (a member's kanban request squatting a governance case id,
/// a bare prefix, an agent's request in the kanban namespace, a member's
/// non-kanban request).
fn namespace_vectors() -> Value {
    let kanban = |d: &str| {
        signed(
            MEMBER_SECRET,
            governance::KIND_ACTION_REQUEST,
            NOW + 30,
            vec![
                tag(&["d", d]),
                tag(&["k", "30302"]),
                tag(&["card_d", "golden-card"]),
                tag(&["target_col", "done"]),
            ],
            canonical_json_string(&json!({ "fields": { "card_d": "golden-card" } })),
        )
    };
    let plain = |secret: [u8; 32], d: &str| {
        signed(
            secret,
            governance::KIND_ACTION_REQUEST,
            NOW + 30,
            vec![tag(&["d", d])],
            canonical_json_string(&json!({ "fields": {} })),
        )
    };
    let cases: Vec<(&str, &str, bool, NostrEvent)> = vec![
        (
            "member-kanban-request-in-the-namespace",
            "member",
            false,
            kanban("kanban-approval:golden-0001"),
        ),
        (
            "agent-request-for-a-governance-case",
            "registered-agent",
            true,
            action_request(),
        ),
        (
            "member-kanban-request-squatting-a-governance-case-id",
            "member",
            false,
            kanban(CASE_ID),
        ),
        (
            "member-kanban-request-with-the-bare-prefix",
            "member",
            false,
            kanban("kanban-approval:"),
        ),
        (
            "member-kanban-request-with-a-differently-cased-prefix",
            "member",
            false,
            kanban("Kanban-Approval:golden-0001"),
        ),
        (
            "agent-request-in-the-kanban-namespace",
            "registered-agent",
            true,
            plain(AGENT_SECRET, "kanban-approval:golden-0001"),
        ),
        (
            "member-request-for-a-governance-case",
            "member",
            false,
            plain(MEMBER_SECRET, CASE_ID),
        ),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, author, registered, request)| {
            let refusal = namespace_refusal(&request, registered);
            json!({
                "name": name,
                "author": author,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "request": request,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, false, false, false, false, false],
        "two admitted requests, then the negative vectors"
    );
    json!({ "rule": NAMESPACE_RULE, "vectors": vectors })
}

/// File name of the case-holding vectors in the contract directory.
const CASE_HOLDING_FILE: &str = "request-case-holding-vectors.json";

/// The rule the case-holding vectors pin, repeated in the contract README.
const CASE_HOLDING_RULE: &str = "A case belongs to the first 31402 that opens it (keyed by its d). A later 31402 with the same d takes the case only when it is by the case's author, the case is still open, under_review or reopened, and it is strictly newer than the request the case holds (a held request the relay no longer stores counts as oldest); a repeat of the held request is not refused. Any other 31402 for an existing case is refused before storage with OK false and the reason \"blocked: case_held_by_another_request\", and is not stored. A publisher must treat that reply as a failed publish: decisions on the case bind to the request it holds, not to the refused one.";

/// The case-holding vectors: each pairs what the relay holds for the case
/// with a request, and the relay's answer under [`CASE_HOLDING_RULE`].
fn case_holding_vectors() -> Value {
    let opener = action_request();
    let request = |secret: [u8; 32], at: u64| {
        signed(
            secret,
            governance::KIND_ACTION_REQUEST,
            at,
            vec![tag(&["d", CASE_ID])],
            canonical_json_string(&json!({ "fields": {} })),
        )
    };
    let held = |state: &str| {
        json!({
            "created_by": opener.pubkey,
            "state": state,
            "request_id": opener.id,
            "request_created_at": opener.created_at,
        })
    };
    let cases: Vec<(&str, Option<Value>, &str, NostrEvent)> = vec![
        ("first-request-opens-the-case", None, "open", opener.clone()),
        (
            "authors-newer-repost-on-an-open-case",
            Some(held("open")),
            "open",
            request(AGENT_SECRET, opener.created_at + 60),
        ),
        (
            "repeat-of-the-held-request",
            Some(held("approved")),
            "approved",
            opener.clone(),
        ),
        (
            "another-registered-agents-request-for-the-case",
            Some(held("open")),
            "open",
            request(MEMBER_SECRET, opener.created_at + 60),
        ),
        (
            "authors-repost-on-a-decided-case",
            Some(held("approved")),
            "approved",
            request(AGENT_SECRET, opener.created_at + 60),
        ),
        (
            "authors-older-repost",
            Some(held("open")),
            "open",
            request(AGENT_SECRET, opener.created_at - 60),
        ),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, case, state, request)| {
            let held = case.as_ref().map(|_| governance::HeldCase {
                created_by: &opener.pubkey,
                state,
                request_id: Some(opener.id.as_str()),
                request_created_at: Some(opener.created_at),
            });
            let refusal = governance::request_case_refusal(&request, held.as_ref());
            json!({
                "name": name,
                "case": case,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "request": request,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, true, false, false, false],
        "three admitted requests, then the negative vectors"
    );
    assert_eq!(
        governance::REQUEST_CASE_HELD,
        "blocked: case_held_by_another_request"
    );
    json!({ "rule": CASE_HOLDING_RULE, "vectors": vectors })
}

/// File name of the supersession vectors in the contract directory.
const SUPERSESSION_FILE: &str = "supersession-vectors.json";

/// The rule the supersession vectors pin, repeated in the contract README.
const SUPERSESSION_RULE: &str = "A decision is superseded at most once. A 31403 carrying an e tag marked supersedes is admitted only if the decision it names exists, belongs to the case its d names, has no successor other than this very event (only the head of a case's decision chain may be superseded; the successor becomes the new head), and its signer is the decision's signer or of a strictly higher governance role. The relay checks this, and every check its projection makes, before storing the event, and takes the decision's successor slot in the same step that finds it free, so of two supersessions of one decision, sequential or concurrent, exactly one is stored and broadcast. Anything else is answered OK false with the reason given here and is not stored; the loser of two concurrent supersessions gets blocked: supersession_target_already_superseded. OK true means the supersession is stored and projected.";

/// Key with the `owner` governance role in the supersession vectors (all-`0x44`).
const OWNER_SECRET: [u8; 32] = [0x44; 32];
/// A second `admin`, equal in rank to the golden decision's signer (all-`0x55`).
const PEER_SECRET: [u8; 32] = [0x55; 32];

/// One supersession vector's inputs: name, the target decision event (if the
/// relay holds it), the target's case, its successor, and the supersession.
type SupersessionCase<'a> = (
    &'a str,
    Option<&'a NostrEvent>,
    &'a str,
    Option<&'a str>,
    &'a NostrEvent,
);

/// The supersession vectors: what the relay holds for the named decision,
/// the superseding 31403, and the relay's answer under [`SUPERSESSION_RULE`].
fn supersession_vectors() -> Value {
    use governance::broker::governance_role_rank;
    let request = action_request();
    let decision = action_response(&request.id);
    let supersede = |secret: [u8; 32], at: u64, target: &NostrEvent, d: &str| {
        let content = canonical_json_string(&json!({
            "action": "reject",
            "reasoning": "The cited source was withdrawn after the decision was made.",
        }));
        signed(
            secret,
            governance::KIND_ACTION_RESPONSE,
            at,
            vec![tag(&["d", d]), tag(&["e", &target.id, "", "supersedes"])],
            content,
        )
    };
    let own = supersede(HUMAN_SECRET, NOW + 600, &decision, CASE_ID);
    let by_owner = supersede(OWNER_SECRET, NOW + 660, &decision, CASE_ID);
    let chain = supersede(OWNER_SECRET, NOW + 720, &own, CASE_ID);
    let by_peer = supersede(PEER_SECRET, NOW + 780, &decision, CASE_ID);
    let own_id = governance::decision_id_for_event(&own.id);
    let role_of = |pubkey: &str| {
        if pubkey == pubkey_of(OWNER_SECRET) {
            "owner"
        } else {
            "admin"
        }
    };
    let cases: Vec<SupersessionCase<'_>> = vec![
        (
            "signer-supersedes-their-own-effective-decision",
            Some(&decision),
            CASE_ID,
            None,
            &own,
        ),
        (
            "higher-role-supersedes-an-effective-decision",
            Some(&decision),
            CASE_ID,
            None,
            &by_owner,
        ),
        (
            "repeat-of-the-stored-successor",
            Some(&decision),
            CASE_ID,
            Some(&own_id),
            &own,
        ),
        (
            "supersession-of-the-chain-head",
            Some(&own),
            CASE_ID,
            None,
            &chain,
        ),
        (
            "second-supersession-of-a-superseded-decision",
            Some(&decision),
            CASE_ID,
            Some(&own_id),
            &by_owner,
        ),
        (
            "equal-role-other-signer",
            Some(&decision),
            CASE_ID,
            None,
            &by_peer,
        ),
        (
            "decision-on-another-case",
            Some(&decision),
            "another-case",
            None,
            &by_owner,
        ),
        ("unknown-decision", None, CASE_ID, None, &by_owner),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, target, case_id, superseded_by, supersession)| {
            let held = target.map(|t| governance::SupersededDecision {
                signer: &t.pubkey,
                case_id,
                superseded_by,
            });
            let refusal = governance::supersession_refusal(
                supersession,
                held.as_ref(),
                target.map_or(0, |t| governance_role_rank(role_of(&t.pubkey))),
                governance_role_rank(role_of(&supersession.pubkey)),
            );
            json!({
                "name": name,
                "target": target.map(|t| json!({
                    "event_id": t.id,
                    "decision_id": governance::decision_id_for_event(&t.id),
                    "signer": t.pubkey,
                    "signer_role": role_of(&t.pubkey),
                    "case_id": case_id,
                    "superseded_by": superseded_by,
                })),
                "superseder_role": role_of(&supersession.pubkey),
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "supersession": supersession,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, true, true, false, false, false, false],
        "four admitted supersessions, then the negative vectors"
    );
    assert_eq!(
        governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED,
        "blocked: supersession_target_already_superseded"
    );
    json!({ "rule": SUPERSESSION_RULE, "decision": decision, "vectors": vectors })
}

/// File name of the first-order decision vectors in the contract directory.
const FIRST_ORDER_FILE: &str = "first-order-decision-vectors.json";

/// The rule the first-order decision vectors pin, repeated in the contract README.
const FIRST_ORDER_RULE: &str = "A first-order 31403 (no e tag marked supersedes) that cites the request its case holds is admitted only if the case is open to a decision (open, under_review or reopened), its content is a recognised outcome with the detail that outcome needs, a system: decider does not decide a high or critical case, and its signer is not the case's requester; a repeat of the decision the relay already projected is admitted whatever the state. The relay checks this, and every check its projection makes, before storing the event, and projects the decision before storing it in the same step that finds the case open, so of two first-order decisions on one open case, sequential or concurrent, exactly one is stored and broadcast. Anything else is answered OK false with the reason given here and is not stored, so it never replaces the signer's earlier 31403 on the case (the decision in force). The loser of two concurrent decisions gets blocked: case_already_decided. A decided case's outcome changes only through a supersession, or a fresh decision once an appeal has reopened the case. OK true means the decision is stored and projected.";

/// The first-order decision vectors: what the relay holds for the case, the
/// decision, and the relay's answer under [`FIRST_ORDER_RULE`].
fn first_order_vectors() -> Value {
    let request = action_request();
    let decide = |secret: [u8; 32], at: u64, content: Value| {
        signed(
            secret,
            governance::KIND_ACTION_RESPONSE,
            at,
            vec![tag(&["d", CASE_ID]), tag(&["e", &request.id])],
            canonical_json_string(&content),
        )
    };
    let approve = json!({ "action": "approve", "reasoning": HUMAN_RATIONALE });
    let human = decide(HUMAN_SECRET, NOW + 60, approve.clone());
    let other_admin = decide(
        PEER_SECRET,
        NOW + 120,
        json!({ "action": "reject", "reasoning": HUMAN_RATIONALE }),
    );
    let malformed = decide(HUMAN_SECRET, NOW + 180, json!({ "action": "bless" }));
    let machine = decide(
        HUMAN_SECRET,
        NOW + 240,
        json!({ "action": "approve", "reasoning": HUMAN_RATIONALE, "decided_by": "system:whelk-gate" }),
    );
    let own_case = decide(AGENT_SECRET, NOW + 300, approve.clone());
    let empty_amend = decide(
        HUMAN_SECRET,
        NOW + 360,
        json!({ "action": "amend", "diff": "", "reasoning": HUMAN_RATIONALE }),
    );
    let empty_delegate = decide(
        HUMAN_SECRET,
        NOW + 420,
        json!({ "action": "delegate", "delegate_to": "", "reasoning": HUMAN_RATIONALE }),
    );
    let backwards = decide(HUMAN_SECRET, NOW + 480, approve.clone());
    type Case<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a str,
        Option<(&'a str, &'a str)>,
        bool,
        &'a NostrEvent,
    );
    let cases: Vec<Case<'_>> = vec![
        (
            "decision-on-an-open-case",
            "open",
            Some("high"),
            "manual_submission",
            None,
            false,
            &human,
        ),
        (
            "decision-on-a-case-under-review",
            "under_review",
            None,
            "manual_submission",
            None,
            false,
            &human,
        ),
        (
            "decision-on-a-reopened-case",
            "reopened",
            None,
            "manual_submission",
            None,
            false,
            &human,
        ),
        (
            "repeat-of-the-projected-decision",
            "decided",
            None,
            "manual_submission",
            None,
            true,
            &human,
        ),
        (
            "second-decision-on-a-decided-case",
            "decided",
            None,
            "manual_submission",
            None,
            false,
            &other_admin,
        ),
        (
            "decision-on-a-delegated-case",
            "delegated",
            None,
            "manual_submission",
            None,
            false,
            &other_admin,
        ),
        (
            "decision-on-a-superseded-case",
            "superseded",
            None,
            "manual_submission",
            None,
            false,
            &other_admin,
        ),
        (
            "decision-on-a-closed-case",
            "closed",
            None,
            "manual_submission",
            None,
            false,
            &other_admin,
        ),
        (
            "decision-on-a-case-in-an-unknown-state",
            "approved",
            None,
            "manual_submission",
            None,
            false,
            &human,
        ),
        (
            "unrecognised-outcome",
            "open",
            None,
            "manual_submission",
            None,
            false,
            &malformed,
        ),
        (
            "machine-decider-on-a-high-case",
            "open",
            Some("high"),
            "manual_submission",
            None,
            false,
            &machine,
        ),
        (
            "requester-decides-their-own-case",
            "open",
            None,
            "manual_submission",
            None,
            false,
            &own_case,
        ),
        (
            "amend-without-a-diff",
            "open",
            None,
            "manual_submission",
            None,
            false,
            &empty_amend,
        ),
        (
            "delegate-without-a-delegatee",
            "open",
            None,
            "manual_submission",
            None,
            false,
            &empty_delegate,
        ),
        (
            "share-move-that-is-not-forward",
            "open",
            None,
            "contributor_mesh_share",
            Some(("mesh", "team")),
            false,
            &backwards,
        ),
    ];
    let creator = pubkey_of(AGENT_SECRET);
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(
            |(name, state, tier, category, share, decided_by_this, decision)| {
                let held = governance::DecidableCase {
                    state,
                    created_by: &creator,
                    category,
                    effective_tier: tier,
                    from_share_state: share.map(|s| s.0),
                    to_share_state: share.map(|s| s.1),
                    decided_by_this,
                };
                let refusal = governance::first_order_decision_refusal(decision, &held);
                json!({
                    "name": name,
                    "case": {
                        "state": state,
                        "created_by": creator,
                        "category": category,
                        "effective_tier": tier,
                        "from_share_state": share.map(|s| s.0),
                        "to_share_state": share.map(|s| s.1),
                        "request_id": request.id,
                        "decided_by_this": decided_by_this,
                    },
                    "admitted": refusal.is_none(),
                    "refusal": refusal,
                    "decision": decision,
                })
            },
        )
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [
            true, true, true, true, false, false, false, false, false, false, false, false, false,
            false, false
        ],
        "four admitted decisions, then the negative vectors"
    );
    assert_eq!(
        governance::DECISION_CASE_ALREADY_DECIDED,
        "blocked: case_already_decided"
    );
    json!({ "rule": FIRST_ORDER_RULE, "request": request, "vectors": vectors })
}

/// File name of the expired-proposal vectors in the contract directory.
const EXPIRED_FILE: &str = "expired-proposal-vectors.json";

/// The rule the expired-proposal vectors pin, repeated in the contract README.
const EXPIRED_RULE: &str = "A 31402 with a level tag is a proposal, and the stale_after in its content (RFC 3339 or unix seconds) is when it expires. A governance event on its case is late when its own signed created_at is greater than that instant in unix seconds; one signed in the expiry second itself is in time. No tolerance is added for clock skew: the signer's clock decides. A relay refuses before storage, with \"blocked: proposal_expired\", a late first-order 31403 whatever its outcome, a late superseding 31403 whose outcome is not reject, and a late appeal, whether or not it has closed the case yet. A late supersession that rejects is admitted, so a decision can still be taken back. A repeat of an event the relay already projected is acknowledged, and a case with no stale_after never expires. The checks of the other vector files come first, so a decision on a case the relay has closed is still answered \"blocked: case_already_decided\". A consumer that applies decisions must make the same comparison itself: a relay may hold decisions it took before this rule. The requests list pins which expiry a relay accepts on a new 31402: with a level tag, a stale_after that is not a whole number of unix seconds or an RFC 3339 date and time with an offset, and an expiry given only inside fields or only as staleAfter, are refused with proposal_expiry_unreadable; content that is not a JSON object is refused with proposal_content_unreadable; an expiry in any of those places without a level tag is refused with proposal_level_missing. A proposal without an expiry is admitted and never expires, and this contract sets no upper bound on an expiry.";

/// The expired-proposal vectors: events either side of the expiry, and the
/// relay's answer under [`EXPIRED_RULE`].
fn expired_vectors() -> Value {
    let request = signed(
        AGENT_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW,
        vec![
            tag(&["d", CASE_ID]),
            tag(&["level", "content"]),
            tag(&["context_url", IRI]),
        ],
        canonical_json_string(&json!({ "iri": IRI, "stale_after": "2026-09-22T13:00:00Z" })),
    );
    let expiry =
        ontology_governance::stale_after_from_content(&request.content).expect("a readable expiry");
    assert_eq!(expiry, NOW as i64 + 3_600);
    let at = expiry as u64;
    let approve = json!({ "action": "approve", "reasoning": HUMAN_RATIONALE });
    let reject = json!({ "action": "reject", "reasoning": HUMAN_RATIONALE });
    let respond = |at: u64, marker: Option<&NostrEvent>, content: &Value| {
        let e = match marker {
            Some(target) => tag(&["e", &target.id, "", "supersedes"]),
            None => tag(&["e", &request.id]),
        };
        signed(
            HUMAN_SECRET,
            governance::KIND_ACTION_RESPONSE,
            at,
            vec![tag(&["d", CASE_ID]), e],
            canonical_json_string(content),
        )
    };
    let in_time = respond(at - 60, None, &approve);
    let appeal = |at: u64| {
        signed(
            AGENT_SECRET,
            governance::KIND_ACTION_REQUEST,
            at,
            vec![
                tag(&["d", &format!("{CASE_ID}:appeal-1")]),
                tag(&["case", CASE_ID]),
                tag(&["e", &in_time.id, "", "appeal"]),
            ],
            canonical_json_string(&json!({ "fields": { "grounds": "Misread." } })),
        )
    };
    let cases: Vec<(&str, Option<i64>, NostrEvent)> = vec![
        ("decision-before-expiry", Some(expiry), in_time.clone()),
        (
            "decision-in-the-expiry-second",
            Some(expiry),
            respond(at, None, &approve),
        ),
        (
            "decision-one-second-late",
            Some(expiry),
            respond(at + 1, None, &approve),
        ),
        (
            "rejection-one-second-late",
            Some(expiry),
            respond(at + 1, None, &reject),
        ),
        (
            "decision-on-a-case-with-no-expiry",
            None,
            respond(at + 1, None, &approve),
        ),
        (
            "supersession-that-adopts-after-expiry",
            Some(expiry),
            respond(at + 1, Some(&in_time), &approve),
        ),
        (
            "supersession-that-rejects-after-expiry",
            Some(expiry),
            respond(at + 1, Some(&in_time), &reject),
        ),
        ("appeal-in-the-expiry-second", Some(expiry), appeal(at)),
        ("appeal-after-expiry", Some(expiry), appeal(at + 1)),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, stale_after, event)| {
            let refusal = governance::expired_proposal_refusal(&event, stale_after);
            json!({
                "name": name,
                "stale_after": stale_after,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "event": event,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, false, false, true, false, true, true, false]
    );
    assert_eq!(governance::PROPOSAL_EXPIRED, "blocked: proposal_expired");
    json!({
        "rule": EXPIRED_RULE,
        "request": request,
        "vectors": vectors,
        "requests": expiry_request_vectors(),
    })
}

/// Which declared expiries a relay accepts on a new proposal.
fn expiry_request_vectors() -> Vec<Value> {
    let cases = [
        (
            "rfc3339-with-offset",
            true,
            json!({ "stale_after": "2026-09-22T14:00:00+01:00" }),
        ),
        ("unix-seconds", true, json!({ "stale_after": NOW + 3_600 })),
        (
            "a-century-away",
            true,
            json!({ "stale_after": "2126-09-22T13:00:00Z" }),
        ),
        ("no-expiry", true, json!({})),
        ("no-expiry-and-no-level", false, json!({})),
        (
            "date-without-a-time",
            true,
            json!({ "stale_after": "2026-09-22" }),
        ),
        (
            "fractional-unix-seconds",
            true,
            json!({ "stale_after": 1_790_082_000.5 }),
        ),
        (
            "digits-in-a-string",
            true,
            json!({ "stale_after": "1790082000" }),
        ),
        ("null-expiry", true, json!({ "stale_after": null })),
        (
            "expiry-only-inside-fields",
            true,
            json!({ "fields": { "stale_after": "2026-09-22T13:00:00Z" } }),
        ),
        (
            "expiry-without-an-offset",
            true,
            json!({ "stale_after": "2026-09-22T13:00:00" }),
        ),
        (
            "expiry-only-as-staleafter",
            true,
            json!({ "staleAfter": "2026-09-22T13:00:00Z" }),
        ),
        (
            "expiry-inside-fields-without-a-level",
            false,
            json!({ "fields": { "stale_after": "2026-09-22T13:00:00Z" } }),
        ),
        (
            "content-that-is-not-an-object",
            true,
            json!([{ "stale_after": "2026-09-22T13:00:00Z" }]),
        ),
        (
            "expiry-without-a-level",
            false,
            json!({ "stale_after": "2026-09-22T13:00:00Z" }),
        ),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, level, mut content)| {
            if let Some(fields) = content.as_object_mut() {
                fields.insert("iri".into(), json!(IRI));
            }
            let mut tags = vec![
                tag(&["d", &format!("vault-{}", "0f".repeat(32))]),
                tag(&["context_url", IRI]),
            ];
            if level {
                tags.push(tag(&["level", "content"]));
            }
            let content = canonical_json_string(&content);
            let event = signed(
                AGENT_SECRET,
                governance::KIND_ACTION_REQUEST,
                NOW,
                tags,
                content,
            );
            let refusal = ontology_governance::proposal_expiry_refusal(&event.tags, &event.content);
            json!({
                "name": name,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "event": event,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [[true; 5].as_slice(), [false; 10].as_slice()].concat()
    );
    vectors
}

/// File name of the proposal-decision vectors in the contract directory.
const PROPOSAL_DECISION_FILE: &str = "proposal-decision-vectors.json";

/// The rule the proposal-decision vectors pin, repeated in the contract README.
const PROPOSAL_DECISION_RULE: &str = "Which decision lets a consumer apply an ontology proposal, a 31402 on the ontology-governance panel whose level is content, schema or demotion. approve adopts what was proposed, whatever its level. promote adopts a content or schema proposal, never a demotion. demote adopts a demotion, never a content or schema proposal. promote and demote carry the proposal's iri in the signed content; with another iri they adopt nothing, with none they are no decision at all, and an iri on approve must also be the proposal's. reject, amend, delegate and precedent adopt nothing, and nothing adopts a proposal of any other level or with no level tag. This is the consumer's rule (adopts). A relay refuses before storage, with \"blocked: decision_level_mismatch\", a promote or demote, first-order or superseding, on a case whose request has a level tag that the verb does not adopt; it stores each other decision when the other vector files allow it (refusal is its answer to the decision on the open case, null when it stores it). A relay may hold decisions it took before that, so a consumer applies the rule itself.";

/// Every verb on a proposal of each level, and whether a consumer may apply it
/// under [`PROPOSAL_DECISION_RULE`].
fn proposal_decision_vectors() -> Value {
    // A request with no level tag declares no expiry either: a relay refuses
    // one that does (`expiry_request_vectors`).
    let request = |level: Option<&str>| {
        let mut tags = vec![
            tag(&["d", &format!("vault-{}", "0f".repeat(32))]),
            tag(&["context_url", IRI]),
        ];
        let mut content = json!({ "kind": "amend", "iri": IRI, "page": "Golden Example" });
        if let Some(level) = level {
            tags.push(tag(&["level", level]));
            content["level"] = json!(level);
            content["stale_after"] = json!("2026-10-06T12:00:00Z");
        }
        tags.push(tag(&["panel", PANEL_ID]));
        signed(
            AGENT_SECRET,
            governance::KIND_ACTION_REQUEST,
            NOW,
            tags,
            canonical_json_string(&content),
        )
    };
    let requests = [
        ("content", Some("content")),
        ("schema", Some("schema")),
        ("demotion", Some("demotion")),
        ("retirement", Some("retirement")),
        ("no-level", None),
    ]
    .map(|(name, level)| (name, level, request(level)));
    let other = "urn:ngm:class:another-example";
    let decisions = [
        ("approve", json!({ "action": "approve" })),
        ("promote", json!({ "action": "promote", "iri": IRI })),
        ("demote", json!({ "action": "demote", "iri": IRI })),
        ("reject", json!({ "action": "reject" })),
        ("amend", json!({ "action": "amend", "diff": "- a\n+ b" })),
        (
            "delegate",
            json!({ "action": "delegate", "delegate_to": pubkey_of(MEMBER_SECRET) }),
        ),
        (
            "precedent",
            json!({ "action": "precedent", "scope": "ontology" }),
        ),
        (
            "approve-of-another-subject",
            json!({ "action": "approve", "iri": other }),
        ),
        (
            "promote-of-another-subject",
            json!({ "action": "promote", "iri": other }),
        ),
        (
            "demote-of-another-subject",
            json!({ "action": "demote", "iri": other }),
        ),
        ("promote-without-an-iri", json!({ "action": "promote" })),
        ("demote-without-an-iri", json!({ "action": "demote" })),
    ];
    let mut vectors = Vec::new();
    let mut adopting = Vec::new();
    let mut refused = Vec::new();
    for (request_name, level, request) in &requests {
        for (name, content) in &decisions {
            let mut content = content.clone();
            content["reasoning"] = json!(HUMAN_RATIONALE);
            let decision = signed(
                HUMAN_SECRET,
                governance::KIND_ACTION_RESPONSE,
                NOW + 600,
                vec![
                    tag(&["d", extract_d_tag(&request.tags).unwrap()]),
                    tag(&["e", &request.id]),
                ],
                canonical_json_string(&content),
            );
            let adopts = ontology_governance::decision_adopts_proposal(
                level.unwrap_or_default(),
                IRI,
                &decision.content,
            );
            let case = governance::DecidableCase {
                state: "open",
                created_by: &request.pubkey,
                category: "manual_submission",
                effective_tier: None,
                from_share_state: None,
                to_share_state: None,
                decided_by_this: false,
            };
            let refusal =
                governance::first_order_decision_refusal(&decision, &case).or_else(|| {
                    ontology_governance::decision_level_refusal(&request.tags, &decision.content)
                });
            assert!(
                !adopts || refusal.is_none(),
                "an adopting decision is stored"
            );
            let name = format!("{request_name}-{name}");
            if refusal == Some(ontology_governance::DECISION_LEVEL_MISMATCH) {
                refused.push(name.clone());
            }
            if adopts {
                adopting.push(name.clone());
            }
            vectors.push(json!({
                "name": name,
                "request": request_name,
                "level": level,
                "adopts": adopts,
                "refusal": refusal,
                "decision": decision,
            }));
        }
    }
    assert_eq!(
        adopting,
        [
            "content-approve",
            "content-promote",
            "schema-approve",
            "schema-promote",
            "demotion-approve",
            "demotion-demote",
        ]
    );
    assert_eq!(
        refused,
        [
            "content-demote",
            "content-demote-of-another-subject",
            "schema-demote",
            "schema-demote-of-another-subject",
            "demotion-promote",
            "demotion-promote-of-another-subject",
            "retirement-promote",
            "retirement-demote",
            "retirement-promote-of-another-subject",
            "retirement-demote-of-another-subject",
        ]
    );
    let requests: serde_json::Map<String, Value> = requests
        .into_iter()
        .map(|(name, _, event)| (name.to_string(), json!(event)))
        .collect();
    json!({ "rule": PROPOSAL_DECISION_RULE, "requests": requests, "vectors": vectors })
}

/// File name of the appeal vectors in the contract directory.
const APPEAL_FILE: &str = "appeal-vectors.json";

/// The rule the appeal vectors pin, repeated in the contract README.
const APPEAL_RULE: &str = "An appeal is a 31402 with an e tag marked appeal naming a decision, and a case tag (distinct from its d) naming the case. It is admitted only if the case exists, the appellant is the author of the request the case holds (compared case-insensitively), the decision named exists and belongs to that case, and the case is decided (decided, delegated, promoted, precedent or superseded); a repeat of an appeal the relay already projected is admitted. The relay checks this before storing the appeal and reopens the case in the same step that finds it decided, so of two appeals of one case, sequential or concurrent, exactly one is stored and broadcast; the other gets blocked: case_not_appealable:reopened. Anything else is answered OK false with the reason given here and is not stored. OK true means the appeal is stored and the case reopened.";

/// The appeal vectors: what the relay holds for the case and the cited
/// decision, the appeal, and the relay's answer under [`APPEAL_RULE`].
fn appeal_vectors() -> Value {
    let request = action_request();
    let decision = action_response(&request.id);
    let appeal = |secret: [u8; 32], at: u64, case: &str| {
        signed(
            secret,
            governance::KIND_ACTION_REQUEST,
            at,
            vec![
                tag(&["d", &format!("{CASE_ID}:appeal-1")]),
                tag(&["case", case]),
                tag(&["e", &decision.id, "", "appeal"]),
            ],
            canonical_json_string(
                &json!({ "fields": { "grounds": "The cited source was misread." } }),
            ),
        )
    };
    let by_requester = appeal(AGENT_SECRET, NOW + 900, CASE_ID);
    let by_stranger = appeal(MEMBER_SECRET, NOW + 900, CASE_ID);
    let creator = pubkey_of(AGENT_SECRET);
    type Case<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a NostrEvent);
    let cases: Vec<Case<'_>> = vec![
        (
            "requester-appeals-a-decided-case",
            Some("decided"),
            Some(CASE_ID),
            &by_requester,
        ),
        (
            "requester-appeals-a-superseded-case",
            Some("superseded"),
            Some(CASE_ID),
            &by_requester,
        ),
        (
            "appeal-by-someone-other-than-the-requester",
            Some("decided"),
            Some(CASE_ID),
            &by_stranger,
        ),
        (
            "appeal-of-an-open-case",
            Some("open"),
            Some(CASE_ID),
            &by_requester,
        ),
        (
            "second-appeal-of-a-reopened-case",
            Some("reopened"),
            Some(CASE_ID),
            &by_requester,
        ),
        (
            "appeal-of-a-closed-case",
            Some("closed"),
            Some(CASE_ID),
            &by_requester,
        ),
        (
            "appeal-citing-an-unknown-decision",
            Some("decided"),
            None,
            &by_requester,
        ),
        (
            "appeal-citing-a-decision-on-another-case",
            Some("decided"),
            Some("another-case"),
            &by_requester,
        ),
        (
            "appeal-of-an-unknown-case",
            None,
            Some(CASE_ID),
            &by_requester,
        ),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, state, cited_case, appeal)| {
            let held = state.map(|state| governance::AppealedCase { created_by: &creator, state });
            let refusal = governance::appeal_refusal(appeal, held.as_ref(), cited_case);
            json!({
                "name": name,
                "case": state.map(|state| json!({ "id": CASE_ID, "created_by": creator, "state": state })),
                "cited_decision": cited_case.map(|case_id| json!({
                    "event_id": decision.id,
                    "decision_id": governance::decision_id_for_event(&decision.id),
                    "case_id": case_id,
                })),
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "appeal": appeal,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, false, false, false, false, false, false, false],
        "two admitted appeals, then the negative vectors"
    );
    json!({ "rule": APPEAL_RULE, "decision": decision, "vectors": vectors })
}

/// File name of the governance-evidence vectors in the contract directory.
const EVIDENCE_FILE: &str = "evidence-vectors.json";

/// The rule the evidence vectors pin, repeated in the contract README.
const EVIDENCE_RULE: &str = "A governance event that has taken effect (a 31402 a case holds, a 31403 with a decision row, an admitted appeal) is evidence: a relay keeps it, verifiable, for as long as its effect stands. A kind-5 names its targets in canonical form only: an e value is 64 lower-case hex, and an a value is <kind>:<pubkey>:<d> with the kind in plain decimal digits (no sign, point, exponent, leading zero or whitespace) and the pubkey 64 lower-case hex; d is everything after the second colon. A kind-5 with any other e or a value is refused before storage with \"invalid: deletion_target_malformed\", whoever signs it, because a relay that matches exactly and a client that reads leniently would disagree on what it deletes. An appeal's own d must not be the id of a case the relay holds (an appeal is addressable by kind, appellant and d, and would replace the appellant's request that case holds): refused before storage with \"blocked: appeal_d_names_a_case\". NIP-40 expiry does not delete or hide evidence, and a relay restores a decision in force whose envelope it does not store from the decision row, within one cron interval.";

/// The evidence vectors: kind-5 deletions in canonical and lenient spellings,
/// and appeals whose `d` does or does not name a case, with the relay's answer.
fn evidence_vectors() -> Value {
    use nostr_bbs_core::coordinate::deletion_target_refusal;
    let request = action_request();
    let decision = action_response(&request.id);
    let pk = decision.pubkey.clone();
    // A kind-5 is not a governance kind, so it is signed here rather than
    // through `signed`, which runs the governance validator.
    let kind5 = |tags: Vec<Vec<String>>| {
        let sk = signing_key_from_bytes(&HUMAN_SECRET).expect("valid fixture secret");
        let event = sign_event_deterministic(
            UnsignedEvent {
                pubkey: hex::encode(sk.verifying_key().to_bytes()),
                created_at: NOW + 1_000,
                kind: 5,
                tags,
                content: String::new(),
            },
            &sk,
        )
        .expect("key matches pubkey");
        assert!(verify_event(&event));
        event
    };
    let a = |kind: &str| tag(&["a", &format!("{kind}:{pk}:{CASE_ID}")]);
    type Deletion<'a> = (&'a str, NostrEvent);
    let deletions: Vec<Deletion<'_>> = vec![
        ("by-canonical-id", kind5(vec![tag(&["e", &decision.id])])),
        ("by-canonical-address", kind5(vec![a("31403")])),
        ("kind-with-a-decimal-point", kind5(vec![a("31403.0")])),
        ("kind-in-exponent-form", kind5(vec![a("3.1403e4")])),
        ("kind-with-a-zero-exponent", kind5(vec![a("31403e0")])),
        ("kind-with-trailing-zeros", kind5(vec![a("31403.000")])),
        ("kind-with-a-leading-zero", kind5(vec![a("031403")])),
        ("kind-with-a-plus-sign", kind5(vec![a("+31403")])),
        ("kind-with-whitespace", kind5(vec![a(" 31403")])),
        ("kind-in-hex", kind5(vec![a("0x7aab")])),
        (
            "pubkey-in-upper-case",
            kind5(vec![tag(&[
                "a",
                &format!("31403:{}:{CASE_ID}", pk.to_uppercase()),
            ])]),
        ),
        (
            "id-in-upper-case",
            kind5(vec![tag(&["e", &decision.id.to_uppercase()])]),
        ),
        (
            "id-with-whitespace",
            kind5(vec![tag(&["e", &format!(" {}", decision.id)])]),
        ),
    ];
    let deletion_vectors: Vec<Value> = deletions
        .iter()
        .map(|(name, event)| {
            let refusal = deletion_target_refusal(event);
            json!({
                "name": name,
                "well_formed": refusal.is_none(),
                "refusal": refusal,
                "deletion": event,
            })
        })
        .collect();
    let well_formed: Vec<bool> = deletion_vectors
        .iter()
        .map(|v| v["well_formed"] == true)
        .collect();
    assert_eq!(
        well_formed[..2],
        [true, true],
        "two canonical deletions, then the negative vectors"
    );
    assert!(well_formed[2..].iter().all(|w| !w));

    let appeal = |d: &str| {
        signed(
            AGENT_SECRET,
            governance::KIND_ACTION_REQUEST,
            NOW + 900,
            vec![
                tag(&["d", d]),
                tag(&["case", CASE_ID]),
                tag(&["e", &decision.id, "", "appeal"]),
            ],
            canonical_json_string(
                &json!({ "fields": { "grounds": "The cited source was misread." } }),
            ),
        )
    };
    let other_case = "urn:agentbox:thing:golden:proposal-another";
    let appeal_vectors: Vec<Value> = [
        (
            "appeal-with-its-own-d",
            format!("{CASE_ID}:appeal-1"),
            false,
        ),
        (
            "appeal-whose-d-is-another-case",
            other_case.to_string(),
            true,
        ),
    ]
    .iter()
    .map(|(name, d, d_is_a_case)| {
        let ev = appeal(d);
        let refusal = governance::appeal_d_refusal(&ev, *d_is_a_case);
        json!({
            "name": name,
            "d_names_a_case_the_relay_holds": d_is_a_case,
            "admitted": refusal.is_none(),
            "refusal": refusal,
            "appeal": ev,
        })
    })
    .collect();
    json!({
        "rule": EVIDENCE_RULE,
        "decision": decision,
        "deletions": deletion_vectors,
        "appeals": appeal_vectors,
    })
}

/// File name of the supersession and appeal target vectors.
const TARGET_ID_FILE: &str = "target-id-vectors.json";

/// The rule the target vectors pin, repeated in the contract README.
const TARGET_ID_RULE: &str = "A supersession names the decision it supersedes (its e tag marked supersedes), and an appeal the decision it appeals (its e tag marked appeal), by that decision's full event id: 64 lower-case hex digits. A relay keys its decision rows by a short form (dec- and the first 16 hex digits of the id), which is a display key only, and matches the named id against the full id of the decision it holds. A target in any other spelling (upper case, the 16-character short form, a non-hex character, whitespace) is refused before storage with \"invalid: supersession_target_malformed\" or \"invalid: appeal_target_malformed\", whoever signs it. A canonical id that is not the full id of a decision the relay holds, including one that shares only its first 16 digits with one, names no decision and is refused with \"blocked: supersession_target_missing\" or \"blocked: appeal_target_missing\".";

/// Sign `tags` and `content` as `secret` without the governance validator,
/// which a deliberately malformed vector may not pass.
fn signed_raw(
    secret: [u8; 32],
    kind: u64,
    created_at: u64,
    tags: Vec<Vec<String>>,
    content: String,
) -> NostrEvent {
    let sk = signing_key_from_bytes(&secret).expect("valid fixture secret");
    let event = sign_event_deterministic(
        UnsignedEvent {
            pubkey: hex::encode(sk.verifying_key().to_bytes()),
            created_at,
            kind,
            tags,
            content,
        },
        &sk,
    )
    .expect("key matches pubkey");
    assert!(verify_event(&event));
    event
}

/// Supersessions and appeals naming their target decision in canonical and
/// other spellings, with what the relay holds and its answer.
fn target_id_vectors() -> Value {
    let request = action_request();
    let decision = action_response(&request.id);
    let prefix = &decision.id[..16];
    let spellings: Vec<(&str, String, bool)> = vec![
        ("full-id", decision.id.clone(), true),
        (
            "shares-only-the-first-16-digits",
            format!("{prefix}{}", "f".repeat(48)),
            false,
        ),
        ("upper-case", decision.id.to_uppercase(), false),
        ("short-form", prefix.to_string(), false),
        (
            "non-hex-character",
            format!("{}z", &decision.id[..63]),
            false,
        ),
        (
            "leading-whitespace",
            format!(" {}", &decision.id[1..]),
            false,
        ),
    ];
    let held = governance::SupersededDecision {
        signer: &decision.pubkey,
        case_id: CASE_ID,
        superseded_by: None,
    };
    let supersessions: Vec<Value> = spellings
        .iter()
        .map(|(name, target, holds)| {
            let ev = signed_raw(
                HUMAN_SECRET,
                governance::KIND_ACTION_RESPONSE,
                NOW + 600,
                vec![tag(&["d", CASE_ID]), tag(&["e", target, "", "supersedes"])],
                canonical_json_string(&json!({
                    "action": "reject",
                    "reasoning": "The cited source was withdrawn after the decision was made.",
                })),
            );
            let refusal = governance::supersession_refusal(&ev, holds.then_some(&held), 3, 3);
            json!({
                "name": name,
                "relay_holds_a_decision_with_this_full_id": holds,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "supersession": ev,
            })
        })
        .collect();
    let agent = pubkey_of(AGENT_SECRET);
    let case = governance::AppealedCase {
        created_by: &agent,
        state: "decided",
    };
    let appeals: Vec<Value> = spellings
        .iter()
        .map(|(name, target, holds)| {
            let ev = signed_raw(
                AGENT_SECRET,
                governance::KIND_ACTION_REQUEST,
                NOW + 900,
                vec![
                    tag(&["d", &format!("{CASE_ID}:appeal-1")]),
                    tag(&["case", CASE_ID]),
                    tag(&["e", target, "", "appeal"]),
                ],
                canonical_json_string(
                    &json!({ "fields": { "grounds": "The cited source was misread." } }),
                ),
            );
            let refusal = governance::appeal_refusal(&ev, Some(&case), holds.then_some(CASE_ID));
            json!({
                "name": name,
                "relay_holds_a_decision_with_this_full_id": holds,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "appeal": ev,
            })
        })
        .collect();
    let admitted =
        |vs: &[Value]| -> Vec<bool> { vs.iter().map(|v| v["admitted"] == true).collect() };
    assert_eq!(
        admitted(&supersessions),
        [true, false, false, false, false, false]
    );
    assert_eq!(
        admitted(&appeals),
        [true, false, false, false, false, false]
    );
    json!({
        "rule": TARGET_ID_RULE,
        "decision": decision,
        "supersessions": supersessions,
        "appeals": appeals,
    })
}

/// File name of the removal-attestation vectors.
const REMOVAL_FILE: &str = "removal-vectors.json";

/// The rule the removal vectors pin, repeated in the contract README.
const REMOVAL_RULE: &str = "A moderator may remove the content of a governance decision in force (the forum's report delete). The relay then keeps, in place of the signed 31403, a redacted record: the fields that still bind the link (id, kind, pubkey, created_at, tags, sig) and the SHA-256 of the removed content, plus who removed it, when, by which route, and the moderator's signed attestation. The attestation is a kind-30914 moderation action signed by the moderator who asks, with tags d = remove-content:<event id>, e = the event id, p = its author and action = remove-content, and a created_at within 600 seconds of the relay's clock; the relay refuses a removal of a decision without one (\"invalid: removal_attestation_missing\") or with one that does not verify, is not a removal, is signed by another key, names another event, or is stale, and removes nothing. The decisions API serves such a link with link_status \"removed_by_moderation\" and a removal object {removed_at, removed_by, route, attestation, bound}; signed_event is null. The removed link cannot be verified (its id commits to the content); the attestation can, and says who removed it.";

/// Removal attestations: a valid one and each refusal, for a decision.
fn removal_vectors() -> Value {
    use nostr_bbs_core::moderation_events::{
        build_removal_attestation, removal_attestation_refusal,
    };
    let request = action_request();
    let decision = action_response(&request.id);
    let moderator_secret = [0x44; 32];
    let moderator = pubkey_of(moderator_secret);
    let at = NOW + 2_000;
    let sign = |secret: [u8; 32], unsigned: UnsignedEvent| {
        let sk = signing_key_from_bytes(&secret).expect("valid fixture secret");
        let event = sign_event_deterministic(unsigned, &sk).expect("key matches pubkey");
        assert!(verify_event(&event));
        event
    };
    let attest = |target: &str, created_at: u64| {
        build_removal_attestation(
            &moderator,
            target,
            &decision.pubkey,
            "Unlawful content.",
            created_at,
        )
    };
    let valid = sign(moderator_secret, attest(&decision.id, at));
    let mut tampered = valid.clone();
    tampered.content = "Edited after signing.".into();
    let mut not_a_removal = attest(&decision.id, at);
    not_a_removal.tags.retain(|t| t[0] != "action");
    let mut other_signer = attest(&decision.id, at);
    other_signer.pubkey = pubkey_of(HUMAN_SECRET);
    let cases: Vec<(&str, NostrEvent)> = vec![
        ("signed-by-the-moderator-naming-the-decision", valid.clone()),
        ("content-changed-after-signing", tampered),
        (
            "no-remove-content-action",
            sign(moderator_secret, not_a_removal),
        ),
        ("signed-by-another-key", sign(HUMAN_SECRET, other_signer)),
        (
            "names-another-event",
            sign(moderator_secret, attest(&"f".repeat(64), at)),
        ),
        (
            "signed-an-hour-earlier",
            sign(moderator_secret, attest(&decision.id, at - 3_600)),
        ),
    ];
    let vectors: Vec<Value> = cases
        .iter()
        .map(|(name, att)| {
            let refusal = removal_attestation_refusal(att, &moderator, &decision.id, at);
            json!({
                "name": name,
                "accepted": refusal.is_none(),
                "refusal": refusal,
                "attestation": att,
            })
        })
        .collect();
    let accepted: Vec<bool> = vectors.iter().map(|v| v["accepted"] == true).collect();
    assert_eq!(accepted, [true, false, false, false, false, false]);
    json!({
        "rule": REMOVAL_RULE,
        "decision": decision,
        "moderator": moderator,
        "relay_now": at,
        "missing_attestation_refusal": nostr_bbs_core::moderation_events::REMOVAL_ATTESTATION_MISSING,
        "vectors": vectors,
    })
}

/// File name of the vectors for a removed decision sent again.
const REMOVED_DECISION_FILE: &str = "removed-decision-vectors.json";

/// The rule the removed-decision vectors pin, repeated in the contract README.
const REMOVED_DECISION_RULE: &str = "A moderator's removal of a decision (removal-vectors.json) replaces the relay's kept copy of it with a redacted record carrying a removed object. From then on the relay refuses, before storage and before every other check, any kind-31403 whose id is that decision's id, with \"blocked: decision_removed_by_moderation\", whatever its NIP-09 tombstones hold (a database reset empties them). A record that still holds the full signed event, a removal record of another event, or no record refuses nothing by this rule, and no other kind is refused by it. The removal's route answers HTTP 409 {\"error\": \"nothing_removed\"} and leaves the report pending when it removed nothing, and HTTP 200 with alreadyRemoved: true, changing nothing, when an earlier removal already removed the decision; the first removal's record and attestation stand.";

/// A removed decision sent again: the record the relay keeps for it, and
/// whether the relay refuses the event.
fn removed_decision_vectors() -> Value {
    use nostr_bbs_core::moderation_events::removed_decision_refusal;
    use sha2::{Digest, Sha256};
    let request = action_request();
    let decision = action_response(&request.id);
    let moderator = pubkey_of([0x44; 32]);
    let record = |of: &NostrEvent, id: &str| {
        json!({
            "id": id,
            "pubkey": of.pubkey,
            "created_at": of.created_at,
            "kind": of.kind,
            "tags": of.tags,
            "sig": of.sig,
            "content_sha256": hex::encode(Sha256::digest(of.content.as_bytes())),
            "removed": { "by": moderator, "at": NOW + 2_000, "route": "report-delete" },
        })
    };
    let other_id = "f".repeat(64);
    let cases: Vec<(&str, &NostrEvent, Option<Value>)> = vec![
        (
            "removed-decision-sent-again",
            &decision,
            Some(record(&decision, &decision.id)),
        ),
        (
            "record-keeps-the-full-signed-event",
            &decision,
            Some(serde_json::to_value(&decision).expect("event serialises")),
        ),
        (
            "removal-record-of-another-event",
            &decision,
            Some(record(&decision, &other_id)),
        ),
        ("no-record", &decision, None),
        (
            "a-request-is-never-refused-by-this-rule",
            &request,
            Some(record(&request, &request.id)),
        ),
    ];
    let vectors: Vec<Value> = cases
        .iter()
        .map(|(name, event, kept)| {
            let text = kept.as_ref().map(Value::to_string);
            let refusal = removed_decision_refusal(event, text.as_deref());
            json!({
                "name": name,
                "event": event,
                "kept_record": kept,
                "accepted": refusal.is_none(),
                "refusal": refusal,
            })
        })
        .collect();
    let accepted: Vec<bool> = vectors.iter().map(|v| v["accepted"] == true).collect();
    assert_eq!(accepted, [false, true, true, true, true]);
    json!({
        "rule": REMOVED_DECISION_RULE,
        "refusal": nostr_bbs_core::moderation_events::DECISION_REMOVED_BY_MODERATION,
        "vectors": vectors,
    })
}

/// File name of the per-agent namespace vectors in the contract directory.
const AGENT_NAMESPACE_FILE: &str = "request-agent-namespace-vectors.json";

/// The rule the per-agent namespace vectors pin, repeated in the contract README.
const AGENT_NAMESPACE_RULE: &str = "An admin assigns each registered agent a case-id prefix: non-empty, at most 32 characters of a-z, 0-9, '-', '_', '.' and ':', not overlapping the kanban namespace \"kanban-approval:\" and not overlapping (equal to, a prefix of, or prefixed by) another agent's prefix. A 31402 that is not a kanban approval request and not an appeal opens or re-posts only a case whose d starts with its author's prefix, compared byte for byte. Under the relay's enforce phase (NIP-11 nostr_bbs.case_namespace.mode) a request outside its author's prefix is refused before storage with \"blocked: case_id_outside_agent_namespace\", and a request from an agent with no prefix with \"blocked: agent_case_prefix_unassigned\"; under warn (the default) both are admitted as before and logged. Kanban approval requests keep their own namespace rule (request-namespace-vectors.json) and appeals open no case, so neither is checked. Existing cases keep their creator.";

/// The secret of a second registered agent, with the prefix `jj-`.
const SECOND_AGENT_SECRET: [u8; 32] = [0x66; 32];

/// The per-agent namespace vectors: a request, its author's assigned prefix,
/// and the relay's answer under `enforce` ([`AGENT_NAMESPACE_RULE`]); then the
/// prefix assignment rule.
fn agent_namespace_vectors() -> Value {
    let request = |secret: [u8; 32], d: &str| {
        signed(
            secret,
            governance::KIND_ACTION_REQUEST,
            NOW + 40,
            vec![tag(&["d", d])],
            canonical_json_string(&json!({ "fields": {} })),
        )
    };
    let kanban = signed(
        MEMBER_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW + 40,
        vec![
            tag(&["d", "kanban-approval:golden-0002"]),
            tag(&["k", "30302"]),
            tag(&["card_d", "golden-card"]),
            tag(&["target_col", "done"]),
        ],
        canonical_json_string(&json!({ "fields": { "card_d": "golden-card" } })),
    );
    let decision_id = "0".repeat(64);
    let appeal = signed(
        PEER_SECRET,
        governance::KIND_ACTION_REQUEST,
        NOW + 40,
        vec![
            tag(&["d", "golden-appeal-1"]),
            tag(&["case", "vc-elev-golden-example"]),
            tag(&["e", &decision_id, "", "appeal"]),
        ],
        canonical_json_string(&json!({ "fields": { "grounds": "Misread." } })),
    );
    type Case<'a> = (&'a str, &'a str, Option<&'a str>, NostrEvent);
    let cases: Vec<Case<'_>> = vec![
        (
            "visionclaw-elevation-id",
            "registered-agent",
            Some("vc-"),
            request(AGENT_SECRET, "vc-elev-golden-example"),
        ),
        (
            "visionclaw-decision-elevation-id",
            "registered-agent",
            Some("vc-"),
            request(AGENT_SECRET, "vc-decelev-golden-example"),
        ),
        (
            "visionclaw-re-proposal-id",
            "registered-agent",
            Some("vc-"),
            request(AGENT_SECRET, "vc-elev-golden-example--2"),
        ),
        (
            "member-kanban-request-is-not-checked",
            "member",
            None,
            kanban,
        ),
        ("appeal-is-not-checked", "registered-agent", None, appeal),
        (
            "second-agent-uses-visionclaws-id",
            "registered-agent",
            Some("jj-"),
            request(SECOND_AGENT_SECRET, "vc-elev-golden-example"),
        ),
        (
            "differently-cased-id-is-outside-the-prefix",
            "registered-agent",
            Some("vc-"),
            request(AGENT_SECRET, "VC-elev-golden-example"),
        ),
        (
            "agent-with-no-prefix-assigned",
            "registered-agent",
            None,
            request(PEER_SECRET, "vc-elev-golden-example"),
        ),
    ];
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, author, prefix, request)| {
            let refusal = governance::agent_namespace_refusal(&request, prefix);
            json!({
                "name": name,
                "author": author,
                "author_case_prefix": prefix,
                "admitted": refusal.is_none(),
                "refusal": refusal,
                "request": request,
            })
        })
        .collect();
    let admitted: Vec<bool> = vectors.iter().map(|v| v["admitted"] == true).collect();
    assert_eq!(
        admitted,
        [true, true, true, true, true, false, false, false],
        "five admitted requests, then the negative vectors"
    );

    let prefixes: Vec<(&str, &str, Vec<&str>)> = vec![
        ("visionclaw-prefix", "vc-", vec!["jj-"]),
        ("urn-prefix", "urn:agentbox:", vec!["vc-"]),
        ("empty", "", vec![]),
        ("too-long", "abcdefghijklmnopqrstuvwxyz0123456", vec![]),
        ("upper-case", "VC-", vec![]),
        ("space", "vc -", vec![]),
        ("kanban-namespace", "kanban-approval:", vec![]),
        ("prefix-of-the-kanban-namespace", "kanban", vec![]),
        ("equal-to-another-agents", "vc-", vec!["vc-"]),
        ("prefix-of-another-agents", "vc", vec!["vc-"]),
        ("prefixed-by-another-agents", "vc-elev-", vec!["vc-"]),
    ];
    let prefix_vectors: Vec<Value> = prefixes
        .into_iter()
        .map(|(name, prefix, others)| {
            let refusal = governance::case_prefix_refusal(prefix, &others)
                .err()
                .map(|e| e.to_string());
            json!({
                "name": name,
                "prefix": prefix,
                "other_agents_prefixes": others,
                "assignable": refusal.is_none(),
                "refusal": refusal,
            })
        })
        .collect();
    let assignable: Vec<bool> = prefix_vectors
        .iter()
        .map(|v| v["assignable"] == true)
        .collect();
    assert_eq!(
        assignable,
        [true, true, false, false, false, false, false, false, false, false, false],
        "two assignable prefixes, then the refused ones"
    );
    assert_eq!(
        governance::CASE_ID_OUTSIDE_AGENT_NAMESPACE,
        "blocked: case_id_outside_agent_namespace"
    );
    assert_eq!(
        governance::AGENT_CASE_PREFIX_UNASSIGNED,
        "blocked: agent_case_prefix_unassigned"
    );
    json!({
        "rule": AGENT_NAMESPACE_RULE,
        "vectors": vectors,
        "prefix_assignment": prefix_vectors,
    })
}

const CONTENT_ORDER_FILE: &str = "content-key-order-vectors.json";

/// The rule, repeated in `manifest.json` and in the contract README.
const CONTENT_ORDER_RULE: &str = "Free-form JSON in event content (a request's fields, a state or update body, a decision body) is written compactly with every object's keys sorted recursively by UTF-16 code unit; arrays keep their order; scalars keep serde_json text. The result must not depend on input or build map order.";

fn strings<T, F: Fn(&T) -> String>(items: &[T], f: F) -> Vec<String> {
    items.iter().map(f).collect()
}

fn serde_name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v).expect("serialisable") {
        Value::String(s) => s,
        other => other.to_string(),
    }
}

fn manifest(files: &[(u64, &str, &str)]) -> Value {
    let kinds: Vec<Value> = files
        .iter()
        .map(|(kind, name, publisher)| {
            let (required_tags, optional_tags, content_required, content_optional): (
                Vec<&str>,
                Vec<&str>,
                Vec<&str>,
                Vec<&str>,
            ) = match *kind {
                governance::KIND_PANEL_DEFINITION => (
                    vec!["d"],
                    vec![
                        "tp-verifiability",
                        "tp-reversibility",
                        "tp-stakes",
                        "calibration-sample-rate",
                        "max-pending-hours",
                        "probe-agent",
                    ],
                    vec![
                        "title",
                        "description",
                        "schema",
                        "fields",
                        "actions",
                        "layout",
                    ],
                    vec![
                        "version",
                        "capabilities",
                        "refresh_secs",
                        "task_properties",
                        "calibration_sample_rate",
                        "max_pending_hours",
                        "probe_agent",
                    ],
                ),
                governance::KIND_ACTION_REQUEST => (
                    vec!["d"],
                    vec![
                        "a",
                        "priority",
                        "category",
                        "subject-kind",
                        "subject-id",
                        "title",
                        "risk-tier",
                        "context_url",
                        "tp-verifiability",
                        "tp-reversibility",
                        "tp-stakes",
                        "probe",
                    ],
                    vec!["fields"],
                    vec![
                        "reasoning",
                        "context_url",
                        "risk_tier",
                        "confidence",
                        "task_properties",
                        "probe",
                    ],
                ),
                governance::KIND_ACTION_RESPONSE => (
                    vec!["d", "e"],
                    vec![],
                    vec!["action"],
                    vec![
                        "reasoning",
                        "case_id",
                        "iri",
                        "diff",
                        "delegate_to",
                        "scope",
                    ],
                ),
                governance::KIND_PANEL_STATE | governance::KIND_PANEL_UPDATE => {
                    (vec!["d"], vec![], vec![], vec![])
                }
                _ => (vec!["d"], vec![], vec![], vec![]),
            };
            json!({
                "kind": kind,
                "name": name,
                "publisher": publisher,
                "file": format!("{kind}-{name}.json"),
                "required_tags": required_tags,
                "optional_tags": optional_tags,
                "content_required": content_required,
                "content_optional": content_optional,
            })
        })
        .collect();

    let outcomes = [
        DecisionOutcome::Approve,
        DecisionOutcome::Reject,
        DecisionOutcome::Amend {
            diff: String::new(),
        },
        DecisionOutcome::Delegate {
            delegate_to: String::new(),
        },
        DecisionOutcome::Promote { iri: String::new() },
        DecisionOutcome::Demote { iri: String::new() },
        DecisionOutcome::Precedent {
            scope: String::new(),
        },
    ];
    let decision_actions: Vec<&str> = outcomes.iter().map(|o| o.action_str()).collect();
    let rationale_actions: Vec<&str> = decision_actions
        .iter()
        .copied()
        .filter(|a| outcome_requires_rationale(a))
        .collect();

    json!({
        "contract": "governance",
        "version": governance::CONTRACT_VERSION,
        "revision": governance::CONTRACT_REVISION,
        "kind_range": { "min": *governance::GOVERNANCE_KIND_RANGE.start(), "max": *governance::GOVERNANCE_KIND_RANGE.end() },
        "kinds": kinds,
        "enums": {
            "panel_schemas": strings(&[PanelSchema::ActionInbox, PanelSchema::Dashboard, PanelSchema::ConfigForm, PanelSchema::StatusBoard, PanelSchema::ChatBridge], serde_name),
            "panel_capabilities": strings(&[PanelCapability::BulkAction, PanelCapability::Filter, PanelCapability::Search, PanelCapability::Sort, PanelCapability::Export], serde_name),
            "field_types": strings(&[FieldType::String, FieldType::Int, FieldType::Float, FieldType::Bool, FieldType::Json, FieldType::Enum, FieldType::Timestamp], serde_name),
            "action_styles": strings(&[ActionStyle::Primary, ActionStyle::Secondary, ActionStyle::Destructive], serde_name),
            "layout_hints": strings(&[LayoutHint::InboxTable, LayoutHint::Kanban, LayoutHint::CardGrid, LayoutHint::SplitDetail], serde_name),
            "action_priorities": strings(&[ActionPriority::Critical, ActionPriority::High, ActionPriority::Medium, ActionPriority::Low], serde_name),
            "risk_tiers": ([RiskTier::Low, RiskTier::Medium, RiskTier::High, RiskTier::Critical].map(RiskTier::as_str)),
            "verifiability": ([Verifiability::Inspectable, Verifiability::Partial, Verifiability::Opaque].map(Verifiability::as_str)),
            "reversibility": ([Reversibility::Reversible, Reversibility::Compensable, Reversibility::Irreversible].map(Reversibility::as_str)),
            "stakes": ([Stakes::Bounded, Stakes::Significant, Stakes::Critical].map(Stakes::as_str)),
            "decision_actions": decision_actions,
            "case_categories": strings(&[CaseCategory::ContributorMeshShare, CaseCategory::WorkflowReview, CaseCategory::PolicyException, CaseCategory::TrustAlert, CaseCategory::ManualSubmission, CaseCategory::KnowledgeEnrichment], serde_name),
            "subject_kinds": strings(&[SubjectKind::WorkArtifact, SubjectKind::SkillPackage, SubjectKind::AutomationProposal, SubjectKind::PolicyException, SubjectKind::Opaque], serde_name),
            "receipt_stages": ([
                ReceiptStage::Signed, ReceiptStage::RelayAccepted, ReceiptStage::ProjectionCommitted,
                ReceiptStage::ProjectionFailed, ReceiptStage::ConsumerReceived, ReceiptStage::Applied,
                ReceiptStage::NotApplied, ReceiptStage::AppliedManually, ReceiptStage::EscalatedOnAge,
                ReceiptStage::Expired,
            ].map(ReceiptStage::as_str)),
        },
        "rules": {
            "min_human_rationale_chars": governance::MIN_HUMAN_RATIONALE_CHARS,
            "rationale_required_tiers": ["high", "critical"],
            "rationale_required_actions": rationale_actions,
            "default_calibration_sample_rate": governance::DEFAULT_CALIBRATION_SAMPLE_RATE.to_string().parse::<f64>().unwrap(),
            "default_max_pending_hours": governance::DEFAULT_MAX_PENDING_HOURS,
            "d_tag_required_non_empty": true,
            "content_key_order": CONTENT_ORDER_RULE,
            "content_key_order_vectors": CONTENT_ORDER_FILE,
            "response_binds_request_by": "e tag carrying the 31402 event id; d tag equals the 31402 d tag (the case id)",
        },
        "tag_names": {
            "task_verifiability": governance::TAG_TP_VERIFIABILITY,
            "task_reversibility": governance::TAG_TP_REVERSIBILITY,
            "task_stakes": governance::TAG_TP_STAKES,
            "calibration_sample_rate": governance::TAG_CALIBRATION_SAMPLE_RATE,
            "max_pending_hours": governance::TAG_MAX_PENDING_HOURS,
            "probe_agent": governance::TAG_PROBE_AGENT,
            "probe": governance::TAG_PROBE,
        },
        "fixture_keys": {
            "agent_pubkey": pubkey_of(AGENT_SECRET),
            "human_pubkey": pubkey_of(HUMAN_SECRET),
        },
    })
}

/// Every governance kind with a deterministic example, as `(kind, name, publisher, event)`.
fn examples() -> Vec<(u64, &'static str, &'static str, NostrEvent)> {
    let request = action_request();
    let response = action_response(&request.id);
    // The response must bind to the request exactly as the apply path checks.
    assert_eq!(extract_tag(&response.tags, "e"), Some(request.id.as_str()));
    assert_eq!(extract_d_tag(&response.tags), extract_d_tag(&request.tags));
    vec![
        (
            governance::KIND_PANEL_DEFINITION,
            "panel-definition",
            "agent",
            panel_definition(),
        ),
        (
            governance::KIND_PANEL_STATE,
            "panel-state",
            "agent",
            panel_state(),
        ),
        (
            governance::KIND_ACTION_REQUEST,
            "action-request",
            "agent",
            request,
        ),
        (
            governance::KIND_ACTION_RESPONSE,
            "action-response",
            "human",
            response,
        ),
        (
            governance::KIND_PANEL_UPDATE,
            "panel-update",
            "agent",
            panel_update(),
        ),
        (
            governance::KIND_PANEL_RETIRED,
            "panel-retired",
            "agent",
            panel_retired(),
        ),
    ]
}

#[test]
fn governance_golden_files_match_the_crate() {
    let update = std::env::var("UPDATE_GOVERNANCE_CONTRACT").is_ok_and(|v| v == "1");
    let dir = contract_dir();
    let examples = examples();

    let mut expected: Vec<(String, String)> = examples
        .iter()
        .map(|(kind, name, _, event)| {
            let value = serde_json::to_value(event).expect("event serialises");
            (format!("{kind}-{name}.json"), render(&value))
        })
        .collect();
    let index: Vec<(u64, &str, &str)> = examples.iter().map(|(k, n, p, _)| (*k, *n, *p)).collect();
    expected.push(("manifest.json".into(), render(&manifest(&index))));
    expected.push((CONTENT_ORDER_FILE.into(), render(&content_order_vectors())));
    expected.push((BINDING_FILE.into(), render(&binding_vectors())));
    expected.push((NAMESPACE_FILE.into(), render(&namespace_vectors())));
    expected.push((CASE_HOLDING_FILE.into(), render(&case_holding_vectors())));
    expected.push((SUPERSESSION_FILE.into(), render(&supersession_vectors())));
    expected.push((FIRST_ORDER_FILE.into(), render(&first_order_vectors())));
    expected.push((EXPIRED_FILE.into(), render(&expired_vectors())));
    expected.push((
        PROPOSAL_DECISION_FILE.into(),
        render(&proposal_decision_vectors()),
    ));
    expected.push((APPEAL_FILE.into(), render(&appeal_vectors())));
    expected.push((
        AGENT_NAMESPACE_FILE.into(),
        render(&agent_namespace_vectors()),
    ));
    expected.push((EVIDENCE_FILE.into(), render(&evidence_vectors())));
    expected.push((TARGET_ID_FILE.into(), render(&target_id_vectors())));
    expected.push((REMOVAL_FILE.into(), render(&removal_vectors())));
    expected.push((
        REMOVED_DECISION_FILE.into(),
        render(&removed_decision_vectors()),
    ));

    if update {
        std::fs::create_dir_all(&dir).expect("create contracts dir");
        for (file, text) in &expected {
            std::fs::write(dir.join(file), text).expect("write golden file");
        }
        return;
    }

    let mut stale = Vec::new();
    for (file, text) in &expected {
        match std::fs::read_to_string(dir.join(file)) {
            Ok(on_disk) if on_disk == *text => {}
            Ok(_) => stale.push(format!("{file}: differs from the crate")),
            Err(e) => stale.push(format!("{file}: unreadable ({e})")),
        }
    }
    assert!(
        stale.is_empty(),
        "governance contract golden files are stale; run with UPDATE_GOVERNANCE_CONTRACT=1 to regenerate:\n{}",
        stale.join("\n")
    );
}

#[test]
fn governance_examples_cover_every_kind_exactly_once() {
    let kinds: Vec<u64> = examples().iter().map(|(k, _, _, _)| *k).collect();
    let expected: Vec<u64> = governance::GOVERNANCE_KIND_RANGE.collect();
    assert_eq!(kinds, expected);
}

#[test]
fn governance_response_rationale_is_at_least_the_minimum() {
    assert!(HUMAN_RATIONALE.chars().count() >= governance::MIN_HUMAN_RATIONALE_CHARS);
    assert!(check_rationale(RiskTier::High, "promote", Some("too short")).is_err());
}
