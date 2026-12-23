//! ADR-2024: the operator-bound escalation panel, exercised through its pure
//! seams and, for the schema, against SQLite with the migrations' own DDL.

use super::nip_handlers::plan_request_boundary;
use super::panel_binding::*;
use nostr_bbs_core::governance::{self, parse_panel_address, RiskTier};
use rusqlite::Connection;

const KEY: &[u8] = b"relay-selection-secret";
const AGENT: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const OPERATOR: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

fn tag(name: &str, value: &str) -> Vec<String> {
    vec![name.to_string(), value.to_string()]
}

fn panel(d: &str, v: &str, r: &str, s: &str) -> Vec<Vec<String>> {
    vec![
        tag("d", d),
        tag(governance::TAG_TP_VERIFIABILITY, v),
        tag(governance::TAG_TP_REVERSIBILITY, r),
        tag(governance::TAG_TP_STAKES, s),
    ]
}

// ── The three tests ADR-2024 names for the relay and core ─────────────────

/// ADR-2024 Decision 2: the request's `a` tag no longer chooses the panel.
/// Under the legacy rule the agent cites its own looser panel and keeps `low`;
/// under the bound rule the operator's binding governs whatever the request cites.
#[test]
fn request_a_tag_cannot_select_a_looser_panel_than_the_binding() {
    let loose = panel("loose", "inspectable", "reversible", "bounded");
    let binding = panel("strict", "inspectable", "irreversible", "bounded");
    let request = vec![
        tag("d", "case-1"),
        tag("a", &format!("31400:{AGENT}:loose")),
        tag("risk-tier", "low"),
    ];

    // What resolve_panel_tags hands the legacy planner: the cited panel.
    let legacy = plan_request_boundary(
        "case-1",
        AGENT,
        &request,
        "{}",
        Some(&loose),
        RiskTier::Medium,
        KEY,
    );
    assert_eq!(legacy.effective, RiskTier::Low, "the escape, pinned");

    let bound = plan_bound_request_boundary(
        "case-1",
        AGENT,
        &request,
        "{}",
        Some(&binding),
        RiskTier::Medium,
        KEY,
    );
    assert_eq!(bound.effective, RiskTier::High);

    // The `a` tag plays no part in the bound answer.
    let without_a: Vec<Vec<String>> = request
        .iter()
        .filter(|t| t.first().map(String::as_str) != Some("a"))
        .cloned()
        .collect();
    assert_eq!(
        plan_bound_request_boundary(
            "case-1",
            AGENT,
            &without_a,
            "{}",
            Some(&binding),
            RiskTier::Medium,
            KEY,
        ),
        bound
    );
}

/// ADR-2024 Decision 3 at the relay: an agent with no binding that declares
/// `low` folds up to the advertised default instead of escaping review.
#[test]
fn unbound_agent_cannot_tier_below_advertised_default() {
    let request = vec![tag("d", "case-2"), tag("risk-tier", "low")];
    for default in [RiskTier::Low, RiskTier::Medium, RiskTier::High] {
        let legacy = plan_request_boundary("case-2", AGENT, &request, "{}", None, default, KEY);
        assert_eq!(legacy.effective, RiskTier::Low);
        let bound =
            plan_bound_request_boundary("case-2", AGENT, &request, "{}", None, default, KEY);
        assert_eq!(bound.effective, default);
        assert_eq!(bound.declared, Some(RiskTier::Low), "still telemetry");
    }
}

// ── Rollout mode ───────────────────────────────────────────────────────────

#[test]
fn mode_is_warn_unless_enforce_is_spelt_out() {
    for raw in [
        None,
        Some(""),
        Some("warn"),
        Some(" WARN "),
        Some("enforced"),
        Some("on"),
    ] {
        assert_eq!(
            panel_binding_mode_var(raw),
            PanelBindingMode::Warn,
            "{raw:?}"
        );
    }
    for raw in [Some("enforce"), Some(" Enforce ")] {
        assert_eq!(
            panel_binding_mode_var(raw),
            PanelBindingMode::Enforce,
            "{raw:?}"
        );
    }
    assert!(panel_binding_mode_is_known(None));
    assert!(panel_binding_mode_is_known(Some("warn")));
    assert!(panel_binding_mode_is_known(Some("enforce")));
    assert!(!panel_binding_mode_is_known(Some("enforced")));
}

/// `warn` refuses and changes nothing: it stores the legacy answer and only
/// reports that the bound answer would differ.
#[test]
fn warn_stores_the_legacy_boundary_and_reports_divergence() {
    let request = vec![tag("d", "case-3"), tag("risk-tier", "low")];
    let legacy =
        plan_request_boundary("case-3", AGENT, &request, "{}", None, RiskTier::Medium, KEY);
    let bound =
        plan_bound_request_boundary("case-3", AGENT, &request, "{}", None, RiskTier::Medium, KEY);

    let warn = choose_boundary(PanelBindingMode::Warn, legacy.clone(), bound.clone());
    assert_eq!(warn.stored, legacy);
    assert_eq!(
        warn.divergence,
        Some(Divergence {
            legacy: RiskTier::Low,
            bound: RiskTier::Medium
        })
    );

    let enforce = choose_boundary(PanelBindingMode::Enforce, legacy.clone(), bound.clone());
    assert_eq!(enforce.stored, bound);
    assert_eq!(enforce.divergence, warn.divergence);

    let same = choose_boundary(PanelBindingMode::Warn, bound.clone(), bound.clone());
    assert_eq!(same.divergence, None);
}

// ── Binding address ────────────────────────────────────────────────────────

#[test]
fn panel_address_parses_only_a_31400_address_with_a_hex_author() {
    let ok = parse_panel_address(&format!("31400:{OPERATOR}:dream-machine")).unwrap();
    assert_eq!(ok.pubkey, OPERATOR);
    assert_eq!(ok.d, "dream-machine");
    // Upper-case hex is the same key.
    let upper = parse_panel_address(&format!("31400:{}:p", OPERATOR.to_uppercase())).unwrap();
    assert_eq!(upper.pubkey, OPERATOR);
    // `d` may itself contain colons (NIP-33 only splits the first two).
    assert_eq!(
        parse_panel_address(&format!("31400:{OPERATOR}:a:b"))
            .unwrap()
            .d,
        "a:b"
    );
    for bad in [
        format!("31402:{OPERATOR}:p"),
        format!("31400:{OPERATOR}:"),
        "31400:abcd:p".to_string(),
        format!("31400:{}:p", "zz".repeat(32)),
        "garbage".to_string(),
        String::new(),
    ] {
        assert_eq!(parse_panel_address(&bad), None, "{bad:?}");
    }
}

/// Decision 1: a panel is never authored by the agent it governs. A row that
/// says otherwise (written past the auth worker) is treated as no binding.
#[test]
fn self_authored_binding_is_not_a_binding() {
    let own = parse_panel_address(&format!("31400:{AGENT}:mine")).unwrap();
    assert!(!own.may_govern(AGENT));
    assert!(!own.may_govern(&AGENT.to_uppercase()));
    let operator = parse_panel_address(&format!("31400:{OPERATOR}:p")).unwrap();
    assert!(operator.may_govern(AGENT));
}

// ── Schema ─────────────────────────────────────────────────────────────────

const MIGRATION_0002: &str = include_str!("../../migrations/0002_governance.sql");
const MIGRATION_0019: &str = include_str!("../../migrations/0019_agent_panel_binding.sql");

#[test]
fn migration_0019_carries_the_workers_alter_statement() {
    assert!(
        MIGRATION_0019.contains(&format!("{AGENT_PANEL_ADDRESS_ALTER_SQL};")),
        "migration 0019 and AGENT_PANEL_ADDRESS_ALTER_SQL have drifted"
    );
}

#[test]
fn binding_lookup_runs_against_the_migrated_schema() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(MIGRATION_0002).unwrap();
    conn.execute_batch(MIGRATION_0019).unwrap();
    conn.execute(
        "INSERT INTO agent_registry (pubkey, name, registered_by, registered_at, active, panel_address) \
         VALUES (?1, 'jj', ?2, 1, 1, ?3)",
        rusqlite::params![AGENT, OPERATOR, format!("31400:{OPERATOR}:p")],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO agent_registry (pubkey, name, registered_by, registered_at, active, panel_address) \
         VALUES (?1, 'gone', ?2, 1, 0, ?3)",
        rusqlite::params![OPERATOR, OPERATOR, format!("31400:{AGENT}:p")],
    )
    .unwrap();
    let lookup = |pk: &str| -> Option<String> {
        conn.query_row(SELECT_AGENT_PANEL_ADDRESS_SQL, [pk], |r| r.get(0))
            .ok()
            .flatten()
    };
    assert_eq!(
        lookup(&AGENT.to_uppercase()),
        Some(format!("31400:{OPERATOR}:p"))
    );
    assert_eq!(lookup(OPERATOR), None, "an inactive agent has no binding");
    assert_eq!(lookup("cc".repeat(32).as_str()), None);
}

/// The ALTER is how `ensure_schema` brings an existing database up to date;
/// it must fail harmlessly the second time (duplicate column), as the other
/// ALTERs there do, and leave existing rows unbound.
#[test]
fn alter_is_additive_and_leaves_existing_agents_unbound() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(MIGRATION_0002).unwrap();
    conn.execute(
        "INSERT INTO agent_registry (pubkey, name, registered_by, registered_at) VALUES (?1, 'a', ?2, 1)",
        rusqlite::params![AGENT, OPERATOR],
    )
    .unwrap();
    conn.execute(AGENT_PANEL_ADDRESS_ALTER_SQL, []).unwrap();
    assert!(conn.execute(AGENT_PANEL_ADDRESS_ALTER_SQL, []).is_err());
    let bound: Option<String> = conn
        .query_row(SELECT_AGENT_PANEL_ADDRESS_SQL, [AGENT], |r| r.get(0))
        .unwrap();
    assert_eq!(bound, None);
}
