//! An event whose projection needs a table the schema pass has not completed is refused before
//! storage.
//!
//! The relay serves requests while a failing schema pass is retried (and, after
//! `SCHEMA_PASS_MAX_ATTEMPTS`, with whatever schema the database has). Several kinds are stored
//! and then projected into their own tables. Before, a projection that hit a missing table or
//! column failed after the event was stored and acknowledged: a partial write, with the stored
//! event and no projection (review r3, suspected S3). Worse, the pre-storage governance gates
//! read through the same tables and treated an error as "nothing found": with
//! `broker_cases.effective_tier` missing, the FR2.2 rationale check was skipped and the decision
//! stored.
//!
//! So before storing an event of a projected kind, the relay probes each table its projection
//! (and its pre-storage gates) uses, with every column the schema pass gives that table
//! (`SELECT <columns> FROM <table> LIMIT 0`, which fails to prepare when any is missing). A
//! failed probe refuses the event with a retryable `error:` naming the table; nothing is stored.
//! A table that answered is remembered for the isolate's life, since a column the pass added is
//! not removed again, so the steady-state cost is nothing.

use std::cell::Cell;

use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;

use super::NostrRelayDO;

/// A table a projection writes or reads, with every column the schema pass gives it.
#[derive(Debug)]
pub(crate) struct ProjectionTable {
    pub(crate) table: &'static str,
    pub(crate) columns: &'static [&'static str],
}

pub(crate) const BROKER_CASES: ProjectionTable = ProjectionTable {
    table: "broker_cases",
    columns: &[
        "id",
        "category",
        "subject_kind",
        "subject_id",
        "title",
        "summary",
        "state",
        "priority",
        "from_share_state",
        "to_share_state",
        "created_by",
        "assigned_to",
        "nostr_event_id",
        "created_at",
        "updated_at",
        "declared_tier",
        "effective_tier",
        "tp_verifiability",
        "tp_reversibility",
        "tp_stakes",
        "calibration_sample",
        "probe_digest",
        "max_pending_hours",
        "stale_after",
    ],
};

/// `broker_decisions` as the 31402 paths read it (an appeal's cited decision):
/// every column but `signed_event`, which only the 31403 projections write
/// (review r13, R13-9).
pub(crate) const BROKER_DECISIONS_READ: ProjectionTable = ProjectionTable {
    table: "broker_decisions",
    columns: &[
        "decision_id",
        "case_id",
        "outcome",
        "outcome_detail",
        "broker_pubkey",
        "reasoning",
        "prior_decision_id",
        "superseded_by",
        "decided_at",
    ],
};

pub(crate) const BROKER_DECISIONS: ProjectionTable = ProjectionTable {
    table: "broker_decisions",
    columns: &[
        "decision_id",
        "case_id",
        "outcome",
        "outcome_detail",
        "broker_pubkey",
        "reasoning",
        "prior_decision_id",
        "superseded_by",
        "decided_at",
        "signed_event",
    ],
};

pub(crate) const GOVERNANCE_RECEIPTS: ProjectionTable = ProjectionTable {
    table: "governance_receipts",
    columns: &[
        "event_id",
        "kind",
        "case_id",
        "request_event_id",
        "signer_pubkey",
        "decision_outcome",
        "target_operation",
        "supersedes_event_id",
        "stage",
        "stage_error",
        "decision_id",
        "signed_at",
        "accepted_at",
        "projected_at",
        "replays",
        "applied_at",
        "applied_by",
        "acknowledgement",
    ],
};

pub(crate) const CASE_DELEGATIONS: ProjectionTable = ProjectionTable {
    table: "case_delegations",
    columns: &[
        "case_id",
        "delegate_pubkey",
        "delegated_by",
        "decision_id",
        "delegated_at",
    ],
};

pub(crate) const BROKER_ROLES: ProjectionTable = ProjectionTable {
    table: "broker_roles",
    columns: &["pubkey", "role", "granted_by", "granted_at"],
};

/// The agent registry as every governance path reads it: the kind-31402
/// registry gate before storage, and the bound escalation panel
/// (`panel_address`) when a request is projected. Not `case_prefix`: the
/// namespace gate reads it, and under `GOVERNANCE_CASE_NAMESPACE=warn` (the
/// default) that gate only logs, so a failed `case_prefix` column must not
/// refuse every 31402 and 31403 (review r13, R13-9).
pub(crate) const AGENT_REGISTRY: ProjectionTable = ProjectionTable {
    table: "agent_registry",
    columns: &[
        "pubkey",
        "name",
        "description",
        "registered_by",
        "registered_at",
        "rate_limit_per_min",
        "active",
        "panel_address",
    ],
};

/// [`AGENT_REGISTRY`] with `case_prefix`, which a 31402 needs under
/// `GOVERNANCE_CASE_NAMESPACE=enforce`, where the namespace gate refuses.
pub(crate) const AGENT_REGISTRY_ENFORCE: ProjectionTable = ProjectionTable {
    table: "agent_registry",
    columns: &[
        "pubkey",
        "name",
        "description",
        "registered_by",
        "registered_at",
        "rate_limit_per_min",
        "active",
        "panel_address",
        "case_prefix",
    ],
};

pub(crate) const REPORTS: ProjectionTable = ProjectionTable {
    table: "reports",
    columns: &[
        "id",
        "report_event_id",
        "reporter_pubkey",
        "reporter_trust_level",
        "reported_event_id",
        "reported_pubkey",
        "reason",
        "reason_text",
        "status",
        "resolved_by",
        "resolution",
        "created_at",
        "resolved_at",
    ],
};

pub(crate) const MODERATION_ACTIONS: ProjectionTable = ProjectionTable {
    table: "moderation_actions",
    columns: &[
        "id",
        "action",
        "target_pubkey",
        "performed_by",
        "reason",
        "expires_at",
        "event_id",
        "created_at",
    ],
};

pub(crate) const PROFILES: ProjectionTable = ProjectionTable {
    table: "profiles",
    columns: &[
        "pubkey",
        "name",
        "display_name",
        "picture",
        "banner",
        "about",
        "nip05",
        "lud16",
        "last_kind0_at",
        "raw_event",
    ],
};

pub(crate) const CHANNEL_CREATORS: ProjectionTable = ProjectionTable {
    table: "channel_creators",
    columns: &["channel_id", "pubkey", "created_at"],
};

/// Every probed table, in the order of the per-isolate confirmation bits. A
/// table probed with two column sets appears once per set.
pub(crate) const ALL: [&ProjectionTable; 12] = [
    &BROKER_CASES,
    &BROKER_DECISIONS,
    &BROKER_DECISIONS_READ,
    &AGENT_REGISTRY_ENFORCE,
    &GOVERNANCE_RECEIPTS,
    &CASE_DELEGATIONS,
    &BROKER_ROLES,
    &AGENT_REGISTRY,
    &REPORTS,
    &MODERATION_ACTIONS,
    &PROFILES,
    &CHANNEL_CREATORS,
];

/// A 31402 (request or appeal): the case upsert and read-back, appeals (which read the cited
/// decision), the registry and panel-binding reads of `agent_registry`. Under `warn`.
const GOVERNANCE_REQUEST: &[&ProjectionTable] = &[
    &BROKER_CASES,
    &BROKER_DECISIONS_READ,
    &GOVERNANCE_RECEIPTS,
    &CASE_DELEGATIONS,
    &BROKER_ROLES,
    &AGENT_REGISTRY,
];

/// [`GOVERNANCE_REQUEST`] under `enforce`, where the namespace gate reads `case_prefix`.
const GOVERNANCE_REQUEST_ENFORCE: &[&ProjectionTable] = &[
    &BROKER_CASES,
    &BROKER_DECISIONS_READ,
    &GOVERNANCE_RECEIPTS,
    &CASE_DELEGATIONS,
    &BROKER_ROLES,
    &AGENT_REGISTRY_ENFORCE,
];

/// A 31403: the admission gates (reviewer role, delegation, request binding, rationale tier),
/// and the decision and supersession projections, which write `signed_event`.
const GOVERNANCE_RESPONSE: &[&ProjectionTable] = &[
    &BROKER_CASES,
    &BROKER_DECISIONS,
    &GOVERNANCE_RECEIPTS,
    &CASE_DELEGATIONS,
    &BROKER_ROLES,
    &AGENT_REGISTRY,
];

/// The tables an event of `kind` is projected into after storage (or read through before it),
/// under the default `GOVERNANCE_CASE_NAMESPACE=warn`. Kinds not listed have no projection
/// beyond the `events` row itself, whose own columns are checked by the insert.
#[cfg(test)]
pub(crate) fn projection_tables(kind: u64) -> &'static [&'static ProjectionTable] {
    projection_tables_for(kind, false)
}

/// [`projection_tables`] for the namespace mode: `enforce` also needs `case_prefix` for a
/// 31402. Which column each mode needs (review r13, R13-9): `case_prefix` only under
/// `enforce`, and only for a 31402; `signed_event` only for a 31403, in every mode (the
/// projection writes it, and the decision row is the durable record of the signed event).
pub(crate) fn projection_tables_for(
    kind: u64,
    namespace_enforced: bool,
) -> &'static [&'static ProjectionTable] {
    use nostr_bbs_core::{KIND_BAN, KIND_MUTE, KIND_REPORT_NIP56, KIND_UNBAN, KIND_UNMUTE};
    match kind {
        governance::KIND_ACTION_REQUEST if namespace_enforced => GOVERNANCE_REQUEST_ENFORCE,
        governance::KIND_ACTION_REQUEST => GOVERNANCE_REQUEST,
        governance::KIND_ACTION_RESPONSE => GOVERNANCE_RESPONSE,
        KIND_REPORT_NIP56 => &[&REPORTS],
        KIND_BAN | KIND_MUTE | KIND_UNBAN | KIND_UNMUTE => &[&MODERATION_ACTIONS],
        0 => &[&PROFILES],
        40 => &[&CHANNEL_CREATORS],
        _ => &[],
    }
}

/// `SELECT <every column> FROM <table> LIMIT 0`: prepares only when all exist.
pub(crate) fn probe_sql(t: &ProjectionTable) -> String {
    format!("SELECT {} FROM {} LIMIT 0", t.columns.join(", "), t.table)
}

/// The refusal for an event whose projection table `table` is incomplete.
pub(crate) fn schema_incomplete(table: &str) -> String {
    format!("error: relay schema incomplete ({table}); retry later")
}

thread_local! {
    /// Tables confirmed complete in this isolate, one bit per entry of [`ALL`].
    static CONFIRMED: Cell<u16> = const { Cell::new(0) };
}

fn bit(t: &ProjectionTable) -> u16 {
    let i = ALL
        .iter()
        .position(|a| std::ptr::eq(*a, t))
        .expect("every probed table is in ALL");
    1 << i
}

pub(crate) fn is_confirmed(t: &ProjectionTable) -> bool {
    CONFIRMED.with(|c| c.get() & bit(t) != 0)
}

pub(crate) fn confirm(t: &ProjectionTable) {
    CONFIRMED.with(|c| c.set(c.get() | bit(t)));
}

impl NostrRelayDO {
    /// `Some(reason)` when an event of `kind` must be refused before storage because a table its
    /// projection needs is missing or incomplete (or the database did not answer the probe).
    pub(crate) async fn projection_schema_refusal(&self, kind: u64) -> Option<String> {
        let enforced = kind == governance::KIND_ACTION_REQUEST
            && self.case_namespace_mode() == super::case_namespace::CaseNamespaceMode::Enforce;
        let tables = projection_tables_for(kind, enforced);
        if tables.iter().all(|t| is_confirmed(t)) {
            return None;
        }
        let Ok(db) = self.env.d1("DB") else {
            return Some(schema_incomplete("database unavailable"));
        };
        for t in tables.iter().filter(|t| !is_confirmed(t)) {
            let answered = match db.prepare(probe_sql(t)).bind(&[] as &[JsValue]) {
                Ok(stmt) => stmt.all().await.is_ok(),
                Err(_) => false,
            };
            if !answered {
                worker::console_error!(
                    "projection schema: {} is missing or incomplete; refusing kind {kind} before storage",
                    t.table
                );
                return Some(schema_incomplete(t.table));
            }
            confirm(t);
        }
        None
    }
}
