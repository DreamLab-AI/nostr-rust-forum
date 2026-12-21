//! A per-agent case-id namespace (ADR-2024 option 2, note of 2026-12-21).
//!
//! A case belongs to the first kind-31402 that opens it, and any active
//! registered agent may publish a 31402, so one agent could open a case id
//! another agent will need (VisionClaw's `vc-elev-<slug>` ids follow public
//! labels). The case-holding refusal (`case_holding`) made such a squat visible
//! to the publisher that loses; this module closes it. An admin assigns each
//! registered agent a unique case-id prefix (`agent_registry.case_prefix`,
//! migration `0020`, assigned through the auth worker's
//! `POST /api/governance/agents/case-prefix`), and a non-kanban 31402 is
//! admitted only if its `d` starts with its author's prefix
//! ([`governance::agent_namespace_refusal`]). Kanban requests keep their own
//! namespace rule, and appeals are not checked (they open no case).
//!
//! Rollout is by the relay var `GOVERNANCE_CASE_NAMESPACE`, in the pattern of
//! `GOVERNANCE_PANEL_BINDING`:
//!
//! - `warn` (the default, also for an unset or unrecognised value): a request
//!   outside its author's prefix, or from an agent with no prefix, is admitted
//!   exactly as before and a warning is logged
//!   (`case namespace (warn): would refuse ...`). The cases such requests open
//!   are counted and listed by `GET /api/admin/governance/unregistered-cases`
//!   (`namespace`), from the stored rows, so the count survives isolates.
//! - `enforce`: the request is refused before storage with
//!   `blocked: case_id_outside_agent_namespace` or
//!   `blocked: agent_case_prefix_unassigned`.
//!
//! The relay publishes the mode it runs in NIP-11
//! (`nostr_bbs.case_namespace`, [`crate::nip11::case_namespace_block`]).
//! Existing cases are never rewritten: a case opened before enforcement keeps
//! its creator.

use std::sync::atomic::{AtomicBool, Ordering};

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;
use worker::*;

use super::NostrRelayDO;

/// Name of the relay var that selects the rollout mode.
pub(crate) const GOVERNANCE_CASE_NAMESPACE_VAR: &str = "GOVERNANCE_CASE_NAMESPACE";

/// Adds the prefix column. `ensure_schema` runs it on every pass and accepts
/// the duplicate-column outcome, as for its other `ADD COLUMN`s. Held identical
/// to `migrations/0020_agent_case_prefix.sql` by a test.
pub(crate) const AGENT_CASE_PREFIX_ALTER_SQL: &str =
    "ALTER TABLE agent_registry ADD COLUMN case_prefix TEXT";

/// The case-id prefix of an active agent. The registry is written in
/// lower-case hex; the lookup normalises as `is_registered_agent` does.
/// Binds `?1` pubkey.
pub(crate) const SELECT_AGENT_CASE_PREFIX_SQL: &str =
    "SELECT case_prefix FROM agent_registry WHERE lower(pubkey) = lower(?1) AND active = 1 LIMIT 1";

/// The reason sent under `enforce` when the prefix could not be read (nothing
/// is stored; retryable).
pub(crate) const PREFIX_LOOKUP_FAILED: &str =
    "error: could not look up the agent's case prefix; retry";

static MODE_LOGGED: AtomicBool = AtomicBool::new(false);

/// The rollout phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaseNamespaceMode {
    /// Admit, log and count a request outside its author's namespace.
    Warn,
    /// Refuse it before storage.
    Enforce,
}

impl CaseNamespaceMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            CaseNamespaceMode::Warn => "warn",
            CaseNamespaceMode::Enforce => "enforce",
        }
    }
}

/// Parse `GOVERNANCE_CASE_NAMESPACE`, trimmed and case-insensitive: `enforce`
/// enforces; `warn`, unset, empty and anything unrecognised are `warn`.
pub(crate) fn case_namespace_mode_var(raw: Option<&str>) -> CaseNamespaceMode {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("enforce") => CaseNamespaceMode::Enforce,
        _ => CaseNamespaceMode::Warn,
    }
}

/// Whether the var is unset or one of the two documented values.
pub(crate) fn case_namespace_mode_is_known(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("warn") | Some("enforce")
    )
}

/// What the prefix lookup answered for the request's author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrefixLookup {
    /// The author's active registry row, with its prefix (`None`: unassigned).
    Row(Option<String>),
    /// The database did not answer.
    Unanswered,
}

/// What the handler does with one 31402.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NamespaceDecision {
    /// Inside the namespace, or not a request the rule applies to.
    Admit,
    /// `warn`: admitted as before; log the reason.
    AdmitWithWarning(&'static str),
    /// `enforce`: refused before storage with this reason.
    Refuse(&'static str),
}

/// The decision for `event` under `mode`, given its author's prefix.
pub(crate) fn decide(
    mode: CaseNamespaceMode,
    event: &NostrEvent,
    lookup: &PrefixLookup,
) -> NamespaceDecision {
    if !governance::agent_namespace_applies(event) {
        return NamespaceDecision::Admit;
    }
    let reason = match lookup {
        PrefixLookup::Row(prefix) => {
            match governance::agent_namespace_refusal(event, prefix.as_deref()) {
                Some(reason) => reason,
                None => return NamespaceDecision::Admit,
            }
        }
        PrefixLookup::Unanswered => PREFIX_LOOKUP_FAILED,
    };
    match mode {
        CaseNamespaceMode::Warn => NamespaceDecision::AdmitWithWarning(reason),
        CaseNamespaceMode::Enforce => NamespaceDecision::Refuse(reason),
    }
}

impl NostrRelayDO {
    /// The rollout mode from `GOVERNANCE_CASE_NAMESPACE`. The first call in an
    /// isolate logs it, and an unrecognised value loudly.
    pub(crate) fn case_namespace_mode(&self) -> CaseNamespaceMode {
        let raw = self
            .env
            .var(GOVERNANCE_CASE_NAMESPACE_VAR)
            .ok()
            .map(|v| v.to_string());
        let mode = case_namespace_mode_var(raw.as_deref());
        if !MODE_LOGGED.swap(true, Ordering::Relaxed) {
            if case_namespace_mode_is_known(raw.as_deref()) {
                console_log!("governance case namespace: mode {}", mode.as_str());
            } else {
                console_warn!("{GOVERNANCE_CASE_NAMESPACE_VAR}={raw:?} unrecognised; using warn");
            }
        }
        mode
    }

    /// The case-id prefix of `pubkey`'s active registry row.
    pub(crate) async fn agent_case_prefix(&self, pubkey: &str) -> PrefixLookup {
        #[derive(serde::Deserialize)]
        struct Row {
            case_prefix: Option<String>,
        }
        let Ok(db) = self.env.d1("DB") else {
            return PrefixLookup::Unanswered;
        };
        let Ok(stmt) = db
            .prepare(SELECT_AGENT_CASE_PREFIX_SQL)
            .bind(&[JsValue::from_str(pubkey)])
        else {
            return PrefixLookup::Unanswered;
        };
        match stmt.first::<Row>(None).await {
            Ok(Some(row)) => PrefixLookup::Row(row.case_prefix),
            // The registry gate admitted the author a moment ago; a row that
            // has gone since reads as unassigned.
            Ok(None) => PrefixLookup::Row(None),
            Err(e) => {
                console_error!("case namespace: prefix lookup failed: {e}");
                PrefixLookup::Unanswered
            }
        }
    }

    /// The per-agent namespace gate for one event: `Some(reason)` refuses it
    /// before storage (only under `enforce`). Under `warn` a request outside
    /// its author's namespace is admitted and logged.
    pub(crate) async fn case_namespace_refusal(&self, event: &NostrEvent) -> Option<&'static str> {
        if !governance::agent_namespace_applies(event) {
            return None;
        }
        let mode = self.case_namespace_mode();
        let lookup = self.agent_case_prefix(&event.pubkey).await;
        match decide(mode, event, &lookup) {
            NamespaceDecision::Admit => None,
            NamespaceDecision::AdmitWithWarning(reason) => {
                console_warn!(
                    "case namespace (warn): would refuse {} by {} for case {:?} ({}): {reason}",
                    event.id,
                    event.pubkey,
                    governance::request_case_id(event),
                    match &lookup {
                        PrefixLookup::Row(Some(p)) => format!("prefix {p:?}"),
                        PrefixLookup::Row(None) => "no prefix".to_string(),
                        PrefixLookup::Unanswered => "lookup failed".to_string(),
                    }
                );
                None
            }
            NamespaceDecision::Refuse(reason) => Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    //! The namespace gate against SQLite, in the handler's order: the gate,
    //! then the case-holding gate, storage, the case upsert and the read-back
    //! (`case_holding`). The registry is built by the schema pass's own
    //! statements.
    use super::*;
    use crate::relay_do::case_holding::{
        request_ingest_refusal, request_projection_refusal, CaseHolder, HeldRow, CASE_HOLDER_SQL,
        WITHDRAW_REQUEST_SQL,
    };
    use crate::relay_do::nip_handlers::CASE_UPSERT_SQL;
    use crate::relay_do::receipts::test_support::governance_db;
    use crate::relay_do::storage::{ADDRESSABLE_INSERT_SQL, REQUEST_PRUNE_SQL};
    use nostr_bbs_core::event::{sign_event_deterministic, UnsignedEvent};
    use nostr_bbs_core::keys::signing_key_from_bytes;
    use rusqlite::{params, Connection, OptionalExtension};

    const VISIONCLAW: [u8; 32] = [0x41; 32];
    const OTHER_AGENT: [u8; 32] = [0x42; 32];
    const UNPREFIXED_AGENT: [u8; 32] = [0x43; 32];
    const MEMBER: [u8; 32] = [0x44; 32];

    fn pubkey(secret: [u8; 32]) -> String {
        hex::encode(
            signing_key_from_bytes(&secret)
                .unwrap()
                .verifying_key()
                .to_bytes(),
        )
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn request_with(secret: [u8; 32], at: u64, tags: Vec<Vec<String>>) -> NostrEvent {
        let sk = signing_key_from_bytes(&secret).unwrap();
        sign_event_deterministic(
            UnsignedEvent {
                pubkey: pubkey(secret),
                created_at: at,
                kind: governance::KIND_ACTION_REQUEST,
                tags,
                content: r#"{"fields":{}}"#.into(),
            },
            &sk,
        )
        .unwrap()
    }

    fn request(secret: [u8; 32], at: u64, d: &str) -> NostrEvent {
        request_with(secret, at, vec![tag(&["d", d])])
    }

    /// The registry as the schema pass builds it, plus the governance tables.
    fn db() -> Connection {
        let conn = governance_db();
        let registry = crate::ENSURE_CREATE_STMTS
            .iter()
            .find(|s| s.starts_with("CREATE TABLE IF NOT EXISTS agent_registry"))
            .expect("the schema pass creates agent_registry");
        conn.execute(registry, []).unwrap();
        conn.execute(crate::relay_do::AGENT_PANEL_ADDRESS_ALTER_SQL, [])
            .unwrap();
        conn.execute(AGENT_CASE_PREFIX_ALTER_SQL, []).unwrap();
        for alter in [
            "ALTER TABLE broker_cases ADD COLUMN declared_tier TEXT",
            "ALTER TABLE broker_cases ADD COLUMN tp_verifiability TEXT",
            "ALTER TABLE broker_cases ADD COLUMN tp_reversibility TEXT",
            "ALTER TABLE broker_cases ADD COLUMN tp_stakes TEXT",
            "ALTER TABLE broker_cases ADD COLUMN calibration_sample INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE broker_cases ADD COLUMN probe_digest TEXT",
            "ALTER TABLE broker_cases ADD COLUMN max_pending_hours INTEGER",
            "ALTER TABLE broker_cases ADD COLUMN stale_after INTEGER",
        ] {
            conn.execute(alter, []).unwrap();
        }
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        for (secret, prefix) in [
            (VISIONCLAW, Some("vc-")),
            (OTHER_AGENT, Some("jj-")),
            (UNPREFIXED_AGENT, None),
        ] {
            conn.execute(
                "INSERT INTO agent_registry (pubkey, name, registered_by, registered_at, active, case_prefix) \
                 VALUES (?1, ?1, 'admin', 1, 1, ?2)",
                params![pubkey(secret), prefix],
            )
            .unwrap();
        }
        conn
    }

    /// [`NostrRelayDO::agent_case_prefix`] against SQLite: the same statement.
    fn lookup(conn: &Connection, author: &str) -> PrefixLookup {
        match conn
            .query_row(SELECT_AGENT_CASE_PREFIX_SQL, [author], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()
        {
            Ok(Some(prefix)) => PrefixLookup::Row(prefix),
            Ok(None) => PrefixLookup::Row(None),
            Err(_) => PrefixLookup::Unanswered,
        }
    }

    fn holder(conn: &Connection, case_id: &str) -> CaseHolder {
        match conn.query_row(CASE_HOLDER_SQL, [case_id], |r| {
            Ok(HeldRow {
                created_by: r.get(0)?,
                state: r.get(1)?,
                request_id: r.get(2)?,
                request_created_at: r.get::<_, Option<i64>>(3)?.map(|t| t as u64),
            })
        }) {
            Ok(row) => CaseHolder::Held(row),
            Err(rusqlite::Error::QueryReturnedNoRows) => CaseHolder::NoCase,
            Err(_) => CaseHolder::Unanswered,
        }
    }

    fn d_of(e: &NostrEvent) -> String {
        governance::request_case_id(e).to_string()
    }

    /// The gates before storage, then storage: the namespace gate first, as
    /// in the handler, then the case-holding gate.
    fn admit_and_store(
        conn: &Connection,
        mode: CaseNamespaceMode,
        e: &NostrEvent,
    ) -> Result<Option<&'static str>, &'static str> {
        let warning = match decide(mode, e, &lookup(conn, &e.pubkey)) {
            NamespaceDecision::Admit => None,
            NamespaceDecision::AdmitWithWarning(reason) => Some(reason),
            NamespaceDecision::Refuse(reason) => return Err(reason),
        };
        if let Some(reason) = request_ingest_refusal(e, &holder(conn, &d_of(e))) {
            return Err(reason);
        }
        let d = d_of(e);
        conn.execute(
            ADDRESSABLE_INSERT_SQL,
            params![
                e.id,
                e.pubkey,
                e.created_at as i64,
                e.kind as i64,
                serde_json::to_string(&e.tags).unwrap(),
                e.content,
                e.sig,
                d,
                0
            ],
        )
        .unwrap();
        conn.execute(
            REQUEST_PRUNE_SQL,
            params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
        )
        .unwrap();
        Ok(warning)
    }

    /// The case upsert and read-back before the `OK`.
    fn project_and_acknowledge(conn: &Connection, e: &NostrEvent) -> Result<(), &'static str> {
        conn.execute(
            CASE_UPSERT_SQL,
            params![
                d_of(e),
                "manual_submission",
                "opaque",
                "",
                "Untitled",
                e.content,
                0,
                e.pubkey,
                e.id,
                e.created_at as i64,
                None::<String>,
                "medium",
                None::<String>,
                None::<String>,
                None::<String>,
                0,
                None::<String>,
                0,
                None::<i64>,
            ],
        )
        .unwrap();
        if let Some(reason) = request_projection_refusal(e, &holder(conn, &d_of(e))) {
            conn.execute(WITHDRAW_REQUEST_SQL, params![e.id, e.pubkey])
                .unwrap();
            return Err(reason);
        }
        // `prune_replaced_requests`: the case holds `e` now.
        let d = d_of(e);
        conn.execute(
            REQUEST_PRUNE_SQL,
            params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
        )
        .unwrap();
        Ok(())
    }

    /// The relay's EVENT path for a 31402: `Ok(warning)` is `OK true`.
    fn ingest(
        conn: &Connection,
        mode: CaseNamespaceMode,
        e: &NostrEvent,
    ) -> Result<Option<&'static str>, &'static str> {
        let warning = admit_and_store(conn, mode, e)?;
        project_and_acknowledge(conn, e)?;
        Ok(warning)
    }

    fn stored(conn: &Connection, id: &str) -> bool {
        conn.query_row("SELECT count(*) FROM events WHERE id = ?1", [id], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
            == 1
    }

    fn creator(conn: &Connection, case_id: &str) -> Option<String> {
        conn.query_row(
            "SELECT created_by FROM broker_cases WHERE id = ?1",
            [case_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    }

    const BOTH: [CaseNamespaceMode; 2] = [CaseNamespaceMode::Warn, CaseNamespaceMode::Enforce];

    #[test]
    fn visionclaw_shaped_ids_are_admitted_without_a_warning_in_both_modes() {
        for mode in BOTH {
            let conn = db();
            for (at, d) in [
                (100, "vc-elev-golden-example"),
                (101, "vc-decelev-golden-example"),
                (102, "vc-elev-golden-example--2"),
            ] {
                let r = request(VISIONCLAW, at, d);
                assert_eq!(ingest(&conn, mode, &r), Ok(None), "{mode:?} {d}");
                assert_eq!(creator(&conn, d), Some(pubkey(VISIONCLAW)));
            }
        }
    }

    #[test]
    fn a_second_agent_using_a_vc_id_is_warned_then_refused() {
        let warn = db();
        let squat = request(OTHER_AGENT, 100, "vc-elev-golden-example");
        assert_eq!(
            ingest(&warn, CaseNamespaceMode::Warn, &squat),
            Ok(Some(governance::CASE_ID_OUTSIDE_AGENT_NAMESPACE)),
            "warn admits as before, with the reason logged"
        );
        assert_eq!(
            creator(&warn, "vc-elev-golden-example"),
            Some(pubkey(OTHER_AGENT))
        );

        let enforce = db();
        assert_eq!(
            ingest(&enforce, CaseNamespaceMode::Enforce, &squat),
            Err("blocked: case_id_outside_agent_namespace")
        );
        assert!(!stored(&enforce, &squat.id), "refused before storage");
        assert_eq!(creator(&enforce, "vc-elev-golden-example"), None);
        // VisionClaw then opens its own case.
        let genuine = request(VISIONCLAW, 200, "vc-elev-golden-example");
        assert_eq!(
            ingest(&enforce, CaseNamespaceMode::Enforce, &genuine),
            Ok(None)
        );
        assert_eq!(
            creator(&enforce, "vc-elev-golden-example"),
            Some(pubkey(VISIONCLAW))
        );
    }

    #[test]
    fn an_agent_with_no_prefix_is_warned_under_warn_and_refused_under_enforce() {
        let r = request(UNPREFIXED_AGENT, 100, "urn:agentbox:thing:x");
        let warn = db();
        assert_eq!(
            ingest(&warn, CaseNamespaceMode::Warn, &r),
            Ok(Some(governance::AGENT_CASE_PREFIX_UNASSIGNED))
        );
        assert!(stored(&warn, &r.id));

        let enforce = db();
        assert_eq!(
            ingest(&enforce, CaseNamespaceMode::Enforce, &r),
            Err("blocked: agent_case_prefix_unassigned")
        );
        assert!(!stored(&enforce, &r.id));
        // Once an admin assigns a prefix that covers the id, it is admitted.
        enforce
            .execute(
                "UPDATE agent_registry SET case_prefix = 'urn:agentbox:' WHERE pubkey = ?1",
                [pubkey(UNPREFIXED_AGENT)],
            )
            .unwrap();
        assert_eq!(ingest(&enforce, CaseNamespaceMode::Enforce, &r), Ok(None));
    }

    #[test]
    fn kanban_requests_and_appeals_are_unaffected() {
        for mode in BOTH {
            let conn = db();
            // A member (no registry row) in the kanban namespace.
            let kanban = request_with(
                MEMBER,
                100,
                vec![
                    tag(&["d", "kanban-approval:abc"]),
                    tag(&["k", "30302"]),
                    tag(&["card_d", "c"]),
                    tag(&["target_col", "done"]),
                ],
            );
            assert_eq!(ingest(&conn, mode, &kanban), Ok(None), "{mode:?}");
            // An appeal by an agent with no prefix: not checked here.
            let appeal = request_with(
                UNPREFIXED_AGENT,
                100,
                vec![
                    tag(&["d", "anything:appeal-1"]),
                    tag(&["case", "vc-elev-x"]),
                    tag(&["e", &"f".repeat(64), "", "appeal"]),
                ],
            );
            assert_eq!(
                decide(mode, &appeal, &PrefixLookup::Row(None)),
                NamespaceDecision::Admit
            );
        }
    }

    /// Two agents' first requests for one id, racing under `enforce`: the
    /// prefix gate needs no case to exist, so whichever is delivered first,
    /// and however the two interleave, only the prefix holder's is stored and
    /// opens the case.
    #[test]
    fn of_two_agents_racing_for_one_id_under_enforce_only_the_prefix_holder_opens_it() {
        let id = "vc-elev-race";
        let genuine = request(VISIONCLAW, 101, id);
        let squat = request(OTHER_AGENT, 100, id);
        // Both pass every gate before either stores (interleaved), squatter first.
        let conn = db();
        let squat_gate = admit_and_store(&conn, CaseNamespaceMode::Enforce, &squat);
        let genuine_gate = admit_and_store(&conn, CaseNamespaceMode::Enforce, &genuine);
        assert_eq!(squat_gate, Err(governance::CASE_ID_OUTSIDE_AGENT_NAMESPACE));
        assert_eq!(genuine_gate, Ok(None));
        project_and_acknowledge(&conn, &genuine).unwrap();
        assert_eq!(creator(&conn, id), Some(pubkey(VISIONCLAW)));
        assert!(!stored(&conn, &squat.id));

        // The other order.
        let conn = db();
        assert_eq!(
            ingest(&conn, CaseNamespaceMode::Enforce, &genuine),
            Ok(None)
        );
        assert_eq!(
            ingest(&conn, CaseNamespaceMode::Enforce, &squat),
            Err(governance::CASE_ID_OUTSIDE_AGENT_NAMESPACE)
        );
        assert_eq!(creator(&conn, id), Some(pubkey(VISIONCLAW)));

        // Under `warn` the same race is decided by the case-holding read-back:
        // whichever projects first holds the case, and the other is withdrawn.
        let conn = db();
        admit_and_store(&conn, CaseNamespaceMode::Warn, &squat).unwrap();
        admit_and_store(&conn, CaseNamespaceMode::Warn, &genuine).unwrap();
        project_and_acknowledge(&conn, &squat).unwrap();
        assert_eq!(
            project_and_acknowledge(&conn, &genuine),
            Err(governance::REQUEST_CASE_HELD)
        );
        assert_eq!(creator(&conn, id), Some(pubkey(OTHER_AGENT)));
    }

    #[test]
    fn under_enforce_an_unanswered_lookup_refuses_and_under_warn_it_admits() {
        let r = request(VISIONCLAW, 100, "vc-elev-x");
        assert_eq!(
            decide(CaseNamespaceMode::Enforce, &r, &PrefixLookup::Unanswered),
            NamespaceDecision::Refuse(PREFIX_LOOKUP_FAILED)
        );
        assert_eq!(
            decide(CaseNamespaceMode::Warn, &r, &PrefixLookup::Unanswered),
            NamespaceDecision::AdmitWithWarning(PREFIX_LOOKUP_FAILED)
        );
        assert!(PREFIX_LOOKUP_FAILED.starts_with("error: "));
        // A database without the column cannot answer the lookup.
        let conn = governance_db();
        let registry = crate::ENSURE_CREATE_STMTS
            .iter()
            .find(|s| s.starts_with("CREATE TABLE IF NOT EXISTS agent_registry"))
            .unwrap();
        conn.execute(registry, []).unwrap();
        assert_eq!(lookup(&conn, &r.pubkey), PrefixLookup::Unanswered);
    }

    #[test]
    fn the_mode_var_parses_as_the_panel_binding_var_does() {
        assert_eq!(case_namespace_mode_var(None), CaseNamespaceMode::Warn);
        assert_eq!(case_namespace_mode_var(Some("")), CaseNamespaceMode::Warn);
        assert_eq!(
            case_namespace_mode_var(Some("warn")),
            CaseNamespaceMode::Warn
        );
        assert_eq!(
            case_namespace_mode_var(Some(" Enforce ")),
            CaseNamespaceMode::Enforce
        );
        assert_eq!(
            case_namespace_mode_var(Some("bogus")),
            CaseNamespaceMode::Warn
        );
        assert!(case_namespace_mode_is_known(None));
        assert!(case_namespace_mode_is_known(Some("ENFORCE")));
        assert!(!case_namespace_mode_is_known(Some("bogus")));
    }

    #[test]
    fn migration_0020_carries_the_workers_alter_statement() {
        assert!(
            include_str!("../../migrations/0020_agent_case_prefix.sql")
                .contains(&format!("{AGENT_CASE_PREFIX_ALTER_SQL};")),
            "migration 0020 and AGENT_CASE_PREFIX_ALTER_SQL have drifted"
        );
    }

    /// In the EVENT handler the namespace gate runs after the registry gate
    /// and the schema probe, and before the case-holding gate and the save.
    #[test]
    fn the_handler_runs_the_namespace_gate_before_storage() {
        let src = include_str!("nip_handlers.rs");
        let registry = src
            .find("\"blocked: pubkey not in agent registry\"")
            .expect("the registry gate");
        let probe = src
            .find("self.projection_schema_refusal(event.kind).await")
            .expect("the schema probe");
        let gate = src
            .find("self.case_namespace_refusal(&event).await")
            .expect("the handler runs the namespace gate");
        let holding = src
            .find("super::case_holding::request_ingest_refusal(&event, &held)")
            .expect("the case-holding gate");
        let save = src
            .find("None => self.save_event(&event, treatment).await,")
            .expect("the save");
        assert!(registry < probe && probe < gate && gate < holding && holding < save);
    }
}
