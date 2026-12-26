//! A relay over SQLite for the governance gates' tests: the tables
//! `ensure_schema` creates, the very statements the Worker sends to D1 (the
//! addressable store, the projection batches, the undo batches), and switches
//! that make the next store or projection fail as a D1 error would.
//!
//! The handler's order is reproduced by calling the gates' own `admit`,
//! `claim` and `store` functions, which are generic over
//! [`GovernanceIo`]; this type is the SQLite implementation of it, as
//! `NostrRelayDO` is the D1 one. Every `async` method here completes without
//! yielding, so each `block_on` below is one await point of the handler and a
//! test can interleave two deliveries at any of them.

use async_trait::async_trait;
use nostr_bbs_core::event::{sign_event_deterministic, NostrEvent, UnsignedEvent};
use nostr_bbs_core::governance;
use nostr_bbs_core::keys::signing_key_from_bytes;
use rusqlite::{params, Connection, OptionalExtension};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use super::decision_binding::CaseRequest;
use super::decision_gate::{
    GateCaseRow, GovernanceIo, HeldResponse, Undo, HELD_RESPONSES_SQL, PANEL_DEFINITION_SQL,
};
use super::nip_handlers::{
    decision_id_for_event, plan_supersession, BrokerCaseRow, SupersededDecisionRow,
    SupersessionContext,
};
use super::receipts::{
    self, AcceptOutcome, AppealCommit, Commit, ProjectionCommit, ReceiptCorrelation,
    ReceiptOutcome, ReceiptStage, ReceiptStore, SupersessionCommit, APPEAL_REOPEN_SQL,
    PROJECTION_CASE_SQL, PROJECTION_DECISION_SQL, PROJECTION_RECEIPT_SQL, SUPERSESSION_CASE_SQL,
    SUPERSESSION_DECISION_SQL, SUPERSESSION_MARK_SQL,
};
use super::storage::Stored;
use super::supersession_gate::{
    AdmittedSupersession, SupersessionIo, SUPERSESSION_CLAIM_SQL, SUPERSESSION_RELEASE_SQL,
    WITHDRAW_RESPONSE_SQL,
};

/// The agent whose request opens the test case.
pub(crate) const AGENT: [u8; 32] = [0x31; 32];
/// An admin who decides.
pub(crate) const DECIDER: [u8; 32] = [0x32; 32];
/// A second admin.
pub(crate) const OTHER_ADMIN: [u8; 32] = [0x33; 32];
/// The owner (a strictly higher governance role than an admin).
pub(crate) const OWNER: [u8; 32] = [0x34; 32];
/// The test case's id.
pub(crate) const CASE: &str = "vc-elev-pass9-case";

/// Run a future that never parks (the harness never yields).
pub(crate) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("test future parked"),
    }
}

/// The hex public key of a test secret.
pub(crate) fn pubkey(secret: [u8; 32]) -> String {
    hex::encode(
        signing_key_from_bytes(&secret)
            .unwrap()
            .verifying_key()
            .to_bytes(),
    )
}

/// A tag from its parts.
pub(crate) fn tag(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// A signed event.
pub(crate) fn sign(
    secret: [u8; 32],
    kind: u64,
    at: u64,
    tags: Vec<Vec<String>>,
    content: &str,
) -> NostrEvent {
    let sk = signing_key_from_bytes(&secret).unwrap();
    sign_event_deterministic(
        UnsignedEvent {
            pubkey: pubkey(secret),
            created_at: at,
            kind,
            tags,
            content: content.into(),
        },
        &sk,
    )
    .unwrap()
}

/// A first-order decision on [`CASE`] citing `request`.
pub(crate) fn decide(secret: [u8; 32], at: u64, request: &NostrEvent, content: &str) -> NostrEvent {
    sign(
        secret,
        governance::KIND_ACTION_RESPONSE,
        at,
        vec![tag(&["d", CASE]), tag(&["e", &request.id])],
        content,
    )
}

/// The relay's tables and the switches.
pub(crate) struct Relay {
    pub(crate) conn: Connection,
    pub(crate) fail_next_store: Cell<bool>,
    pub(crate) fail_next_projection: Cell<bool>,
    /// Governance-role ranks (`admin` 3, `owner` 4).
    pub(crate) ranks: HashMap<String, u8>,
    /// Who holds the `reviewer` role.
    pub(crate) reviewers: HashSet<String>,
}

impl Relay {
    /// An empty relay with the governance tables and `events`.
    pub(crate) fn new() -> Self {
        let conn = receipts::test_support::governance_db();
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        // The NIP-09 tombstones, which the repair reads (the spent kanban
        // approvals the predicate reads come with the governance tables).
        conn.execute(crate::DELETED_EVENTS_CREATE_SQL, []).unwrap();
        conn.execute(crate::DELETED_ADDRESSES_CREATE_SQL, [])
            .unwrap();
        conn.execute(
            "CREATE TABLE case_delegations (case_id TEXT NOT NULL, delegate_pubkey TEXT NOT NULL, \
             delegated_by TEXT NOT NULL, decision_id TEXT, delegated_at INTEGER NOT NULL, \
             PRIMARY KEY (case_id, delegate_pubkey))",
            [],
        )
        .unwrap();
        Self {
            conn,
            fail_next_store: Cell::new(false),
            fail_next_projection: Cell::new(false),
            reviewers: HashSet::new(),
            ranks: HashMap::from([
                (pubkey(DECIDER), 3),
                (pubkey(OTHER_ADMIN), 3),
                (pubkey(OWNER), 4),
            ]),
        }
    }

    /// A relay holding [`CASE`], opened by [`AGENT`]'s stored request, in
    /// `state`. Returns the relay and the request.
    pub(crate) fn with_case(state: &str, tier: Option<&str>) -> (Self, NostrEvent) {
        Self::with_request(state, tier, &[])
    }

    /// [`Relay::with_case`] whose request carries `more` tags.
    pub(crate) fn with_request(
        state: &str,
        tier: Option<&str>,
        more: &[&[&str]],
    ) -> (Self, NostrEvent) {
        let relay = Self::new();
        let mut tags = vec![tag(&["d", CASE])];
        tags.extend(more.iter().map(|t| tag(t)));
        let request = sign(
            AGENT,
            governance::KIND_ACTION_REQUEST,
            50,
            tags,
            r#"{"fields":{}}"#,
        );
        assert_eq!(
            block_on(GovernanceIo::store_event(&relay, &request)),
            Stored::New
        );
        relay
            .conn
            .execute(
                "INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, state, \
                 created_by, assigned_to, nostr_event_id, created_at, updated_at, effective_tier) \
                 VALUES (?1, 'manual_submission', 'opaque', 'x', 't', ?2, ?3, NULL, ?4, 50, 50, ?5)",
                params![CASE, state, request.pubkey, request.id, tier],
            )
            .unwrap();
        (relay, request)
    }

    /// Whether `id` is stored.
    pub(crate) fn stored(&self, id: &str) -> bool {
        self.conn
            .query_row("SELECT count(*) FROM events WHERE id = ?1", [id], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
            == 1
    }

    /// Stored ids of `kind`, sorted.
    pub(crate) fn stored_of_kind(&self, kind: u64) -> Vec<String> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM events WHERE kind = ?1 ORDER BY id")
            .unwrap();
        st.query_map([kind as i64], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The case's state.
    pub(crate) fn state(&self) -> String {
        self.conn
            .query_row(
                "SELECT state FROM broker_cases WHERE id = ?1",
                [CASE],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// The case's decision ids, oldest first.
    pub(crate) fn decisions(&self) -> Vec<String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT decision_id FROM broker_decisions WHERE case_id = ?1 \
                 ORDER BY decided_at, decision_id",
            )
            .unwrap();
        st.query_map([CASE], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The receipt stage of `event_id`.
    pub(crate) fn receipt(&self, event_id: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT stage FROM governance_receipts WHERE event_id = ?1",
                [event_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    /// Run one projection batch as D1 does: in one transaction, every
    /// statement run, and an error unless each changed exactly one row.
    fn batch(&self, statements: Vec<(&str, Vec<rusqlite::types::Value>)>) -> Result<(), String> {
        if self.fail_next_projection.replace(false) {
            return Err("D1_ERROR: projection batch aborted".into());
        }
        let tx = self.conn.unchecked_transaction().unwrap();
        let mut changes = Vec::new();
        for (sql, binds) in statements {
            changes.push(
                tx.execute(sql, rusqlite::params_from_iter(binds.iter()))
                    .map_err(|e| e.to_string())?,
            );
        }
        tx.commit().unwrap();
        if changes.iter().all(|n| *n == 1) {
            Ok(())
        } else {
            Err(format!("projection conflict: {changes:?}"))
        }
    }
}

/// Run `statements` as D1 runs a batch: one transaction, rolled back whole
/// at the first error. The rows each statement changed.
pub(crate) fn d1_batch(
    conn: &Connection,
    statements: Vec<(&str, Vec<super::decision_gate::Bind>)>,
) -> Result<Vec<usize>, String> {
    use super::decision_gate::Bind;
    let tx = conn.unchecked_transaction().unwrap();
    let mut changed = Vec::new();
    for (sql, binds) in statements {
        let binds: Vec<rusqlite::types::Value> = binds
            .into_iter()
            .map(|b| match b {
                Bind::Text(s) => rusqlite::types::Value::Text(s),
                Bind::OptText(s) => {
                    s.map_or(rusqlite::types::Value::Null, rusqlite::types::Value::Text)
                }
                Bind::Number(n) => rusqlite::types::Value::Integer(n as i64),
            })
            .collect();
        // An error drops the transaction unfinished: rolled back.
        changed.push(
            tx.execute(sql, rusqlite::params_from_iter(binds.iter()))
                .map_err(|e| e.to_string())?,
        );
    }
    tx.commit().unwrap();
    Ok(changed)
}

fn text(s: &str) -> rusqlite::types::Value {
    rusqlite::types::Value::Text(s.to_string())
}

fn opt(s: Option<&str>) -> rusqlite::types::Value {
    s.map_or(rusqlite::types::Value::Null, text)
}

fn int(n: u64) -> rusqlite::types::Value {
    rusqlite::types::Value::Integer(n as i64)
}

#[async_trait(?Send)]
impl ReceiptStore for Relay {
    async fn record_accepted(
        &self,
        c: &ReceiptCorrelation,
        at: u64,
    ) -> Result<AcceptOutcome, String> {
        let n = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO governance_receipts (event_id, kind, case_id, \
                 request_event_id, signer_pubkey, decision_outcome, target_operation, \
                 supersedes_event_id, stage, signed_at, accepted_at, replays) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'relay-accepted', ?9, ?10, 0)",
                params![
                    c.event_id,
                    c.kind as i64,
                    c.case_id,
                    c.request_event_id,
                    c.signer_pubkey,
                    c.decision_outcome,
                    c.target_operation,
                    c.supersedes_event_id,
                    c.signed_at as i64,
                    at as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        if n == 1 {
            return Ok(AcceptOutcome::Fresh);
        }
        let (stage, replays): (String, i64) = self
            .conn
            .query_row(
                "UPDATE governance_receipts SET replays = replays + 1 WHERE event_id = ?1 \
                 RETURNING stage, replays",
                [&c.event_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| e.to_string())?;
        Ok(AcceptOutcome::Replay {
            stage: ReceiptStage::parse(&stage).unwrap(),
            replays: replays as u32,
        })
    }

    /// `D1ReceiptStore::commit_projection`.
    async fn commit_projection(&self, c: &ProjectionCommit) -> Result<(), String> {
        self.batch(vec![
            (
                PROJECTION_DECISION_SQL,
                vec![
                    text(&c.decision_id),
                    text(&c.case_id),
                    text(&c.outcome),
                    opt(c.outcome_detail.as_deref()),
                    text(&c.broker_pubkey),
                    text(&c.reasoning),
                    opt(c.prior_decision_id.as_deref()),
                    int(c.decided_at),
                    text(&c.expected_state),
                    text(&c.request_event_id),
                    text(&c.event_id),
                    text(&c.signed_event),
                ],
            ),
            (
                PROJECTION_CASE_SQL,
                vec![
                    text(&c.new_state),
                    text(&c.broker_pubkey),
                    int(c.decided_at),
                    text(&c.case_id),
                ],
            ),
            (
                PROJECTION_RECEIPT_SQL,
                vec![
                    text(ReceiptStage::ProjectionCommitted.as_str()),
                    int(c.decided_at),
                    text(&c.decision_id),
                    text(&c.event_id),
                ],
            ),
        ])
    }

    /// `D1ReceiptStore::commit_supersession`.
    async fn commit_supersession(&self, c: &SupersessionCommit) -> Result<(), String> {
        self.batch(vec![
            (
                SUPERSESSION_DECISION_SQL,
                vec![
                    text(&c.decision_id),
                    text(&c.case_id),
                    text(&c.outcome),
                    opt(c.outcome_detail.as_deref()),
                    text(&c.broker_pubkey),
                    text(&c.reasoning),
                    text(&c.superseded_decision_id),
                    int(c.decided_at),
                    text(&c.expected_state),
                    text(&c.event_id),
                    text(&c.signed_event),
                ],
            ),
            (
                SUPERSESSION_MARK_SQL,
                vec![text(&c.decision_id), text(&c.superseded_decision_id)],
            ),
            (
                SUPERSESSION_CASE_SQL,
                vec![text(&c.broker_pubkey), int(c.decided_at), text(&c.case_id)],
            ),
            (
                PROJECTION_RECEIPT_SQL,
                vec![
                    text(ReceiptStage::ProjectionCommitted.as_str()),
                    int(c.decided_at),
                    text(&c.decision_id),
                    text(&c.event_id),
                ],
            ),
        ])
    }

    /// `D1ReceiptStore::commit_appeal`.
    async fn commit_appeal(&self, c: &AppealCommit) -> Result<(), String> {
        self.batch(vec![
            (
                APPEAL_REOPEN_SQL,
                vec![
                    int(c.at),
                    text(&c.case_id),
                    text(&c.appellant),
                    text(&c.cited_decision_id),
                ],
            ),
            (
                PROJECTION_RECEIPT_SQL,
                vec![
                    text(ReceiptStage::ProjectionCommitted.as_str()),
                    int(c.at),
                    rusqlite::types::Value::Null,
                    text(&c.event_id),
                ],
            ),
        ])
    }

    async fn mark_projection_failed(
        &self,
        event_id: &str,
        error: &str,
        at: u64,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE governance_receipts SET stage = 'projection-failed', \
                 stage_error = ?1, accepted_at = COALESCE(accepted_at, ?2) \
                 WHERE event_id = ?3 AND stage != 'projection-committed'",
                params![error, at as i64, event_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl GovernanceIo for Relay {
    async fn receipt_stage(&self, event_id: &str) -> Result<Option<String>, ()> {
        Ok(self.receipt(event_id))
    }

    async fn read_case(&self, case_id: &str) -> Result<Option<GateCaseRow>, ()> {
        Ok(self
            .conn
            .query_row(super::decision_gate::GATE_CASE_SQL, [case_id], |r| {
                Ok(GateCaseRow {
                    category: r.get(0)?,
                    state: r.get(1)?,
                    effective_tier: r.get(2)?,
                    nostr_event_id: r.get(3)?,
                    created_by: r.get(4)?,
                    from_share_state: r.get(5)?,
                    to_share_state: r.get(6)?,
                    assigned_to: r.get(7)?,
                    updated_at: r.get::<_, i64>(8)? as f64,
                    stale_after: r.get::<_, Option<i64>>(9)?.map(|t| t as f64),
                    request_tags: r.get(10)?,
                })
            })
            .optional()
            .unwrap())
    }

    async fn latest_decision(&self, case_id: &str) -> Result<Option<String>, ()> {
        Ok(self
            .conn
            .query_row(super::decision_gate::LATEST_DECISION_SQL, [case_id], |r| {
                r.get(0)
            })
            .optional()
            .unwrap())
    }

    async fn decision_case(&self, event_id: &str) -> Result<Option<String>, ()> {
        Ok(self
            .conn
            .query_row(super::decision_gate::DECISION_CASE_SQL, [event_id], |r| {
                r.get(0)
            })
            .optional()
            .unwrap())
    }

    async fn panel_definition(&self, pubkey: &str, d: &str) -> Result<Option<String>, ()> {
        self.conn
            .query_row(PANEL_DEFINITION_SQL, [pubkey, d], |r| r.get(0))
            .optional()
            .map_err(|_| ())
    }

    async fn held_responses(&self, pubkey: &str, d: &str) -> Result<Vec<HeldResponse>, ()> {
        let mut st = self.conn.prepare(HELD_RESPONSES_SQL).map_err(|_| ())?;
        let rows = st
            .query_map([pubkey, d], |r| {
                Ok(HeldResponse {
                    tags: r.get(0)?,
                    content: r.get(1)?,
                })
            })
            .map_err(|_| ())?;
        rows.collect::<Result<_, _>>().map_err(|_| ())
    }

    async fn reviewer(&self, pubkey: &str) -> bool {
        self.reviewers.contains(pubkey)
    }

    async fn delegated(&self, case_id: &str, pubkey: &str) -> bool {
        self.conn
            .query_row(
                "SELECT 1 FROM case_delegations WHERE case_id = ?1 AND delegate_pubkey = ?2",
                [case_id, pubkey],
                |_| Ok(()),
            )
            .optional()
            .unwrap()
            .is_some()
    }

    async fn held_request(&self, case_id: &str) -> CaseRequest {
        match GovernanceIo::read_case(self, case_id).await.unwrap() {
            Some(case) => CaseRequest::Held(case.nostr_event_id),
            None => CaseRequest::NoCase,
        }
    }

    async fn effective_tier(&self, case_id: &str) -> Option<governance::RiskTier> {
        let case = GovernanceIo::read_case(self, case_id).await.unwrap()?;
        case.effective_tier
            .as_deref()
            .map(governance::RiskTier::parse)
    }

    async fn decision_record(&self, event_id: &str) -> Result<Option<String>, ()> {
        // A failed lookup (a missing column) is `Err`, as D1's would be.
        self.conn
            .query_row(
                crate::governance_evidence::DECISION_SIGNED_EVENT_SQL,
                [event_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(|_| ())
    }

    async fn commit(&self, correlation: &ReceiptCorrelation, commit: Commit<'_>) -> ReceiptOutcome {
        receipts::apply_with_receipt(self, correlation, commit, 1).await
    }

    async fn undo(&self, undo: &Undo) -> bool {
        let statements = undo.statements();
        let tx = self.conn.unchecked_transaction().unwrap();
        let mut first = 0;
        for (i, (sql, binds)) in statements.iter().enumerate() {
            let binds: Vec<rusqlite::types::Value> = binds
                .iter()
                .map(|b| match b {
                    super::decision_gate::Bind::Text(s) => text(s),
                    super::decision_gate::Bind::OptText(s) => opt(s.as_deref()),
                    super::decision_gate::Bind::Number(n) => {
                        rusqlite::types::Value::Integer(*n as i64)
                    }
                })
                .collect();
            let n = tx
                .execute(sql, rusqlite::params_from_iter(binds.iter()))
                .unwrap();
            if i == 0 {
                first = n;
            }
        }
        tx.commit().unwrap();
        first == 1
    }

    async fn store_event(&self, e: &NostrEvent) -> Stored {
        if self.fail_next_store.replace(false) {
            return Stored::Failed;
        }
        let d = governance::extract_d_tag(&e.tags).unwrap_or("").to_string();
        let landed = self
            .conn
            .execute(
                super::storage::addressable_insert_sql(e.kind),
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
        self.conn
            .execute(
                super::storage::addressable_prune_sql(e.kind),
                params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
            )
            .unwrap();
        if landed > 0 {
            Stored::New
        } else {
            Stored::Failed
        }
    }

    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        Some(self.stored(event_id))
    }

    async fn note_refusal(&self, event_id: &str, reason: &str) {
        self.mark_projection_failed(event_id, reason, 1)
            .await
            .unwrap();
    }

    async fn decision_delegate(&self, decision_id: &str) -> Option<String> {
        self.conn
            .query_row(
                super::decision_gate::DECISION_DELEGATE_SQL,
                [decision_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    async fn record_delegation(
        &self,
        case_id: &str,
        delegate: &str,
        delegated_by: &str,
        decision_id: &str,
        at: u64,
    ) {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO case_delegations \
                 (case_id, delegate_pubkey, delegated_by, decision_id, delegated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    case_id,
                    delegate.to_ascii_lowercase(),
                    delegated_by,
                    decision_id,
                    at as i64
                ],
            )
            .unwrap();
    }
}

/// `supersession_gate`'s reads and writes over the same tables, so a test can
/// run a supersession through its real gate after a first-order decision.
#[async_trait(?Send)]
impl SupersessionIo for Relay {
    async fn read_decision(
        &self,
        decision_id: &str,
        named: Option<&str>,
    ) -> Result<Option<SupersededDecisionRow>, ()> {
        Ok(self
            .conn
            .query_row(
                super::supersession_gate::SUPERSEDED_DECISION_SQL,
                params![decision_id, named],
                |r| {
                    Ok(SupersededDecisionRow {
                        broker_pubkey: r.get(0)?,
                        case_id: r.get(1)?,
                        superseded_by: r.get(2)?,
                        stale_after: r.get::<_, Option<i64>>(3)?.map(|t| t as f64),
                        request_tags: r.get(4)?,
                    })
                },
            )
            .optional()
            .unwrap())
    }

    async fn read_case(&self, case_id: &str) -> Result<Option<BrokerCaseRow>, ()> {
        Ok(GovernanceIo::read_case(self, case_id)
            .await?
            .map(|row| row.as_broker_row()))
    }

    async fn rank_of(&self, pubkey: &str) -> u8 {
        self.ranks.get(pubkey).copied().unwrap_or(0)
    }

    async fn claim_slot(&self, a: &AdmittedSupersession) -> Result<usize, ()> {
        self.conn
            .execute(
                SUPERSESSION_CLAIM_SQL,
                params![a.decision_id, a.superseded_decision_id, a.case_id],
            )
            .map_err(|_| ())
    }

    async fn release_slot(&self, a: &AdmittedSupersession) {
        self.conn
            .execute(
                SUPERSESSION_RELEASE_SQL,
                params![a.decision_id, a.superseded_decision_id, a.event_id],
            )
            .unwrap();
    }

    async fn store_event(&self, event: &NostrEvent) -> Stored {
        GovernanceIo::store_event(self, event).await
    }

    async fn holds_event(&self, event_id: &str) -> Option<bool> {
        Some(self.stored(event_id))
    }

    /// `project_supersession`: the plan against the rows as they are now,
    /// then the stage machine over the real batch.
    async fn project(&self, e: &NostrEvent) -> ReceiptOutcome {
        let Some(correlation) = receipts::correlate(e) else {
            return ReceiptOutcome::Uncorrelated;
        };
        let target_event = governance::extract_supersedes_target(&e.tags).unwrap();
        let Some(target) = SupersessionIo::read_decision(
            self,
            &decision_id_for_event(target_event),
            Some(target_event),
        )
        .await
        .unwrap() else {
            return ReceiptOutcome::ProjectionFailed {
                error: "supersession_target_missing".into(),
            };
        };
        let case_row = SupersessionIo::read_case(self, &correlation.case_id)
            .await
            .unwrap();
        let ctx = SupersessionContext {
            case_id: &correlation.case_id,
            superseded_case_id: &target.case_id,
            superseded_by: target.superseded_by.as_deref(),
            case_row: case_row.as_ref(),
        };
        let proj = match plan_supersession(
            &e.id,
            Some(target_event),
            &e.content,
            &e.pubkey,
            &target.broker_pubkey,
            self.rank_of(&target.broker_pubkey).await,
            self.rank_of(&e.pubkey).await,
            &ctx,
            e.created_at,
        ) {
            Ok(p) => p,
            Err(err) => return ReceiptOutcome::ProjectionFailed { error: err.token() },
        };
        let commit = SupersessionCommit {
            event_id: e.id.clone(),
            case_id: correlation.case_id.clone(),
            superseded_event_id: target_event.to_string(),
            superseded_decision_id: proj.superseded_decision_id,
            expected_state: case_row.map(|r| r.state).unwrap_or_default(),
            decision_id: proj.decision_id,
            outcome: proj.outcome,
            outcome_detail: proj.outcome_detail,
            reasoning: proj.reasoning,
            broker_pubkey: e.pubkey.clone(),
            decided_at: e.created_at,
            signed_event: receipts::signed_event_json(e),
        };
        receipts::apply_with_receipt(self, &correlation, Commit::Supersession(&commit), 1).await
    }

    async fn withdraw(&self, event: &NostrEvent) {
        self.conn
            .execute(WITHDRAW_RESPONSE_SQL, params![event.id, event.pubkey])
            .unwrap();
    }
}
