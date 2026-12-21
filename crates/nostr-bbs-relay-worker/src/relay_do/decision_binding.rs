//! A first-order kind-31403 decision must decide the request its case holds.
//!
//! A 31403 is addressable by `(kind, pubkey, d)`, and its `d` is the case id.
//! Storing one evicts the signer's earlier 31403 with the same `d` before any
//! projection runs, so a decision whose `d` names one case while its `e`
//! cites some other request would, once stored, replace the signer's real
//! decision on that case even though the projection then refuses it. That was
//! reachable: any member may publish a kanban 31402 with a `d` of their
//! choosing (for example a live governance case's id), and the kanban decision
//! builder copied the request's `d` into the admin's approval.
//!
//! So the relay refuses, before storage and therefore before any replaceable
//! eviction, a first-order 31403 unless its case exists and currently holds
//! the very request the decision cites: `broker_cases.nostr_event_id` for the
//! case named by `d` equals the request `receipts::correlate` reads from the
//! `e` tags. That is the condition the projection itself enforces
//! (`PROJECTION_DECISION_SQL`), moved in front of storage, so no decision that
//! could have projected is refused. A superseding 31403 carries no request and
//! is bound by its own ingest gate (`supersession_ingest_refusal`, which
//! refuses a decision from another case). The kanban builder additionally
//! decides only kanban-namespaced requests
//! (`nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX`).

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;

use super::receipts;
use super::NostrRelayDO;

/// The request a case currently holds. Binds `?1` case id.
pub(crate) const CASE_REQUEST_SQL: &str =
    "SELECT nostr_event_id FROM broker_cases WHERE id = ?1 LIMIT 1";

/// What the case lookup answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CaseRequest {
    /// The case exists; the request it holds, if any.
    Held(Option<String>),
    /// No case with that id.
    NoCase,
    /// The database did not answer.
    Unanswered,
}

/// Whether the binding gate applies: a kind-31403 that is not a supersession.
pub(crate) fn binds_by_request(event: &NostrEvent) -> bool {
    event.kind == governance::KIND_ACTION_RESPONSE
        && governance::extract_supersedes_target(&event.tags).is_none()
}

/// The pure gate: `Some(reason)` refuses the decision before it is stored.
/// `case` is the answer for the case named by the decision's `d`; it is not
/// consulted when the decision names no case or cites no request.
pub(crate) fn response_binding_refusal(
    event: &NostrEvent,
    case: &CaseRequest,
) -> Option<&'static str> {
    if !binds_by_request(event) {
        return None;
    }
    let Some(correlation) = receipts::correlate(event) else {
        return Some("invalid: decision names no case (missing d tag)");
    };
    let Some(request) = correlation.request_event_id.as_deref() else {
        return Some("blocked: decision_cites_no_request");
    };
    match case {
        CaseRequest::Unanswered => Some("error: could not look up the decision's case; retry"),
        CaseRequest::NoCase => Some("blocked: decision_case_missing"),
        CaseRequest::Held(held) if held.as_deref() == Some(request) => None,
        CaseRequest::Held(_) => Some("blocked: decision_request_not_case_request"),
    }
}

impl NostrRelayDO {
    /// The request the case `case_id` currently holds, for the binding gate.
    pub(crate) async fn case_request(&self, case_id: &str) -> CaseRequest {
        #[derive(serde::Deserialize)]
        struct Row {
            nostr_event_id: Option<String>,
        }
        if case_id.is_empty() {
            return CaseRequest::NoCase;
        }
        let Ok(db) = self.env.d1("DB") else {
            return CaseRequest::Unanswered;
        };
        let Ok(stmt) = db
            .prepare(CASE_REQUEST_SQL)
            .bind(&[JsValue::from_str(case_id)])
        else {
            return CaseRequest::Unanswered;
        };
        match stmt.first::<Row>(None).await {
            Ok(Some(row)) => CaseRequest::Held(row.nostr_event_id),
            Ok(None) => CaseRequest::NoCase,
            Err(_) => CaseRequest::Unanswered,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::nip_handlers::CASE_UPSERT_SQL;
    use crate::relay_do::receipts::test_support::governance_db;
    use crate::relay_do::storage::{ADDRESSABLE_INSERT_SQL, ADDRESSABLE_PRUNE_SQL};
    use nostr_bbs_core::event::{sign_event_deterministic, UnsignedEvent};
    use nostr_bbs_core::keys::signing_key_from_bytes;
    use nostr_bbs_core::Signer;
    use rusqlite::{params, Connection};

    const AGENT: [u8; 32] = [0x04; 32];
    const MEMBER: [u8; 32] = [0x02; 32];
    const ADMIN: [u8; 32] = [0x03; 32];
    const VICTIM_CASE: &str = "urn:case:victim-0001";
    const BOARD: &str = "30301:aa:board1";

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn signed(
        secret: [u8; 32],
        kind: u64,
        at: u64,
        tags: Vec<Vec<String>>,
        content: &str,
    ) -> NostrEvent {
        let sk = signing_key_from_bytes(&secret).unwrap();
        sign_event_deterministic(
            UnsignedEvent {
                pubkey: hex::encode(sk.verifying_key().to_bytes()),
                created_at: at,
                kind,
                tags,
                content: content.into(),
            },
            &sk,
        )
        .unwrap()
    }

    fn d_of(e: &NostrEvent) -> String {
        nostr_bbs_core::governance::extract_d_tag(&e.tags)
            .unwrap_or_default()
            .to_string()
    }

    /// The governance tables as `ensure_schema` leaves them, plus `events`.
    fn db() -> Connection {
        let conn = governance_db();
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
        conn
    }

    /// Store an addressable event with the two statements `save_event` batches.
    fn store(conn: &Connection, e: &NostrEvent) -> bool {
        let d = d_of(e);
        let landed = conn
            .execute(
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
            ADDRESSABLE_PRUNE_SQL,
            params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
        )
        .unwrap();
        landed > 0
    }

    /// Project a stored 31402 with the statement `project_action_request` runs.
    fn project_request(conn: &Connection, r: &NostrEvent) {
        conn.execute(
            CASE_UPSERT_SQL,
            params![
                d_of(r),
                "manual_submission",
                "opaque",
                "",
                "Untitled",
                r.content,
                0,
                r.pubkey,
                r.id,
                r.created_at as i64,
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
    }

    /// The relay's EVENT path for a governance event, in the handler's order:
    /// the ingest gates, then storage, then projection.
    fn ingest(conn: &Connection, e: &NostrEvent) -> Result<(), &'static str> {
        if binds_by_request(e) {
            let held = lookup(conn, &d_of(e));
            if let Some(reason) = response_binding_refusal(e, &held) {
                return Err(reason);
            }
        }
        if !store(conn, e) {
            return Err("error: failed to save event");
        }
        if e.kind == nostr_bbs_core::governance::KIND_ACTION_REQUEST {
            project_request(conn, e);
        }
        Ok(())
    }

    /// [`NostrRelayDO::case_request`] against SQLite: the same statement.
    fn lookup(conn: &Connection, case_id: &str) -> CaseRequest {
        if case_id.is_empty() {
            return CaseRequest::NoCase;
        }
        match conn.query_row(CASE_REQUEST_SQL, [case_id], |r| {
            r.get::<_, Option<String>>(0)
        }) {
            Ok(held) => CaseRequest::Held(held),
            Err(rusqlite::Error::QueryReturnedNoRows) => CaseRequest::NoCase,
            Err(_) => CaseRequest::Unanswered,
        }
    }

    fn stored_ids(conn: &Connection) -> Vec<String> {
        let mut st = conn
            .prepare("SELECT id FROM events WHERE kind = 31403 ORDER BY id")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn decision(at: u64, case: &str, request: &str) -> NostrEvent {
        signed(
            ADMIN,
            31403,
            at,
            vec![tag(&["d", case]), tag(&["e", request])],
            r#"{"action":"approve"}"#,
        )
    }

    /// A member's kanban-shaped 31402 whose `d` is chosen to be a live case.
    fn crafted_kanban_request(at: u64, d: &str) -> NostrEvent {
        signed(
            MEMBER,
            31402,
            at,
            vec![
                tag(&["d", d]),
                tag(&["k", "30302"]),
                tag(&["a", &format!("30302:{}:card1", "bb")]),
                tag(&["board", BOARD]),
                tag(&["card_d", "card1"]),
                tag(&["target_col", "done"]),
            ],
            r#"{"fields":{"card_d":"card1"}}"#,
        )
    }

    /// Two cases and one admin key: an approval of a member's crafted kanban
    /// request whose `d` names another live case must not replace the
    /// admin's earlier decision on that case.
    #[test]
    fn a_crafted_kanban_approval_cannot_replace_an_earlier_decision_on_another_case() {
        let conn = db();
        let victim_request = signed(
            AGENT,
            31402,
            100,
            vec![tag(&["d", VICTIM_CASE])],
            r#"{"fields":{}}"#,
        );
        ingest(&conn, &victim_request).unwrap();
        let earlier = decision(200, VICTIM_CASE, &victim_request.id);
        ingest(&conn, &earlier).expect("the admin's decision on the victim case");

        // The member's kanban request that reuses the victim case's `d`: the
        // relay admits it from any member, and its projection leaves the
        // victim case alone (another author).
        let crafted = crafted_kanban_request(300, VICTIM_CASE);
        ingest(&conn, &crafted).expect("a member may ask for a kanban approval");
        let held = conn
            .query_row(
                "SELECT nostr_event_id FROM broker_cases WHERE id = ?1",
                [VICTIM_CASE],
                |r| r.get::<_, String>(0),
            )
            .unwrap();
        assert_eq!(held, victim_request.id, "the case keeps its own request");

        // The fixed builder will not decide a request outside the kanban
        // namespace...
        assert!(matches!(
            block_on(nostr_bbs_core::create_card_approval_response_signer(
                &prf_signer(ADMIN),
                &crafted,
                true
            )),
            Err(nostr_bbs_core::KanbanError::RequestOutsideKanbanNamespace)
        ));
        // ...but the relay must hold without it: this is the decision the
        // builder produced before (it copied the request's `d`), as an older
        // client or a script would still sign it.
        let crafted_approval = signed(
            ADMIN,
            31403,
            400,
            vec![
                tag(&["d", VICTIM_CASE]),
                tag(&["e", &crafted.id]),
                tag(&["k", "30302"]),
            ],
            r#"{"action":"approve"}"#,
        );
        let refused = ingest(&conn, &crafted_approval);
        assert!(
            stored_ids(&conn).contains(&earlier.id),
            "the earlier decision on the victim case survives (ingest said {refused:?})"
        );
        assert_eq!(refused, Err("blocked: decision_request_not_case_request"));
        assert!(!stored_ids(&conn).contains(&crafted_approval.id));

        // The second case: the same member's genuine kanban request, decided
        // by the same admin key through the builder, is admitted and leaves
        // the victim case's decision alone.
        let card = nostr_bbs_core::KanbanCard {
            id: "c1".into(),
            pubkey: prf_signer(MEMBER).public_key().to_string(),
            d_tag: "card1".into(),
            board: BOARD.into(),
            title: "Fix the gate".into(),
            description: String::new(),
            column: "doing".into(),
            rank: 0,
            assignees: vec![],
            due: None,
            zone: None,
            pending_move: None,
            deleted: false,
            created_at: 1,
        };
        let genuine = block_on(nostr_bbs_core::create_card_approval_request_signer(
            &prf_signer(MEMBER),
            &card,
            "done",
            "ready",
        ))
        .unwrap();
        ingest(&conn, &genuine).unwrap();
        let approval = block_on(nostr_bbs_core::create_card_approval_response_signer(
            &prf_signer(ADMIN),
            &genuine,
            true,
        ))
        .unwrap();
        assert_eq!(ingest(&conn, &approval), Ok(()));
        let stored = stored_ids(&conn);
        assert!(
            stored.contains(&approval.id),
            "the genuine approval is stored"
        );
        assert!(
            stored.contains(&earlier.id),
            "and the victim's decision is still there"
        );
    }

    /// A decision that could project is admitted exactly as before: the
    /// admin may still re-decide a case (replacing their own decision on it),
    /// and a `request`-marked `e` binds as the projection reads it.
    #[test]
    fn a_decision_that_cites_its_cases_request_is_admitted() {
        let conn = db();
        let request = signed(AGENT, 31402, 100, vec![tag(&["d", VICTIM_CASE])], "{}");
        ingest(&conn, &request).unwrap();
        let first = decision(200, VICTIM_CASE, &request.id);
        assert_eq!(ingest(&conn, &first), Ok(()));
        let marked = signed(
            ADMIN,
            31403,
            300,
            vec![
                tag(&["d", VICTIM_CASE]),
                tag(&["e", &"f".repeat(64)]),
                tag(&["e", &request.id, "", "request"]),
            ],
            r#"{"action":"reject"}"#,
        );
        assert_eq!(ingest(&conn, &marked), Ok(()));
        assert_eq!(stored_ids(&conn), vec![marked.id.clone()]);
    }

    /// Refused before storage, so nothing is evicted: a decision on a case
    /// that does not exist, one that cites no request, one whose
    /// `request`-marked `e` names another request, and one that names no
    /// case at all.
    #[test]
    fn a_decision_that_cannot_project_is_refused_before_storage() {
        let conn = db();
        let request = signed(AGENT, 31402, 100, vec![tag(&["d", VICTIM_CASE])], "{}");
        ingest(&conn, &request).unwrap();
        let earlier = decision(200, VICTIM_CASE, &request.id);
        ingest(&conn, &earlier).unwrap();

        let refusals = [
            (
                decision(300, "urn:case:none", &request.id),
                "blocked: decision_case_missing",
            ),
            (
                signed(ADMIN, 31403, 300, vec![tag(&["d", VICTIM_CASE])], "{}"),
                "blocked: decision_cites_no_request",
            ),
            (
                signed(
                    ADMIN,
                    31403,
                    300,
                    vec![
                        tag(&["d", VICTIM_CASE]),
                        tag(&["e", &request.id]),
                        tag(&["e", &"a".repeat(64), "", "request"]),
                    ],
                    "{}",
                ),
                "blocked: decision_request_not_case_request",
            ),
            (
                signed(ADMIN, 31403, 300, vec![tag(&["e", &request.id])], "{}"),
                "invalid: decision names no case (missing d tag)",
            ),
        ];
        for (event, reason) in refusals {
            assert_eq!(ingest(&conn, &event), Err(reason));
        }
        assert_eq!(stored_ids(&conn), vec![earlier.id]);
    }

    /// A requester who re-posts their request moves the case to the new
    /// event; a decision citing the replaced one could no longer project, so
    /// it is refused, and one citing the live request is admitted.
    #[test]
    fn a_decision_citing_a_replaced_request_is_refused() {
        let conn = db();
        let old = signed(AGENT, 31402, 100, vec![tag(&["d", VICTIM_CASE])], "{}");
        ingest(&conn, &old).unwrap();
        let new = signed(
            AGENT,
            31402,
            150,
            vec![tag(&["d", VICTIM_CASE])],
            r#"{"v":2}"#,
        );
        ingest(&conn, &new).unwrap();
        assert_eq!(
            lookup(&conn, VICTIM_CASE),
            CaseRequest::Held(Some(new.id.clone()))
        );
        assert_eq!(
            ingest(&conn, &decision(200, VICTIM_CASE, &old.id)),
            Err("blocked: decision_request_not_case_request")
        );
        assert_eq!(ingest(&conn, &decision(201, VICTIM_CASE, &new.id)), Ok(()));
    }

    /// The pure rule on its own: an unanswered lookup refuses retryably, a
    /// case holding no request refuses, and a supersession or another kind is
    /// not this gate's business (`supersession_ingest_refusal` binds those).
    #[test]
    fn the_pure_rule_fails_closed_and_leaves_supersessions_to_their_gate() {
        let response = decision(1, VICTIM_CASE, &"r".repeat(64));
        let refusal = response_binding_refusal(&response, &CaseRequest::Unanswered).unwrap();
        assert!(refusal.starts_with("error:"), "{refusal}");
        assert_eq!(
            response_binding_refusal(&response, &CaseRequest::Held(None)),
            Some("blocked: decision_request_not_case_request")
        );
        assert_eq!(
            response_binding_refusal(&response, &CaseRequest::Held(Some("r".repeat(64)))),
            None
        );

        let supersession = signed(
            ADMIN,
            31403,
            1,
            vec![
                tag(&["d", VICTIM_CASE]),
                tag(&["e", &"b".repeat(64), "", "supersedes"]),
            ],
            r#"{"action":"reject"}"#,
        );
        assert!(!binds_by_request(&supersession));
        assert_eq!(
            response_binding_refusal(&supersession, &CaseRequest::NoCase),
            None
        );
        let request = signed(AGENT, 31402, 1, vec![tag(&["d", VICTIM_CASE])], "{}");
        assert!(!binds_by_request(&request));
    }

    /// The gate runs in the EVENT handler before `save_event`: after it, the
    /// eviction would already have happened.
    #[test]
    fn the_handler_checks_the_binding_before_it_stores() {
        let src = include_str!("nip_handlers.rs");
        let gate = src
            .find("super::decision_binding::response_binding_refusal(&event, &held)")
            .expect("the handler calls the binding gate");
        let save = src
            .find("let stored = self.save_event(&event, treatment).await;")
            .expect("the handler saves");
        assert!(gate < save, "the binding gate must run before storage");
    }

    fn prf_signer(secret: [u8; 32]) -> nostr_bbs_core::PrfSigner {
        let secret = nostr_bbs_core::keys::SecretKey::from_bytes(secret).unwrap();
        let public = secret.public_key();
        nostr_bbs_core::PrfSigner::new(nostr_bbs_core::keys::Keypair { secret, public })
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTAB)
        }
        static VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: the vtable's functions ignore the null data pointer.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTAB)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }
}
