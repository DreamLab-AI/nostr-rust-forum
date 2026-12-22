//! A kind-31402 is acknowledged only when its case holds it.
//!
//! A case belongs to the first request that opens it; a later request with
//! the same `d` takes it only under the case upsert's guard (same author,
//! still undecided, strictly newer: `CASE_UPSERT_SQL`). The relay used to
//! store every admitted request, answer `OK true`, and then run the upsert
//! and discard its result, so a request another publisher's case held was
//! acknowledged as if it had been taken: its publisher believed its case was
//! open while every decision bound to the other request (any registered agent can open a predictable case id, such as VisionClaw's
//! `vc-elev-<slug>`, before the agent that needs it).
//!
//! Now the relay refuses such a request before storage
//! ([`nostr_bbs_core::governance::request_case_refusal`], reason
//! [`nostr_bbs_core::governance::REQUEST_CASE_HELD`]), and, after storing an
//! admitted request, projects it before acknowledging and reads the case
//! back: if two first requests raced past the check and the case took the
//! other one, the stored copy is withdrawn and the same refusal is sent. An
//! `OK false` therefore always means the request is not stored.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance::{self, HeldCase};
use nostr_bbs_core::ontology_governance;
use wasm_bindgen::JsValue;

use super::NostrRelayDO;

/// The case a 31402's `d` names, with what the upsert guard reads: author,
/// state, the request it holds and that request's `created_at` (NULL when the
/// relay no longer stores it). Binds `?1` case id.
pub(crate) const CASE_HOLDER_SQL: &str = "SELECT c.created_by, c.state, c.nostr_event_id, \
     (SELECT e.created_at FROM events e WHERE e.id = c.nostr_event_id) AS request_created_at \
     FROM broker_cases c WHERE c.id = ?1 LIMIT 1";

/// Withdraw a request the relay stored but its case did not take. Binds `?1`
/// event id, `?2` author, so it can remove nothing but that author's row, and
/// nothing a case holds: the case upsert can commit and still report an
/// error, and a request a case holds is evidence (undo audit).
pub(crate) const WITHDRAW_REQUEST_SQL: &str =
    "DELETE FROM events WHERE id = ?1 AND pubkey = ?2 AND kind = 31402 \
     AND NOT EXISTS (SELECT 1 FROM broker_cases WHERE nostr_event_id = ?1)";

/// The reason sent when the case upsert itself failed (the request is withdrawn).
pub(crate) const CASE_NOT_RECORDED: &str =
    "error: the relay could not record the request's case; retry";

/// The reason sent when the case could not be read.
pub(crate) const CASE_LOOKUP_FAILED: &str = "error: could not look up the request's case; retry";

/// An owned [`HeldCase`] as read from the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldRow {
    pub(crate) created_by: String,
    pub(crate) state: String,
    pub(crate) request_id: Option<String>,
    pub(crate) request_created_at: Option<u64>,
}

impl HeldRow {
    fn as_held(&self) -> HeldCase<'_> {
        HeldCase {
            created_by: &self.created_by,
            state: &self.state,
            request_id: self.request_id.as_deref(),
            request_created_at: self.request_created_at,
        }
    }
}

/// What the case lookup answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CaseHolder {
    /// The case exists.
    Held(HeldRow),
    /// No case with that id: the request opens it.
    NoCase,
    /// The database did not answer.
    Unanswered,
}

/// Whether a kind-31402 is checked here: a request for its `d`'s case (not
/// an appeal, which reopens the case its `case` tag names).
pub(crate) fn opens_or_reposts_case(event: &NostrEvent) -> bool {
    event.kind == governance::KIND_ACTION_REQUEST
        && governance::extract_appeal_target(&event.tags).is_none()
}

/// The pre-storage gate: `Some(reason)` refuses the request before storage.
pub(crate) fn request_ingest_refusal(
    event: &NostrEvent,
    case: &CaseHolder,
) -> Option<&'static str> {
    if !opens_or_reposts_case(event) {
        return None;
    }
    // A repeat of the request the case holds is acknowledged whatever it says.
    let refusal = match case {
        CaseHolder::Unanswered => return Some(CASE_LOOKUP_FAILED),
        CaseHolder::NoCase => None,
        CaseHolder::Held(row) if row.request_id.as_deref() == Some(event.id.as_str()) => {
            return None
        }
        CaseHolder::Held(row) => governance::request_case_refusal(event, Some(&row.as_held())),
    };
    refusal.or_else(|| ontology_governance::proposal_expiry_refusal(&event.tags, &event.content))
}

/// The post-projection check: `Some(reason)` when the case, read back after
/// the upsert, does not hold `event` (the request is then withdrawn).
pub(crate) fn request_projection_refusal(
    event: &NostrEvent,
    case: &CaseHolder,
) -> Option<&'static str> {
    if !opens_or_reposts_case(event) {
        return None;
    }
    match case {
        CaseHolder::Held(row) if row.request_id.as_deref() == Some(event.id.as_str()) => None,
        CaseHolder::Held(_) => Some(governance::REQUEST_CASE_HELD),
        CaseHolder::NoCase | CaseHolder::Unanswered => Some(CASE_LOOKUP_FAILED),
    }
}

impl NostrRelayDO {
    /// The case `case_id`, for the request gates.
    pub(crate) async fn case_holder(&self, case_id: &str) -> CaseHolder {
        #[derive(serde::Deserialize)]
        struct Row {
            created_by: String,
            state: String,
            nostr_event_id: Option<String>,
            request_created_at: Option<f64>,
        }
        let Ok(db) = self.env.d1("DB") else {
            return CaseHolder::Unanswered;
        };
        let Ok(stmt) = db
            .prepare(CASE_HOLDER_SQL)
            .bind(&[JsValue::from_str(case_id)])
        else {
            return CaseHolder::Unanswered;
        };
        match stmt.first::<Row>(None).await {
            Ok(Some(row)) => CaseHolder::Held(HeldRow {
                created_by: row.created_by,
                state: row.state,
                request_id: row.nostr_event_id,
                request_created_at: row.request_created_at.map(|t| t as u64),
            }),
            Ok(None) => CaseHolder::NoCase,
            Err(_) => CaseHolder::Unanswered,
        }
    }

    /// After a case has taken a re-posted request, remove the older version(s)
    /// at the same address that the store left because the case still held
    /// one of them (`storage::REQUEST_PRUNE_SQL` never prunes a request a
    /// case holds). Best effort: a failure leaves an older version beside the
    /// newer one, which NIP-33 readers already order.
    pub(crate) async fn prune_replaced_requests(&self, event: &NostrEvent) {
        let Ok(db) = self.env.d1("DB") else {
            return;
        };
        let run = match db.prepare(super::storage::REQUEST_PRUNE_SQL).bind(&[
            JsValue::from_str(&event.id),
            JsValue::from_str(&event.pubkey),
            JsValue::from_f64(event.created_at as f64),
            JsValue::from_f64(event.kind as f64),
            JsValue::from_str(&super::filter::d_tag_value(event)),
        ]) {
            Ok(stmt) => stmt.run().await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = run {
            worker::console_warn!("request {}: replaced versions not pruned: {e}", event.id);
        }
    }

    /// Remove a stored request its case did not take. Best effort: a failure
    /// is logged, and the client is refused either way.
    pub(crate) async fn withdraw_request(&self, event: &NostrEvent) {
        let Ok(db) = self.env.d1("DB") else {
            worker::console_error!("request {} not withdrawn: no database", event.id);
            return;
        };
        let run = match db.prepare(WITHDRAW_REQUEST_SQL).bind(&[
            JsValue::from_str(&event.id),
            JsValue::from_str(&event.pubkey),
        ]) {
            Ok(stmt) => stmt.run().await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = run {
            worker::console_error!("request {} not withdrawn: {e}", event.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::nip_handlers::CASE_UPSERT_SQL;
    use crate::relay_do::receipts::test_support::governance_db;
    use crate::relay_do::storage::{ADDRESSABLE_INSERT_SQL, REQUEST_PRUNE_SQL};
    use nostr_bbs_core::event::{sign_event_deterministic, UnsignedEvent};
    use nostr_bbs_core::keys::signing_key_from_bytes;
    use rusqlite::{params, Connection};

    const VISIONCLAW: [u8; 32] = [0x04; 32];
    const SQUATTER: [u8; 32] = [0x05; 32];
    const CASE: &str = "vc-elev-golden-example";

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn request(secret: [u8; 32], at: u64, d: &str) -> NostrEvent {
        let sk = signing_key_from_bytes(&secret).unwrap();
        sign_event_deterministic(
            UnsignedEvent {
                pubkey: hex::encode(sk.verifying_key().to_bytes()),
                created_at: at,
                kind: 31402,
                tags: vec![tag(&["d", d])],
                content: r#"{"fields":{}}"#.into(),
            },
            &sk,
        )
        .unwrap()
    }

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
        ] {
            conn.execute(alter, []).unwrap();
        }
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        conn
    }

    fn d_of(e: &NostrEvent) -> String {
        nostr_bbs_core::governance::extract_d_tag(&e.tags)
            .unwrap_or(&e.id)
            .to_string()
    }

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
            REQUEST_PRUNE_SQL,
            params![e.id, e.pubkey, e.created_at as i64, e.kind as i64, d],
        )
        .unwrap();
        landed > 0
    }

    fn project(conn: &Connection, r: &NostrEvent) {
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

    /// [`NostrRelayDO::case_holder`] against SQLite: the same statement.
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

    /// The gate, then storage.
    fn admit_and_store(conn: &Connection, e: &NostrEvent) -> Result<(), &'static str> {
        if let Some(reason) = request_ingest_refusal(e, &holder(conn, &d_of(e))) {
            return Err(reason);
        }
        if !store(conn, e) {
            return Err("error: failed to save event");
        }
        Ok(())
    }

    /// Projection and read-back before the OK; a lost race is withdrawn.
    fn project_and_acknowledge(conn: &Connection, e: &NostrEvent) -> Result<(), &'static str> {
        project(conn, e);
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

    /// The relay's EVENT path for a 31402, in the handler's order.
    fn ingest(conn: &Connection, e: &NostrEvent) -> Result<(), &'static str> {
        admit_and_store(conn, e)?;
        project_and_acknowledge(conn, e)
    }

    fn stored(conn: &Connection, id: &str) -> bool {
        conn.query_row("SELECT count(*) FROM events WHERE id = ?1", [id], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
            == 1
    }

    fn held_request(conn: &Connection) -> String {
        conn.query_row(
            "SELECT nostr_event_id FROM broker_cases WHERE id = ?1",
            [CASE],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn a_request_whose_case_another_agent_holds_is_refused_and_not_stored() {
        let conn = db();
        let squat = request(SQUATTER, 100, CASE);
        ingest(&conn, &squat).unwrap();
        let genuine = request(VISIONCLAW, 200, CASE);
        assert_eq!(
            ingest(&conn, &genuine),
            Err("blocked: case_held_by_another_request")
        );
        assert_eq!(
            governance::REQUEST_CASE_HELD,
            "blocked: case_held_by_another_request"
        );
        assert!(!stored(&conn, &genuine.id));
        assert_eq!(held_request(&conn), squat.id, "the case is unchanged");
        assert!(stored(&conn, &squat.id));
    }

    #[test]
    fn the_first_request_opens_the_case_and_a_newer_repost_follows_it() {
        let conn = db();
        let first = request(VISIONCLAW, 100, CASE);
        ingest(&conn, &first).unwrap();
        assert_eq!(held_request(&conn), first.id);
        let repost = request(VISIONCLAW, 200, CASE);
        ingest(&conn, &repost).unwrap();
        assert_eq!(held_request(&conn), repost.id);
        assert!(!stored(&conn, &first.id), "the replaced version is pruned");
    }

    #[test]
    fn a_repost_on_a_decided_case_is_refused_and_the_held_request_survives() {
        let conn = db();
        let first = request(VISIONCLAW, 100, CASE);
        ingest(&conn, &first).unwrap();
        conn.execute("UPDATE broker_cases SET state = 'approved'", [])
            .unwrap();
        let repost = request(VISIONCLAW, 200, CASE);
        assert_eq!(ingest(&conn, &repost), Err(governance::REQUEST_CASE_HELD));
        // Storing it would have pruned the very request the case holds.
        assert!(stored(&conn, &first.id));
        assert!(!stored(&conn, &repost.id));
    }

    #[test]
    fn a_swept_held_request_lets_its_author_repost() {
        let conn = db();
        let first = request(VISIONCLAW, 100, CASE);
        ingest(&conn, &first).unwrap();
        conn.execute("DELETE FROM events WHERE id = ?1", [&first.id])
            .unwrap();
        let repost = request(VISIONCLAW, 50, CASE);
        ingest(&conn, &repost).unwrap();
        assert_eq!(held_request(&conn), repost.id);
    }

    #[test]
    fn a_repeat_of_the_held_request_is_not_refused_by_the_gate() {
        let conn = db();
        let first = request(VISIONCLAW, 100, CASE);
        ingest(&conn, &first).unwrap();
        assert_eq!(request_ingest_refusal(&first, &holder(&conn, CASE)), None);
    }

    /// Nobody is told a proposal has a deadline that the relay will not keep.
    #[test]
    fn a_proposal_whose_expiry_would_be_ignored_is_refused() {
        let proposal = |at: u64, level: Option<&str>, stale_after: &str| {
            let mut e = request(VISIONCLAW, at, CASE);
            e.tags.extend(level.map(|l| tag(&["level", l])));
            e.content = format!(r#"{{"stale_after":{stale_after}}}"#);
            let sk = signing_key_from_bytes(&VISIONCLAW).unwrap();
            sign_event_deterministic(
                UnsignedEvent {
                    pubkey: e.pubkey,
                    created_at: e.created_at,
                    kind: e.kind,
                    tags: e.tags,
                    content: e.content,
                },
                &sk,
            )
            .unwrap()
        };
        let conn = db();
        let gate = |e: &NostrEvent| request_ingest_refusal(e, &holder(&conn, CASE));
        let unreadable = proposal(100, Some("content"), "1791244800.5");
        let no_level = proposal(100, None, "1791244800");
        assert!(gate(&unreadable).is_some_and(|r| r.contains("proposal_expiry_unreadable")));
        assert!(gate(&no_level).is_some_and(|r| r.contains("proposal_level_missing")));
        assert_eq!(gate(&proposal(100, Some("content"), "1791244800")), None);

        // One taken before this rule: a repeat is acknowledged, a re-post is not.
        assert!(store(&conn, &unreadable));
        project(&conn, &unreadable);
        assert_eq!(gate(&unreadable), None);
        assert!(gate(&proposal(101, Some("content"), "null")).is_some());
        // An appeal carries no proposal.
        let mut appeal = no_level.clone();
        appeal.tags.push(tag(&["e", &"5".repeat(64), "", "appeal"]));
        assert_eq!(gate(&appeal), None);
    }

    #[test]
    fn of_two_first_requests_racing_past_the_gate_the_loser_is_withdrawn() {
        let conn = db();
        let a = request(VISIONCLAW, 100, CASE);
        let b = request(SQUATTER, 101, CASE);
        // Both pass the gate before either is projected.
        admit_and_store(&conn, &a).unwrap();
        admit_and_store(&conn, &b).unwrap();
        project_and_acknowledge(&conn, &a).unwrap();
        assert_eq!(
            project_and_acknowledge(&conn, &b),
            Err(governance::REQUEST_CASE_HELD)
        );
        assert!(stored(&conn, &a.id));
        assert!(!stored(&conn, &b.id), "the refused request is not stored");
        assert_eq!(held_request(&conn), a.id);
    }

    #[test]
    fn a_missing_case_table_refuses_before_storage() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        let r = request(VISIONCLAW, 100, CASE);
        assert_eq!(admit_and_store(&conn, &r), Err(CASE_LOOKUP_FAILED));
        assert!(!stored(&conn, &r.id));
    }

    #[test]
    fn the_withdrawal_removes_only_that_authors_request() {
        let conn = db();
        let a = request(VISIONCLAW, 100, CASE);
        ingest(&conn, &a).unwrap();
        let n = conn
            .execute(WITHDRAW_REQUEST_SQL, params![a.id, "someone-else"])
            .unwrap();
        assert_eq!(n, 0);
        assert!(stored(&conn, &a.id));
    }
}
