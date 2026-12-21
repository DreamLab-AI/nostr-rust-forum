//! Review 17 (`r17-review-2026-12-21.md`): a deliberate removal is also a
//! fact the relay must honour.
//!
//! A governance event that has taken effect is evidence whose signed form
//! stays recoverable and verifiable while its effect stands (review r13). Its
//! counterpart: nothing automatic (the envelope repair, the backfill, a
//! re-broadcast) may bring back what a moderator removed or what a signer
//! replaced. Each test here was written from the review's description of a
//! finding, over the relay's SQLite harness and the real SQL constants, and
//! failed at `7839fc7e`.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use rusqlite::params;

use super::decision_gate::{self, GovernanceIo};
use super::governance_evidence_tests::{appeal, decided, supersession, Repairer};
use super::governance_harness::{
    block_on, d1_batch, decide, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER,
};
use super::nip_handlers::decision_id_for_event;
use super::{appeal_gate, supersession_gate};

const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;

/// Long after every fixture's events: the repair's minimum age has passed.
const LATER: u64 = 10_000;

fn kind5(secret: [u8; 32], tags: Vec<Vec<String>>) -> NostrEvent {
    sign(secret, 5, 1_000, tags, "")
}

fn kept(relay: &Relay, event: &NostrEvent) -> Option<String> {
    relay
        .conn
        .query_row(
            "SELECT signed_event FROM broker_decisions WHERE decision_id = ?1",
            [decision_id_for_event(&event.id)],
            |r| r.get(0),
        )
        .unwrap()
}

/// A decision in force with no stored envelope (an isolate lost after the
/// projection), signed at `at`.
fn orphan_at(at: u64) -> (Relay, NostrEvent) {
    let (relay, request) = Relay::with_case("open", None);
    let decision = decide(DECIDER, at, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    assert!(block_on(decision_gate::claim(&relay, &decision, &admitted)).unwrap());
    assert!(!relay.stored(&decision.id));
    (relay, decision)
}

// ── R17-1: a moderator's removal is never undone by the repair ──────────────

/// R17-1: the report "delete" ran its redaction as a separate step that
/// carried on when it failed; the event was then tombstoned and deleted while
/// its row kept the full content, and the repair (which ignored tombstones)
/// re-stored and re-broadcast it. The repair now honours the tombstones on
/// its own, whatever the route did.
#[test]
fn r17_1_a_moderated_decision_is_not_republished_when_the_redaction_did_not_land() {
    let (relay, _, decision) = decided();
    // The route as it was, with the redaction failed: tombstone, then DELETE.
    for sql in [
        crate::TOMBSTONE_EVENT_ROW_SQL,
        crate::TOMBSTONE_EVENT_ROW_ADDRESS_SQL,
    ] {
        relay.conn.execute(sql, params![decision.id, 900]).unwrap();
    }
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&decision.id])
        .unwrap();
    assert!(
        kept(&relay, &decision).unwrap().contains("the grant holds"),
        "the row still holds the content (the redaction did not land)"
    );
    let repair = Repairer::new(&relay);
    let report = repair.run(LATER);
    assert_eq!(
        report.restored, 0,
        "the repair re-published a decision a moderator removed"
    );
    assert!(!relay.stored(&decision.id));
    assert!(repair.announced.borrow().is_empty());

    // Either tombstone alone suffices: the id's (under its author) …
    let (relay, _, decision) = decided();
    relay
        .conn
        .execute(crate::TOMBSTONE_EVENT_ROW_SQL, params![decision.id, 900])
        .unwrap();
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&decision.id])
        .unwrap();
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 0, "id tombstone");
    // … or the address's, covering the decision's `created_at`.
    let (relay, _, decision) = decided();
    relay
        .conn
        .execute(
            crate::TOMBSTONE_EVENT_ROW_ADDRESS_SQL,
            params![decision.id, 900],
        )
        .unwrap();
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&decision.id])
        .unwrap();
    assert_eq!(
        Repairer::new(&relay).run(LATER).restored,
        0,
        "address tombstone"
    );
    // A tombstone under someone else's key blocks nothing (an id commits to
    // its author): the orphan is still restored.
    let (relay, _, decision) = decided();
    relay
        .conn
        .execute(
            crate::DELETED_EVENT_INSERT_SQL,
            params![decision.id, pubkey(AGENT), 900],
        )
        .unwrap();
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&decision.id])
        .unwrap();
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 1);
}

/// R17-1 (defence in depth): a row that carries a removal record, or whose
/// content was cleared, is never restored, even if its text still parses as
/// an event with content.
#[test]
fn r17_1_a_row_with_a_removal_record_or_cleared_content_is_never_restored() {
    for (name, edit) in [
        (
            "removal record beside the content",
            "UPDATE broker_decisions SET signed_event = json_set(signed_event, '$.removed', \
             json('{\"by\":\"admin\",\"at\":900,\"route\":\"report-delete\"}'))",
        ),
        (
            "content cleared",
            "UPDATE broker_decisions SET signed_event = json_remove(signed_event, '$.content')",
        ),
    ] {
        let (relay, decision) = orphan_at(100);
        relay.conn.execute(edit, []).unwrap();
        let report = Repairer::new(&relay).run(LATER);
        assert_eq!(report.restored, 0, "{name}: restored");
        assert!(!relay.stored(&decision.id), "{name}");
    }
}

fn tombstones(relay: &Relay) -> (i64, i64) {
    let n = |sql: &str| relay.conn.query_row(sql, [], |r| r.get(0)).unwrap();
    (
        n("SELECT count(*) FROM deleted_events"),
        n("SELECT count(*) FROM deleted_addresses"),
    )
}

/// R17-1, the route: a moderator's removal of a decision is one batch. If
/// the redaction fails the whole batch rolls back (nothing deleted or
/// tombstoned); if the redaction changes nothing, the tombstones and the
/// DELETE, each guarded on the row recording the removal, change nothing
/// either; otherwise all of it lands.
#[test]
fn r17_1_a_decision_removal_is_one_batch_that_lands_whole_or_not_at_all() {
    use crate::governance_evidence::{decision_removal_statements, redacted_envelope};
    let (relay, _, decision) = decided();
    let record = redacted_envelope(&decision, "admin", 900, "report-delete");

    // A D1 error inside the batch: the redaction fails.
    relay
        .conn
        .execute_batch(
            "CREATE TRIGGER fail_redaction BEFORE UPDATE ON broker_decisions \
             BEGIN SELECT RAISE(ABORT, 'D1_ERROR: storage operation exceeded timeout'); END",
        )
        .unwrap();
    assert!(d1_batch(
        &relay.conn,
        decision_removal_statements(&decision.id, &record, 900)
    )
    .is_err());
    assert!(
        relay.stored(&decision.id),
        "deleted though the redaction failed"
    );
    assert!(kept(&relay, &decision).unwrap().contains("the grant holds"));
    assert_eq!(tombstones(&relay), (0, 0));
    relay
        .conn
        .execute_batch("DROP TRIGGER fail_redaction")
        .unwrap();

    // The DELETE on its own never removes a decision whose row keeps content.
    assert_eq!(
        relay
            .conn
            .execute(
                crate::governance_evidence::DECISION_REMOVAL_DELETE_SQL,
                [&decision.id, &record]
            )
            .unwrap(),
        0
    );

    // The redaction changes nothing (the row's kept event is another's): the
    // rest of the batch changes nothing either.
    let original = kept(&relay, &decision).unwrap();
    relay
        .conn
        .execute(
            "UPDATE broker_decisions SET signed_event = json_set(signed_event, '$.id', ?1) \
             WHERE decision_id = ?2",
            params!["f".repeat(64), decision_id_for_event(&decision.id)],
        )
        .unwrap();
    let changed = d1_batch(
        &relay.conn,
        decision_removal_statements(&decision.id, &record, 900),
    )
    .unwrap();
    assert_eq!(changed, vec![0, 0, 0, 0]);
    assert!(relay.stored(&decision.id));
    assert_eq!(tombstones(&relay), (0, 0));
    relay
        .conn
        .execute(
            "UPDATE broker_decisions SET signed_event = ?1 WHERE decision_id = ?2",
            params![original, decision_id_for_event(&decision.id)],
        )
        .unwrap();

    // The removal lands whole.
    let changed = d1_batch(
        &relay.conn,
        decision_removal_statements(&decision.id, &record, 900),
    )
    .unwrap();
    assert_eq!(changed, vec![1, 1, 1, 1]);
    assert!(!relay.stored(&decision.id));
    assert!(!kept(&relay, &decision).unwrap().contains("the grant holds"));
    assert_eq!(tombstones(&relay), (1, 1));
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 0);
}

// ── R17-2: "replaced" is read from the rows, not from `events` ──────────────

/// R17-2: D approves (D1), then supersedes their own decision (S), which by
/// design prunes D1's envelope. A moderator removes S for its content (the
/// redaction lands; no tombstone is needed for this test). The repair used to
/// see no newer 31403 by D stored, re-store D1 and broadcast it: the address
/// (31403, D, case) then served the superseded approval as D's current one.
#[test]
fn r17_2_removing_a_newer_decision_never_resurrects_the_superseded_one() {
    let (relay, _, d1) = decided();
    let s = supersession(DECIDER, 200, &d1);
    let admitted = block_on(supersession_gate::admit(&relay, &s))
        .unwrap()
        .unwrap();
    block_on(supersession_gate::store_and_project(&relay, &s, &admitted)).unwrap();
    assert!(!relay.stored(&d1.id), "the store pruned D1 by design");
    let record = crate::governance_evidence::redacted_envelope(&s, "admin", 900, "report-delete");
    relay
        .conn
        .execute(
            crate::governance_evidence::REDACT_DECISION_SQL,
            params![s.id, record],
        )
        .unwrap();
    relay
        .conn
        .execute("DELETE FROM events WHERE id = ?1", [&s.id])
        .unwrap();
    let repair = Repairer::new(&relay);
    let report = repair.run(LATER);
    assert_eq!(
        report.restored, 0,
        "the superseded decision was re-stored as the head of its address"
    );
    assert!(!relay.stored(&d1.id));
    assert!(repair.announced.borrow().is_empty());
    assert_eq!(relay.state(), "superseded");
    // D1 stays evidence: its row keeps the full signed event.
    assert!(kept(&relay, &d1).unwrap().contains("the grant holds"));

    // The same after a database reset: nothing of D's is restored but S's
    // redacted record, which is not restorable.
    relay.conn.execute("DELETE FROM events", []).unwrap();
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 0);
}

// ── R17-4: every request a decision cites is evidence ──────────────────────

/// R17-4: a case decided on R1 is reopened by an appeal; its author re-posts
/// R2, which the case takes. The prune then removed R1, the request the
/// standing first-order decision cites (its `e` tag).
#[test]
fn r17_4_a_repost_on_a_reopened_case_never_prunes_the_request_the_decisions_cite() {
    let (relay, r1, decision) = decided();
    let p = appeal(200, "appeal:one", &decision);
    let admitted = block_on(appeal_gate::admit(&relay, &p)).unwrap().unwrap();
    block_on(appeal_gate::project_and_store(&relay, &p, &admitted)).unwrap();
    assert_eq!(relay.state(), "reopened");
    let r2 = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        300,
        vec![tag(&["d", CASE])],
        r#"{"fields":{"v":2}}"#,
    );
    block_on(GovernanceIo::store_event(&relay, &r2));
    // The upsert takes R2; the handler prunes again (the store's own prune).
    relay
        .conn
        .execute(
            "UPDATE broker_cases SET nostr_event_id = ?1 WHERE id = ?2",
            params![r2.id, CASE],
        )
        .unwrap();
    block_on(GovernanceIo::store_event(&relay, &r2));
    assert!(
        relay.stored(&r1.id),
        "the request a standing decision cites was pruned"
    );
    assert!(relay.stored(&r2.id));
    // And no kind-5 may remove it either.
    let gate = super::governance_deletion::tests::gate;
    assert_eq!(
        gate(&relay.conn, &kind5(AGENT, vec![tag(&["e", &r1.id])])),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
}

// ── R17-5: rows that never verify cannot starve the repair ─────────────────

/// R17-5: the repair re-read the newest 25 candidates on every run with no
/// memory of failures, so 25 rows that never verify, newer than a real
/// orphan, kept it from ever being restored.
#[test]
fn r17_5_rows_that_never_verify_cannot_starve_the_repair() {
    let (relay, decision) = orphan_at(100);
    for i in 0..super::envelope_repair::REPAIR_BATCH as u64 {
        // Distinct 16-digit prefixes, so distinct decision ids.
        let id = format!("{:016x}{}", 0xc0de_0000 + i, "0".repeat(48));
        let signer = format!("{:064x}", 0xbeef_0000 + i);
        let event = serde_json::json!({
            "id": id, "pubkey": signer, "created_at": 500 + i, "kind": 31403,
            "tags": [["d", CASE]], "content": "corrupt", "sig": "00".repeat(64),
        });
        relay
            .conn
            .execute(
                "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, \
                 decided_at, signed_event) VALUES (?1, ?2, 'approve', ?3, ?4, ?5)",
                params![
                    decision_id_for_event(&id),
                    CASE,
                    signer,
                    (500 + i) as i64,
                    event.to_string()
                ],
            )
            .unwrap();
    }
    let repair = Repairer::new(&relay);
    for _ in 0..3 {
        repair.run(LATER);
    }
    assert!(
        relay.stored(&decision.id),
        "the real orphan was never reached"
    );
}

// ── R17-6: the deleter's statements carry the predicate ─────────────────────

/// R17-6: the kind-5 protection ran in the gate, and `process_deletion`'s
/// deletes ran several awaits later, unguarded: a request or decision that
/// took effect in between was deleted and tombstoned. Each of the deleter's
/// statements now refuses evidence itself; an ordinary event still goes.
#[test]
fn r17_6_the_kind5_deleter_cannot_remove_evidence_whatever_happened_since_the_gate() {
    use super::governance_deletion::{
        KIND5_DELETE_ADDRESS_SQL, KIND5_DELETE_ANY_SQL, KIND5_DELETE_OWN_SQL,
        KIND5_DELETE_REPLACEABLE_SQL, KIND5_TOMBSTONE_ADDRESS_SQL,
        KIND5_TOMBSTONE_EVENT_ADDRESS_SQL, KIND5_TOMBSTONE_ID_SQL,
    };
    use crate::TOMBSTONE_OWN_EVENT_ROW_ADDRESS_SQL as KIND5_TOMBSTONE_OWN_EVENT_ADDRESS_SQL;
    // The gate has passed; then the request and the decision took effect.
    let (relay, request, decision) = decided();
    let c = &relay.conn;
    for e in [&request, &decision] {
        assert_eq!(c.execute(KIND5_DELETE_ANY_SQL, [&e.id]).unwrap(), 0);
        assert_eq!(
            c.execute(KIND5_DELETE_OWN_SQL, params![e.id, e.pubkey])
                .unwrap(),
            0
        );
        assert_eq!(
            c.execute(
                KIND5_DELETE_ADDRESS_SQL,
                params![e.kind as i64, e.pubkey, CASE, 10_000]
            )
            .unwrap(),
            0
        );
        c.execute(KIND5_TOMBSTONE_ID_SQL, params![e.id, e.pubkey, 900])
            .unwrap();
        c.execute(KIND5_TOMBSTONE_EVENT_ADDRESS_SQL, params![e.id, 900])
            .unwrap();
        c.execute(
            KIND5_TOMBSTONE_OWN_EVENT_ADDRESS_SQL,
            params![e.id, 900, e.pubkey],
        )
        .unwrap();
        c.execute(
            KIND5_TOMBSTONE_ADDRESS_SQL,
            params![e.kind as i64, e.pubkey, CASE, 900],
        )
        .unwrap();
        assert!(relay.stored(&e.id), "kind {} was deleted", e.kind);
    }
    let tombstones: i64 = c
        .query_row(
            "SELECT (SELECT count(*) FROM deleted_events) + (SELECT count(*) FROM deleted_addresses)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tombstones, 0, "evidence was tombstoned");
    // An orphan's id (not stored) is not tombstoned either.
    let (relay, orphan) = orphan_at(100);
    relay
        .conn
        .execute(
            KIND5_TOMBSTONE_ID_SQL,
            params![orphan.id, orphan.pubkey, 900],
        )
        .unwrap();
    assert_eq!(
        relay
            .conn
            .query_row("SELECT count(*) FROM deleted_events", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );

    // Neighbours: ordinary events still go, with their tombstones.
    let (relay, _, _) = decided();
    let c = &relay.conn;
    let note = sign(AGENT, 1, 10, vec![], "a note");
    let article = sign(AGENT, 30023, 10, vec![tag(&["d", "post"])], "text");
    let profile = sign(AGENT, 0, 10, vec![], "{}");
    for e in [&note, &article, &profile] {
        block_on(GovernanceIo::store_event(&relay, e));
    }
    c.execute(KIND5_TOMBSTONE_ID_SQL, params![note.id, note.pubkey, 900])
        .unwrap();
    assert_eq!(
        c.execute(KIND5_DELETE_OWN_SQL, params![note.id, note.pubkey])
            .unwrap(),
        1
    );
    c.execute(
        KIND5_TOMBSTONE_ADDRESS_SQL,
        params![30023, article.pubkey, "post", 900],
    )
    .unwrap();
    assert_eq!(
        c.execute(
            KIND5_DELETE_ADDRESS_SQL,
            params![30023, article.pubkey, "post", 900]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        c.execute(
            KIND5_DELETE_REPLACEABLE_SQL,
            params![0, profile.pubkey, 900]
        )
        .unwrap(),
        1
    );
    let (ids, addresses): (i64, i64) = c
        .query_row(
            "SELECT (SELECT count(*) FROM deleted_events), (SELECT count(*) FROM deleted_addresses)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((ids, addresses), (1, 1));
}

// ── R17-7: supersession and appeal targets are full canonical ids ───────────

/// R17-7: a supersession's `supersedes` target was resolved by its first 16
/// characters and never checked as a full id, so a target spelled as the
/// decision's first 16 hex digits and 48 other characters was admitted and
/// projected, naming no event.
#[test]
fn r17_7_a_supersession_target_must_be_the_full_canonical_id_of_the_decision() {
    let (relay, _, decision) = decided();
    let named = |target: &str| {
        sign(
            DECIDER,
            governance::KIND_ACTION_RESPONSE,
            200,
            vec![tag(&["d", CASE]), tag(&["e", target, "", "supersedes"])],
            r#"{"action":"reject","reasoning":"the grant was withdrawn"}"#,
        )
    };
    let prefix = &decision.id[..16];
    for target in [
        format!("{prefix}{}", "f".repeat(48)), // canonical, but another id
        format!("{prefix}{}", "Z".repeat(48)), // not hex
        decision.id.to_uppercase(),            // not lower case
        prefix.to_string(),                    // the short form
    ] {
        let answer = block_on(supersession_gate::admit(&relay, &named(&target)));
        assert!(
            answer.is_err(),
            "a supersession naming {target} was admitted"
        );
    }
    // The full id is admitted.
    assert!(matches!(
        block_on(supersession_gate::admit(&relay, &named(&decision.id))),
        Ok(Some(_))
    ));
}

/// R17-7: the same for an appeal's `appeal`-marked target.
#[test]
fn r17_7_an_appeal_target_must_be_the_full_canonical_id_of_the_decision() {
    let (relay, _, decision) = decided();
    let prefix = &decision.id[..16];
    for target in [
        format!("{prefix}{}", "f".repeat(48)),
        decision.id.to_uppercase(),
        prefix.to_string(),
    ] {
        let mut cited = decision.clone();
        cited.id = target.clone();
        let p = appeal(200, "appeal:one", &cited);
        assert!(
            block_on(appeal_gate::admit(&relay, &p)).is_err(),
            "an appeal citing {target} was admitted"
        );
    }
    let p = appeal(200, "appeal:one", &decision);
    assert!(matches!(
        block_on(appeal_gate::admit(&relay, &p)),
        Ok(Some(_))
    ));
}

/// R17-7 (the 64-bit row key): decision rows are keyed by `dec-` and the
/// first 16 hex digits of the event id. A second decision whose id shares
/// that prefix cannot overwrite the first: its projection fails (the key is
/// taken), so it is refused and nothing changes. A characterisation of the
/// residual risk recorded in ADR-2010, not a regression test.
#[test]
fn r17_7_a_decision_id_collision_is_refused_and_overwrites_nothing() {
    let (relay, request) = Relay::with_case("open", None);
    let decision = decide(DECIDER, 100, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    // Another event's row already holds this key (a 64-bit collision).
    relay
        .conn
        .execute(
            "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, decided_at) \
             VALUES (?1, ?2, 'reject', ?3, 1)",
            params![decision_id_for_event(&decision.id), CASE, pubkey(AGENT)],
        )
        .unwrap();
    assert!(block_on(decision_gate::project_and_store(
        &relay, &decision, &admitted
    ))
    .is_err());
    assert!(!relay.stored(&decision.id));
    assert_eq!(relay.state(), "open");
    let (outcome, signer): (String, String) = relay
        .conn
        .query_row(
            "SELECT outcome, broker_pubkey FROM broker_decisions WHERE decision_id = ?1",
            [decision_id_for_event(&decision.id)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (outcome.as_str(), signer),
        ("reject", pubkey(AGENT)),
        "the colliding row was overwritten"
    );
}

// ── R17-9: a missing column degrades only what needs it ─────────────────────

/// R17-9: the kind-5 gate's lookup by id read `broker_decisions.signed_event`,
/// so on a database where that column was never added every kind-5 by `e`
/// was refused relay-wide with a retryable error. It now falls back to a
/// lookup without the column (a decision row is then matched by its key).
#[test]
fn r17_9_without_the_signed_event_column_a_kind5_by_id_is_still_judged() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for ddl in [
        crate::BROKER_CASES_CREATE_SQL,
        // `0002`'s table: no `superseded_by`, no `signed_event`.
        "CREATE TABLE broker_decisions (decision_id TEXT PRIMARY KEY NOT NULL, \
         case_id TEXT NOT NULL, outcome TEXT NOT NULL, outcome_detail TEXT, \
         broker_pubkey TEXT NOT NULL, reasoning TEXT NOT NULL DEFAULT '', \
         prior_decision_id TEXT, decided_at INTEGER NOT NULL)",
        crate::GOVERNANCE_RECEIPTS_CREATE_SQL,
        crate::EVENTS_CREATE_SQL,
        super::KANBAN_MOVE_APPROVALS_CREATE_SQL,
    ] {
        conn.execute(ddl, []).unwrap();
    }
    let note = sign(AGENT, 1, 10, vec![], "a note");
    conn.execute(
        "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
         VALUES (?1, ?2, 10, 1, '[]', 'a note', ?3)",
        params![note.id, note.pubkey, note.sig],
    )
    .unwrap();
    let gate = super::governance_deletion::tests::gate;
    assert_eq!(
        gate(&conn, &kind5(AGENT, vec![tag(&["e", &note.id])])),
        None,
        "a member's deletion of their own note was refused"
    );
    // A decision row (not stored) is still protected, by its key.
    let decision_event = "ab".repeat(32);
    conn.execute(
        "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, decided_at) \
         VALUES (?1, ?2, 'approve', ?3, 1)",
        params![
            decision_id_for_event(&decision_event),
            CASE,
            pubkey(DECIDER)
        ],
    )
    .unwrap();
    assert_eq!(
        gate(&conn, &kind5(DECIDER, vec![tag(&["e", &decision_event])])),
        Some(governance::GOVERNANCE_EVENT_PROTECTED)
    );
}

// ── R17-10: a reset does not re-broadcast the past ──────────────────────────

/// R17-10: after a database reset every kept decision was re-stored and
/// broadcast to every subscriber over the following ticks. A decision older
/// than the broadcast bound is now restored silently (served to any REQ, sent
/// to no live subscription); a recent orphan is still announced once.
#[test]
fn r17_10_after_a_reset_old_decisions_are_restored_without_a_broadcast() {
    let (relay, _, decision) = decided();
    relay.conn.execute("DELETE FROM events", []).unwrap();
    let repair = Repairer::new(&relay);
    let report = repair.run(100 + 30 * 86_400);
    assert_eq!(report.restored, 1);
    assert!(relay.stored(&decision.id));
    assert!(
        repair.announced.borrow().is_empty(),
        "a month-old decision was broadcast to every subscriber"
    );
    // A fresh orphan (an isolate lost minutes ago) is still announced.
    let (relay, decision) = orphan_at(100);
    let repair = Repairer::new(&relay);
    repair.run(1_000);
    assert_eq!(*repair.announced.borrow(), vec![decision.id.clone()]);
}

// ── Item 8: a kanban approval that admitted a move is evidence ──────────────

/// A kanban 31403 from before KF-37 (a random `d`, so no decision row) whose
/// approval admitted a card move, recorded in `kanban_move_approvals`, could
/// be removed by kind-5, NIP-40 expiry and the purge. It gates a board action
/// that took effect, so it is evidence like any decision in force; so is the
/// request it approved.
#[test]
fn item8_a_kanban_approval_that_admitted_a_move_is_evidence() {
    let relay = Relay::new();
    let request = sign(
        AGENT,
        governance::KIND_ACTION_REQUEST,
        50,
        vec![tag(&["d", "kanban-legacy-req"]), tag(&["k", "30302"])],
        "{}",
    );
    let approval = sign(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        60,
        vec![tag(&["d", "kanban-random-7f3a"]), tag(&["e", &request.id])],
        APPROVE,
    );
    let unspent = sign(
        DECIDER,
        governance::KIND_ACTION_RESPONSE,
        61,
        vec![tag(&["d", "kanban-random-8e4b"]), tag(&["e", &request.id])],
        APPROVE,
    );
    for e in [&request, &approval, &unspent] {
        block_on(GovernanceIo::store_event(&relay, e));
    }
    relay
        .conn
        .execute(
            "INSERT INTO kanban_move_approvals (request_event_id, board, card_d, target_col, \
             decision_event_id, card_event_id, gate_mode, consumed_at) \
             VALUES (?1, 'board', 'card', 'done', ?2, ?3, 'enforce', 70)",
            params![request.id, approval.id, "c".repeat(64)],
        )
        .unwrap();
    let gate = super::governance_deletion::tests::gate;
    for e in [&approval, &request] {
        assert_eq!(
            gate(&relay.conn, &kind5(DECIDER, vec![tag(&["e", &e.id])])),
            Some(governance::GOVERNANCE_EVENT_PROTECTED),
            "kind {} that admitted a move",
            e.kind
        );
    }
    // An approval that admitted nothing is not evidence.
    assert_eq!(
        gate(&relay.conn, &kind5(DECIDER, vec![tag(&["e", &unspent.id])])),
        None
    );
}
