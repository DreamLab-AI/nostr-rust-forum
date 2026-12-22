//! A moderator's removal of a governance decision stays removed.
//!
//! The report "delete" of a decision redacts its decision row, tombstones it
//! and deletes its envelope in one batch. These tests hold the parts that
//! must survive what comes after: a resend of the original by anyone who kept
//! it, a database reset, and a second moderator removing the same decision.
//! They run over the relay's SQLite harness and the real SQL constants.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::moderation_events::DECISION_REMOVED_BY_MODERATION;

use super::decision_gate;
use super::governance_evidence_tests::{decided, Repairer};
use super::governance_harness::{block_on, d1_batch, decide, Relay, DECIDER};
use super::storage::Stored;
use crate::governance_evidence::{
    decision_removal_statements, redacted_envelope, ROUTE_REPORT_DELETE,
};

const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;

/// Long after every fixture's events: the repair's minimum age has passed.
const LATER: u64 = 10_000;

/// A decision in force with no stored envelope (an isolate lost after the
/// projection, or an envelope a reset removed), signed at `at`.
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

/// The number of id and address tombstones.
fn tombstones(relay: &Relay) -> (i64, i64) {
    let n = |sql: &str| relay.conn.query_row(sql, [], |r| r.get(0)).unwrap();
    (
        n("SELECT count(*) FROM deleted_events"),
        n("SELECT count(*) FROM deleted_addresses"),
    )
}

/// Whether the NIP-09 check the EVENT handler runs refuses `event`
/// (`crate::IS_DELETED_ADDRESSABLE_SQL`, as `is_deleted` binds it for an
/// addressable kind).
fn tombstoned(relay: &Relay, event: &NostrEvent) -> bool {
    let d = nostr_bbs_core::governance::extract_d_tag(&event.tags).unwrap_or("");
    relay
        .conn
        .query_row(
            crate::IS_DELETED_ADDRESSABLE_SQL,
            rusqlite::params![
                event.id,
                event.pubkey,
                event.kind as i64,
                d,
                event.created_at as i64
            ],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        != 0
}

/// What the EVENT handler does with a first-order 31403, in its order, over
/// the harness: the removal refusal, the NIP-09 tombstone check, the decision
/// gate, then project and store.
fn ingest(relay: &Relay, event: &NostrEvent) -> Result<Stored, String> {
    block_on(decision_gate::removed_decision_refusal(relay, event))?;
    if tombstoned(relay, event) {
        return Err("blocked: this event was deleted".into());
    }
    let admitted = block_on(decision_gate::admit(relay, event))?.expect("a first-order decision");
    block_on(decision_gate::project_and_store(relay, event, &admitted))
}

/// The moderator's removal batch for `decision`, as the report route runs it.
fn remove(relay: &Relay, decision: &NostrEvent, by: &str, at: u64) -> Vec<usize> {
    let record = redacted_envelope(decision, by, at, ROUTE_REPORT_DELETE);
    d1_batch(
        &relay.conn,
        decision_removal_statements(&decision.id, &record, at),
    )
    .unwrap()
}

/// An orphan (a decision in force whose envelope is not stored) removed by a
/// moderator used to get no tombstone, because both tombstone statements read
/// `events`; a resend of the original was then admitted as a repeat, stored
/// and broadcast. The tombstones now come from the row's removal record, and
/// the ingest refuses the resend from that record on its own.
#[test]
fn removing_an_orphan_decision_tombstones_it_and_refuses_its_resend() {
    let (relay, decision) = orphan_at(100);
    assert_eq!(remove(&relay, &decision, "admin", 900), vec![1, 1, 1, 0]);
    assert_eq!(tombstones(&relay), (1, 1), "the orphan was not tombstoned");
    assert!(tombstoned(&relay, &decision));
    assert_eq!(
        ingest(&relay, &decision),
        Err(DECISION_REMOVED_BY_MODERATION.to_string())
    );
    assert!(
        !relay.stored(&decision.id),
        "the removed content is served again"
    );
    // The tombstones alone refuse it too (either place suffices).
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &decision)),
        Err(DECISION_REMOVED_BY_MODERATION.to_string())
    );
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 0);
}

/// A database reset empties every tombstone. The removal record in the row
/// survives it, and the ingest reads it: a removed decision resent after a
/// reset is still refused, while a decision no moderator removed is stored
/// again as a repeat.
#[test]
fn a_removed_decision_resent_after_a_reset_is_refused() {
    let (relay, _, decision) = decided();
    assert_eq!(remove(&relay, &decision, "admin", 900), vec![1, 1, 1, 1]);
    relay
        .conn
        .execute_batch(
            "DELETE FROM events; DELETE FROM deleted_events; DELETE FROM deleted_addresses;",
        )
        .unwrap();
    assert_eq!(
        ingest(&relay, &decision),
        Err(DECISION_REMOVED_BY_MODERATION.to_string())
    );
    assert!(!relay.stored(&decision.id));
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 0);

    // Control: a decision in force that nobody removed is a repeat after the
    // reset, and is stored again.
    let (relay, _, kept) = decided();
    relay.conn.execute_batch("DELETE FROM events;").unwrap();
    assert_eq!(ingest(&relay, &kept), Ok(Stored::New));
    assert!(relay.stored(&kept.id));
}

/// The refusal reads the record of this very event: a row whose removal
/// record names another event refuses nothing, and a lookup that fails
/// refuses with a retryable error.
#[test]
fn the_removal_refusal_reads_only_this_events_record() {
    let (relay, _, decision) = decided();
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &decision)),
        Ok(())
    );
    let other = redacted_envelope(&decision, "admin", 900, ROUTE_REPORT_DELETE)
        .replace(&decision.id, &"f".repeat(64));
    relay
        .conn
        .execute("UPDATE broker_decisions SET signed_event = ?1", [other])
        .unwrap();
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &decision)),
        Ok(())
    );
    relay
        .conn
        .execute_batch("ALTER TABLE broker_decisions DROP COLUMN signed_event")
        .unwrap();
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &decision)),
        Err(decision_gate::DECISION_LOOKUP_FAILED.to_string())
    );
    // Another kind is never looked up.
    let request = super::governance_harness::sign(
        DECIDER,
        nostr_bbs_core::governance::KIND_ACTION_REQUEST,
        10,
        vec![],
        "{}",
    );
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &request)),
        Ok(())
    );
}

/// The removal record inside the decision row of `decision`.
fn removed_by(relay: &Relay, decision: &NostrEvent) -> String {
    relay
        .conn
        .query_row(
            "SELECT json_extract(signed_event, '$.removed.by') FROM broker_decisions \
             WHERE decision_id = ?1",
            [super::nip_handlers::decision_id_for_event(&decision.id)],
            |r| r.get(0),
        )
        .unwrap()
}

/// Two moderators removing one decision: the second batch used to match the
/// already-redacted row again and overwrite the first's removal record and
/// attestation. The first removal stands; the second changes nothing.
#[test]
fn a_second_removal_of_the_same_decision_changes_nothing() {
    let (relay, _, decision) = decided();
    assert_eq!(remove(&relay, &decision, "first", 900), vec![1, 1, 1, 1]);
    assert_eq!(remove(&relay, &decision, "second", 901), vec![0, 0, 0, 0]);
    assert_eq!(removed_by(&relay, &decision), "first");
    assert_eq!(tombstones(&relay), (1, 1));
}

/// A signer's kind-5 whose tombstone landed between the ingest's tombstone
/// check and the decision's projection left a decision in force tombstoned
/// under its own signer: the repair then never restored it once its envelope
/// was lost. The kind-5's tombstone statement already refuses evidence that
/// has taken effect, but here the evidence took effect after it. The repair
/// now ignores an id tombstone written no later than the relay accepted the
/// decision; one written after (a deliberate removal) still stands.
#[test]
fn a_kind5_tombstone_written_before_the_decision_took_effect_does_not_block_its_repair() {
    use super::governance_deletion::KIND5_TOMBSTONE_ID_SQL;
    // The harness accepts every receipt at 1.
    for (written_at, restored) in [(1, 1), (900, 0)] {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        if written_at == 1 {
            // Before the projection: the statement's predicate lets it through.
            assert_eq!(
                relay
                    .conn
                    .execute(
                        KIND5_TOMBSTONE_ID_SQL,
                        rusqlite::params![decision.id, decision.pubkey, written_at],
                    )
                    .unwrap(),
                1
            );
        }
        let admitted = block_on(decision_gate::admit(&relay, &decision))
            .unwrap()
            .unwrap();
        block_on(decision_gate::project_and_store(
            &relay, &decision, &admitted,
        ))
        .unwrap();
        if written_at != 1 {
            // A removal after it took effect, as the route wrote it before
            // the removal batch existed.
            relay
                .conn
                .execute(
                    crate::TOMBSTONE_EVENT_ROW_SQL,
                    rusqlite::params![decision.id, written_at],
                )
                .unwrap();
        }
        relay
            .conn
            .execute("DELETE FROM events WHERE id = ?1", [&decision.id])
            .unwrap();
        assert_eq!(
            Repairer::new(&relay).run(LATER).restored,
            restored,
            "tombstone written at {written_at}"
        );
    }
}

/// A resend of an orphan that passed the ingest's removal and tombstone
/// checks, and reaches its store only after a moderator's removal committed,
/// was stored and served again. The store itself now refuses it.
#[test]
fn a_resend_that_a_removal_overtakes_is_not_stored() {
    let (relay, decision) = orphan_at(100);
    assert_eq!(
        block_on(decision_gate::removed_decision_refusal(&relay, &decision)),
        Ok(())
    );
    assert!(!tombstoned(&relay, &decision));
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();

    assert_eq!(remove(&relay, &decision, "admin", 900), vec![1, 1, 1, 0]);

    assert_eq!(
        block_on(decision_gate::project_and_store(
            &relay, &decision, &admitted
        )),
        Err(DECISION_REMOVED_BY_MODERATION.to_string())
    );
    assert!(!relay.stored(&decision.id), "removed content is served");
}

/// The same for a first delivery, removed between its projection and its
/// store. The refused store must not undo the decision: that would delete the
/// row, the only record of the removal, and open the case again.
#[test]
fn a_first_delivery_that_a_removal_overtakes_keeps_the_decision_and_its_removal() {
    let (relay, request) = Relay::with_case("open", None);
    let decision = decide(DECIDER, 100, &request, APPROVE);
    let admitted = block_on(decision_gate::admit(&relay, &decision))
        .unwrap()
        .unwrap();
    assert!(block_on(decision_gate::claim(&relay, &decision, &admitted)).unwrap());
    let state = relay.state();

    assert_eq!(remove(&relay, &decision, "admin", 900), vec![1, 1, 1, 0]);

    assert_eq!(
        block_on(decision_gate::store(&relay, &decision, &admitted, true)),
        Err(DECISION_REMOVED_BY_MODERATION.to_string())
    );
    assert!(!relay.stored(&decision.id));
    assert_eq!(relay.state(), state);
    assert_eq!(removed_by(&relay, &decision), "admin");
    // Nor when the refusal's own read fails: the undo holds the rule itself.
    let decision_gate::AdmittedDecision::Fresh(fresh) = &admitted else {
        panic!("a first delivery");
    };
    let undo = fresh.undo();
    assert!(!block_on(super::decision_gate::GovernanceIo::undo(
        &relay, &undo
    )));
    assert_eq!(removed_by(&relay, &decision), "admin");
}

/// The repair reads a page of rows, then stores them one by one: a removal
/// that commits in between used to be undone by it.
#[test]
fn the_repair_does_not_restore_what_a_removal_took_after_its_page_was_read() {
    let (relay, decision) = orphan_at(100);
    let repair = Repairer::new(&relay);
    *repair.after_read.borrow_mut() = Some(Box::new(|relay| {
        assert_eq!(remove(relay, &decision, "admin", 900), vec![1, 1, 1, 0]);
    }));
    let report = repair.run(LATER);
    assert_eq!((report.scanned, report.restored), (1, 0));
    assert!(!relay.stored(&decision.id), "removed content is served");

    // Control: the same run with nothing in between restores it.
    let (relay, decision) = orphan_at(100);
    assert_eq!(Repairer::new(&relay).run(LATER).restored, 1);
    assert!(relay.stored(&decision.id));
}

/// A deletion that is not a moderator's removal can land in between too; the
/// store does not know of it, so the repair asks again before each row.
#[test]
fn the_repair_asks_again_before_each_row() {
    let (relay, decision) = orphan_at(100);
    let repair = Repairer::new(&relay);
    *repair.after_read.borrow_mut() = Some(Box::new(|relay| {
        relay
            .conn
            .execute(
                "INSERT INTO deleted_events (id, pubkey, deleted_at) VALUES (?1, ?2, 900)",
                [&decision.id, &decision.pubkey],
            )
            .unwrap();
    }));
    assert_eq!(repair.run(LATER).restored, 0);
    assert!(!relay.stored(&decision.id));
}

/// Content stored again after its removal (by a relay from before the store
/// refused it) could not be removed by any route: the second "delete" changed
/// nothing and answered "already removed" while the content was served. The
/// second removal now deletes the copy, and the first one's record stands.
#[test]
fn a_copy_stored_after_the_removal_can_be_removed() {
    let (relay, decision) = orphan_at(100);
    assert_eq!(remove(&relay, &decision, "first", 900), vec![1, 1, 1, 0]);
    relay
        .conn
        .execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
             VALUES (?1, ?2, 100, 31403, '[]', ?3, ?4, 'd', 0)",
            [
                &decision.id,
                &decision.pubkey,
                &decision.content,
                &decision.sig,
            ],
        )
        .unwrap();
    assert!(relay.stored(&decision.id));
    assert_eq!(remove(&relay, &decision, "second", 901), vec![0, 0, 0, 1]);
    assert!(!relay.stored(&decision.id), "no route can remove it");
    assert_eq!(removed_by(&relay, &decision), "first");
}
