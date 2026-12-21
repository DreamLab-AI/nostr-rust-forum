//! A kind-5 may not delete a governance envelope the relay has projected (KF-44).
//!
//! A kind-5 used to be governance-blind: a decision's signer could delete
//! their own 31403 (and an admin or TL3 member anyone's), including the
//! decision in force, and the tombstone then refused the same signed event for
//! ever. The `broker_decisions` row survived, so the relay's outcome stood
//! while a consumer that verifies each 31403 itself (VisionClaw does) could no
//! longer fetch the signed evidence for it.
//!
//! Now, before a kind-5 is stored (and so before anything it names is deleted
//! or tombstoned), the relay looks up every event it names by `e` id, and every
//! stored version at each 31402/31403 address it names by `a` (up to the
//! deletion's `created_at`, the versions `process_deletion` would remove).
//! If any of them has a projection row, the whole kind-5 is refused with
//! [`governance::GOVERNANCE_EVENT_PROTECTED`], whoever signs it, admins
//! included. "Has a projection row" means:
//!
//! - a 31402 a case holds (`broker_cases.nostr_event_id`);
//! - a 31403 with a decision row (`broker_decisions.decision_id` derived from
//!   its id: a first-order decision or a supersession);
//! - a governance event whose receipt was projected
//!   (`governance_receipts.projected_at`), which is how an admitted appeal is
//!   recorded (an appeal reopens a case but has no decision row).
//!
//! The other governance kinds (31400 panel definitions, 31401, 31404, 31405)
//! have no projection table, so a kind-5 still deletes them, and so is a
//! 31402/31403 the relay stored without projecting (none should be stored any
//! more: see the ADR-2010 note of 2026-12-21). A lookup that fails refuses the
//! kind-5 with a retryable `error:`; nothing is deleted.
//!
//! The other way a 31403 envelope leaves the relay is by design: a signer's
//! newer 31403 on the same case replaces their older one (addressable by kind,
//! signer and `d`). That is not changed; the decision row keeps the full
//! signed event instead (`broker_decisions.signed_event`).

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;

use super::NostrRelayDO;

/// A governance event that has taken effect among the ids a kind-5 names by
/// `e`. Binds `?1` a JSON array of the ids. Ids are matched exactly, as the
/// deletion is.
///
/// Stored or not (review r13, R13-4): "has a projection" is the test, not "is
/// in the event store". A decision whose envelope was never stored (an isolate
/// lost between the projection and the store) is protected by its decision
/// row, which keeps the signed event (`signed_event`, whose `id` must be the
/// named id); a request by the case that holds it; an appeal by its projected
/// receipt. Before, an id absent from `events` passed, and the kind-5's
/// tombstone then refused the very resend that would have repaired it.
pub(crate) const PROTECTED_BY_ID_SQL: &str = concat!(
    "SELECT j.value AS id FROM json_each(?1) j \
     WHERE EXISTS (SELECT 1 FROM events e WHERE e.id = j.value AND ",
    governance_taken_effect!(),
    ") \
     OR EXISTS (SELECT 1 FROM broker_cases c WHERE c.nostr_event_id = j.value) \
     OR EXISTS (SELECT 1 FROM governance_receipts r WHERE r.event_id = j.value \
                AND r.kind IN (31402, 31403) AND r.projected_at IS NOT NULL) \
     OR EXISTS (SELECT 1 FROM broker_decisions d \
                WHERE d.decision_id = 'dec-' || substr(j.value, 1, 16) \
                  AND json_valid(d.signed_event) AND json_extract(d.signed_event, '$.id') = j.value) \
     OR EXISTS (SELECT 1 FROM governance_receipts q WHERE q.request_event_id = j.value \
                AND q.kind = 31403 AND q.projected_at IS NOT NULL) \
     OR EXISTS (SELECT 1 FROM kanban_move_approvals k \
                WHERE k.request_event_id = j.value OR k.decision_event_id = j.value) \
     LIMIT 1"
);

/// [`PROTECTED_BY_ID_SQL`] for a database without `broker_decisions.signed_event`
/// (review 17, R17-9: an `ALTER` that never landed). The gate runs it when the
/// first lookup fails, so a missing column degrades only the one clause that
/// needs it: a decision row is then matched by its key (`dec-` and the first
/// 16 hex digits), which may protect an unrelated id that shares the prefix
/// (a 64-bit collision) but never lets evidence through. Same bind.
pub(crate) const PROTECTED_BY_ID_WITHOUT_COPY_SQL: &str = concat!(
    "SELECT j.value AS id FROM json_each(?1) j \
     WHERE EXISTS (SELECT 1 FROM events e WHERE e.id = j.value AND ",
    governance_taken_effect!(),
    ") \
     OR EXISTS (SELECT 1 FROM broker_cases c WHERE c.nostr_event_id = j.value) \
     OR EXISTS (SELECT 1 FROM governance_receipts r WHERE r.event_id = j.value \
                AND r.kind IN (31402, 31403) AND r.projected_at IS NOT NULL) \
     OR EXISTS (SELECT 1 FROM broker_decisions d \
                WHERE d.decision_id = 'dec-' || substr(j.value, 1, 16)) \
     OR EXISTS (SELECT 1 FROM governance_receipts q WHERE q.request_event_id = j.value \
                AND q.kind = 31403 AND q.projected_at IS NOT NULL) \
     OR EXISTS (SELECT 1 FROM kanban_move_approvals k \
                WHERE k.request_event_id = j.value OR k.decision_event_id = j.value) \
     LIMIT 1"
);

/// A governance event that has taken effect at a 31402/31403 address a kind-5
/// names by `a`, among the versions the deletion would remove (those created
/// up to its `created_at`). Binds `?1` kind, `?2` author, `?3` `d`, `?4` the
/// deletion's `created_at`.
///
/// A stored version is judged by its own `created_at`. One that is not stored
/// (R13-4) is found by its projection: for 31403, a decision row by the author
/// on the case `d` names (`decided_at` is the event's `created_at`); for 31402,
/// the case `d` names, opened by the author, holding a request the relay does
/// not store (its time is unknown, so the address is protected). An admitted
/// appeal that is not stored is protected by id only: its own `d` is recorded
/// nowhere but in the event.
pub(crate) const PROTECTED_AT_ADDRESS_SQL: &str = concat!(
    "SELECT 1 AS hit WHERE EXISTS (SELECT 1 FROM events e \
       WHERE e.kind = ?1 AND e.pubkey = ?2 AND e.d_tag = ?3 AND e.created_at <= ?4 AND ",
    governance_projected!(),
    ") \
     OR (?1 = 31403 AND EXISTS (SELECT 1 FROM broker_decisions d \
           WHERE d.case_id = ?3 AND d.broker_pubkey = ?2 AND d.decided_at <= ?4 \
             AND NOT EXISTS (SELECT 1 FROM events x WHERE x.kind = 31403 AND x.pubkey = ?2 \
                             AND x.d_tag = ?3 AND substr(x.id, 1, 16) = substr(d.decision_id, 5)))) \
     OR (?1 = 31402 AND EXISTS (SELECT 1 FROM broker_cases c \
           WHERE c.id = ?3 AND c.created_by = ?2 AND c.nostr_event_id IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM events x WHERE x.id = c.nostr_event_id)))"
);

/// The governance events that have taken effect among the ids in `?1` (a
/// JSON array): the REQ path's NIP-40 filter keeps these (R13-3).
pub(crate) const TAKEN_EFFECT_AMONG_SQL: &str = concat!(
    "SELECT e.id AS id FROM events e WHERE e.id IN (SELECT value FROM json_each(?1)) AND ",
    governance_taken_effect!()
);

// ── The deleter's own statements (review 17, R17-6) ───────────────────────
//
// The gate above runs before the kind-5 is stored; `process_deletion` runs
// after the store, the topic memo, the `OK` and the broadcast, several D1
// awaits later, and a Durable Object interleaves other deliveries at each.
// A request or decision can take effect in between. So every statement the
// deleter runs carries the same "has not taken effect" predicate itself: it
// cannot remove or tombstone evidence whatever happened since the gate.

/// The condition, on the id bound as `?1`, that it names a governance event
/// that has taken effect, stored or not: a stored one by the shared
/// predicate; one not stored by its case, its projected receipt, its
/// decision row (matched by key, so this needs no `signed_event` column) or
/// a spent kanban approval.
macro_rules! governance_id_taken_effect {
    () => {
        concat!(
            "(EXISTS (SELECT 1 FROM events e WHERE e.id = ?1 AND ",
            governance_taken_effect!(),
            ") \
             OR EXISTS (SELECT 1 FROM broker_cases c WHERE c.nostr_event_id = ?1) \
             OR EXISTS (SELECT 1 FROM governance_receipts r WHERE r.event_id = ?1 \
                        AND r.kind IN (31402, 31403) AND r.projected_at IS NOT NULL) \
             OR EXISTS (SELECT 1 FROM broker_decisions d \
                        WHERE d.decision_id = 'dec-' || substr(?1, 1, 16)) \
             OR EXISTS (SELECT 1 FROM governance_receipts q WHERE q.request_event_id = ?1 \
                        AND q.kind = 31403 AND q.projected_at IS NOT NULL) \
             OR EXISTS (SELECT 1 FROM kanban_move_approvals k \
                        WHERE k.request_event_id = ?1 OR k.decision_event_id = ?1))"
        )
    };
}

/// A moderator's kind-5 deleting one event by id. Binds `?1` the id.
pub(crate) const KIND5_DELETE_ANY_SQL: &str = concat!(
    "DELETE FROM events AS e WHERE e.id = ?1 AND NOT ",
    governance_taken_effect!()
);

/// A member's kind-5 deleting their own event by id. Binds `?1` the id, `?2`
/// the signer.
pub(crate) const KIND5_DELETE_OWN_SQL: &str = concat!(
    "DELETE FROM events AS e WHERE e.id = ?1 AND e.pubkey = ?2 AND NOT ",
    governance_taken_effect!()
);

/// A kind-5 deleting the versions of an addressable event up to its
/// `created_at`. Binds `?1` kind, `?2` author, `?3` `d`, `?4` the deletion's
/// `created_at`.
pub(crate) const KIND5_DELETE_ADDRESS_SQL: &str = concat!(
    "DELETE FROM events AS e WHERE e.kind = ?1 AND e.pubkey = ?2 AND e.d_tag = ?3 \
     AND e.created_at <= ?4 AND NOT ",
    governance_taken_effect!()
);

/// A kind-5 deleting the versions of a plain replaceable event (one slot per
/// kind and author) up to its `created_at`. Binds `?1` kind, `?2` author,
/// `?3` the deletion's `created_at`. No governance kind is plain replaceable;
/// the predicate is here so that every deleter statement carries it.
pub(crate) const KIND5_DELETE_REPLACEABLE_SQL: &str = concat!(
    "DELETE FROM events AS e WHERE e.kind = ?1 AND e.pubkey = ?2 AND e.created_at <= ?3 AND NOT ",
    governance_taken_effect!()
);

/// The kind-5's id tombstone under its signer, never for evidence. Binds
/// `?1` the id, `?2` the signer, `?3` now.
pub(crate) const KIND5_TOMBSTONE_ID_SQL: &str = concat!(
    "INSERT OR IGNORE INTO deleted_events (id, pubkey, deleted_at) SELECT ?1, ?2, ?3 WHERE NOT ",
    governance_id_taken_effect!()
);

/// The address tombstone for the stored event `?1` (a moderator's kind-5:
/// under its real author), never for evidence. Binds `?1` the id, `?2` now.
/// A member's own kind-5 uses `crate::TOMBSTONE_OWN_EVENT_ROW_ADDRESS_SQL`,
/// which carries the same predicate.
pub(crate) const KIND5_TOMBSTONE_EVENT_ADDRESS_SQL: &str = concat!(
    "INSERT INTO deleted_addresses (kind, pubkey, d_tag, deleted_until) \
     SELECT e.kind, e.pubkey, CASE WHEN e.kind >= 30000 THEN e.d_tag ELSE '' END, \
            MIN(e.created_at, ?2) FROM events e \
     WHERE e.id = ?1 \
       AND (e.kind IN (0, 3) OR e.kind BETWEEN 10000 AND 19999 OR e.kind BETWEEN 30000 AND 39999) \
       AND NOT ",
    governance_taken_effect!(),
    " ON CONFLICT (kind, pubkey, d_tag) DO UPDATE SET deleted_until = excluded.deleted_until \
     WHERE excluded.deleted_until > deleted_addresses.deleted_until"
);

/// A kind-5's address tombstone, never over a governance event that has taken
/// effect at that address up to `?4` (as [`PROTECTED_AT_ADDRESS_SQL`] judges
/// it, stored or not). Binds `?1` kind, `?2` author, `?3` the address `d`
/// (empty for a plain replaceable), `?4` the deletion's `created_at` clamped
/// to now.
pub(crate) const KIND5_TOMBSTONE_ADDRESS_SQL: &str = concat!(
    "INSERT INTO deleted_addresses (kind, pubkey, d_tag, deleted_until) \
     SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM events e \
       WHERE e.kind = ?1 AND e.pubkey = ?2 AND e.d_tag = ?3 AND e.created_at <= ?4 AND ",
    governance_projected!(),
    ") \
     AND NOT (?1 = 31403 AND EXISTS (SELECT 1 FROM broker_decisions d \
           WHERE d.case_id = ?3 AND d.broker_pubkey = ?2 AND d.decided_at <= ?4)) \
     AND NOT (?1 = 31402 AND EXISTS (SELECT 1 FROM broker_cases c \
           WHERE c.id = ?3 AND c.created_by = ?2 AND c.nostr_event_id IS NOT NULL)) \
     ON CONFLICT (kind, pubkey, d_tag) DO UPDATE SET deleted_until = excluded.deleted_until \
     WHERE excluded.deleted_until > deleted_addresses.deleted_until"
);

/// The reason sent when the targets could not be looked up (nothing is
/// stored or deleted; retryable).
pub(crate) const DELETION_LOOKUP_FAILED: &str =
    "error: could not look up the deletion's governance targets; retry";

/// The ids a kind-5 names by `e`, as `process_deletion` reads them.
pub(crate) fn deletion_e_ids(deletion: &NostrEvent) -> Vec<&str> {
    deletion
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "e")
        .map(|t| t[1].as_str())
        .collect()
}

/// What one lookup answered: `Ok(true)` when a projected target was found.
pub(crate) type Found = Result<bool, ()>;

/// The refusal for a kind-5 given each lookup's answer, in order: the first
/// failure or hit decides.
pub(crate) fn refusal(answers: impl IntoIterator<Item = Found>) -> Option<&'static str> {
    for answer in answers {
        match answer {
            Ok(false) => {}
            Ok(true) => return Some(governance::GOVERNANCE_EVENT_PROTECTED),
            Err(()) => return Some(DELETION_LOOKUP_FAILED),
        }
    }
    None
}

/// Log a failed lookup; the gate then refuses with [`DELETION_LOOKUP_FAILED`].
fn logged(e: &dyn std::fmt::Display) {
    worker::console_error!("kind-5 governance gate: {e}");
}

impl NostrRelayDO {
    /// The KF-44 gate: `Some(reason)` refuses a kind-5 before storage because
    /// it names a governance event the relay has projected, or because the
    /// lookup failed. Runs for every signer.
    pub(crate) async fn governance_deletion_refusal(
        &self,
        deletion: &NostrEvent,
    ) -> Option<&'static str> {
        if deletion.kind != 5 {
            return None;
        }
        // R13-1: a target in a form the relay would not act on exactly is
        // refused whole, before the lookups, so no reader can read it another way.
        if let Some(reason) = nostr_bbs_core::coordinate::deletion_target_refusal(deletion) {
            return Some(reason);
        }
        let ids = deletion_e_ids(deletion);
        let addresses = governance::deletion_governance_addresses(deletion);
        if ids.is_empty() && addresses.is_empty() {
            return None;
        }
        let Ok(db) = self.env.d1("DB") else {
            return Some(DELETION_LOOKUP_FAILED);
        };
        let mut answers: Vec<Found> = Vec::new();
        if !ids.is_empty() {
            let answer = match serde_json::to_string(&ids) {
                Ok(json) => {
                    // R17-9: the full lookup, then the one without the
                    // `signed_event` column if that failed.
                    let mut answer = Err(());
                    for sql in [PROTECTED_BY_ID_SQL, PROTECTED_BY_ID_WITHOUT_COPY_SQL] {
                        answer = match db.prepare(sql).bind(&[JsValue::from_str(&json)]) {
                            Ok(stmt) => stmt
                                .first::<serde_json::Value>(None)
                                .await
                                .map(|row| row.is_some())
                                .map_err(|e| logged(&e)),
                            Err(e) => {
                                logged(&e);
                                Err(())
                            }
                        };
                        if answer.is_ok() {
                            break;
                        }
                    }
                    answer
                }
                Err(_) => Err(()),
            };
            answers.push(answer);
        }
        for (kind, pubkey, d) in addresses {
            if refusal(answers.iter().copied()).is_some() {
                break;
            }
            let answer = match db.prepare(PROTECTED_AT_ADDRESS_SQL).bind(&[
                JsValue::from_f64(kind as f64),
                JsValue::from_str(pubkey),
                JsValue::from_str(d),
                JsValue::from_f64(deletion.created_at as f64),
            ]) {
                Ok(stmt) => stmt
                    .first::<serde_json::Value>(None)
                    .await
                    .map(|row| row.is_some())
                    .map_err(|e| logged(&e)),
                Err(e) => {
                    logged(&e);
                    Err(())
                }
            };
            answers.push(answer);
        }
        refusal(answers)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::relay_do::governance_harness::{
        block_on, decide, pubkey, sign, tag, Relay, AGENT, CASE, DECIDER,
    };
    use crate::relay_do::{appeal_gate, decision_gate, supersession_gate};
    use rusqlite::{params, Connection, OptionalExtension};

    const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;
    const MEMBER: [u8; 32] = [0x51; 32];

    /// The gate over SQLite: the same statements, answered in the same order.
    pub(crate) fn gate(conn: &Connection, deletion: &NostrEvent) -> Option<&'static str> {
        if let Some(reason) = nostr_bbs_core::coordinate::deletion_target_refusal(deletion) {
            return Some(reason);
        }
        let ids = deletion_e_ids(deletion);
        let mut answers: Vec<Found> = Vec::new();
        if !ids.is_empty() {
            // As the relay: the full lookup, then the one without the
            // `signed_event` column if that failed (R17-9).
            let json = serde_json::to_string(&ids).unwrap();
            let by_id = |sql: &str| {
                conn.query_row(sql, [&json], |r| r.get::<_, String>(0))
                    .optional()
                    .map(|r| r.is_some())
                    .map_err(|_| ())
            };
            answers.push(
                by_id(PROTECTED_BY_ID_SQL).or_else(|()| by_id(PROTECTED_BY_ID_WITHOUT_COPY_SQL)),
            );
        }
        for (kind, author, d) in governance::deletion_governance_addresses(deletion) {
            answers.push(
                conn.query_row(
                    PROTECTED_AT_ADDRESS_SQL,
                    params![kind as i64, author, d, deletion.created_at as i64],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .map(|r| r.is_some())
                .map_err(|_| ()),
            );
        }
        refusal(answers)
    }

    fn deletion(secret: [u8; 32], at: u64, tags: Vec<Vec<String>>) -> NostrEvent {
        sign(secret, 5, at, tags, "")
    }

    fn by_id(secret: [u8; 32], target: &NostrEvent) -> NostrEvent {
        deletion(secret, 1_000, vec![tag(&["e", &target.id])])
    }

    fn by_address(secret: [u8; 32], target: &NostrEvent) -> NostrEvent {
        let d = governance::extract_d_tag(&target.tags).unwrap();
        deletion(
            secret,
            1_000,
            vec![tag(&[
                "a",
                &format!("{}:{}:{d}", target.kind, target.pubkey),
            ])],
        )
    }

    fn decide_(r: &Relay, e: &NostrEvent) {
        let admitted = block_on(decision_gate::admit(r, e)).unwrap().unwrap();
        block_on(decision_gate::project_and_store(r, e, &admitted)).unwrap();
    }

    fn request_id(r: &Relay) -> String {
        r.conn
            .query_row(
                "SELECT nostr_event_id FROM broker_cases WHERE id = ?1",
                [CASE],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn the_request(r: &Relay) -> NostrEvent {
        let id = request_id(r);
        r.conn
            .query_row(
                "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events WHERE id = ?1",
                [&id],
                |row| {
                    Ok(NostrEvent {
                        id: row.get(0)?,
                        pubkey: row.get(1)?,
                        created_at: row.get::<_, i64>(2)? as u64,
                        kind: row.get::<_, i64>(3)? as u64,
                        tags: serde_json::from_str(&row.get::<_, String>(4)?).unwrap(),
                        content: row.get(5)?,
                        sig: row.get(6)?,
                    })
                },
            )
            .unwrap()
    }

    /// Store an event as the relay does (the harness's addressable store).
    fn store(r: &Relay, e: &NostrEvent) {
        r.conn
            .execute(
                crate::relay_do::ADDRESSABLE_INSERT_SQL,
                params![
                    e.id,
                    e.pubkey,
                    e.created_at as i64,
                    e.kind as i64,
                    serde_json::to_string(&e.tags).unwrap(),
                    e.content,
                    e.sig,
                    governance::extract_d_tag(&e.tags).unwrap_or(""),
                    0
                ],
            )
            .unwrap();
    }

    #[test]
    fn deleting_a_request_its_case_holds_is_refused() {
        let (relay, _) = Relay::with_case("open", None);
        let request = the_request(&relay);
        for d in [by_id(AGENT, &request), by_address(AGENT, &request)] {
            assert_eq!(
                gate(&relay.conn, &d),
                Some("blocked: governance_event_protected")
            );
        }
    }

    #[test]
    fn deleting_a_decision_with_a_decision_row_is_refused_by_id_and_by_address() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        for d in [by_id(DECIDER, &decision), by_address(DECIDER, &decision)] {
            assert_eq!(
                gate(&relay.conn, &d),
                Some(governance::GOVERNANCE_EVENT_PROTECTED)
            );
        }
        // One protected target refuses the whole kind-5, whatever else it names.
        let unrelated = sign(DECIDER, 1, 50, vec![], "hello");
        store(&relay, &unrelated);
        let mixed = deletion(
            DECIDER,
            1_000,
            vec![tag(&["e", &unrelated.id]), tag(&["e", &decision.id])],
        );
        assert_eq!(
            gate(&relay.conn, &mixed),
            Some(governance::GOVERNANCE_EVENT_PROTECTED)
        );
    }

    #[test]
    fn deleting_a_supersession_is_refused() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &first);
        let successor = sign(
            DECIDER,
            governance::KIND_ACTION_RESPONSE,
            200,
            vec![tag(&["d", CASE]), tag(&["e", &first.id, "", "supersedes"])],
            r#"{"action":"reject","reasoning":"the grant was withdrawn"}"#,
        );
        let admitted = block_on(supersession_gate::admit(&relay, &successor))
            .unwrap()
            .unwrap();
        block_on(supersession_gate::store_and_project(
            &relay, &successor, &admitted,
        ))
        .unwrap();
        assert!(relay.stored(&successor.id));
        for d in [by_id(DECIDER, &successor), by_address(DECIDER, &successor)] {
            assert_eq!(
                gate(&relay.conn, &d),
                Some(governance::GOVERNANCE_EVENT_PROTECTED)
            );
        }
    }

    #[test]
    fn deleting_an_admitted_appeal_is_refused() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        let appeal = sign(
            AGENT,
            governance::KIND_ACTION_REQUEST,
            200,
            vec![
                tag(&["d", "appeal-1"]),
                tag(&["case", CASE]),
                tag(&["e", &decision.id, "", "appeal"]),
            ],
            r#"{"fields":{"grounds":"the cited source was misread"}}"#,
        );
        let admitted = block_on(appeal_gate::admit(&relay, &appeal))
            .unwrap()
            .unwrap();
        block_on(appeal_gate::project_and_store(&relay, &appeal, &admitted)).unwrap();
        assert_eq!(relay.state(), "reopened");
        for d in [by_id(AGENT, &appeal), by_address(AGENT, &appeal)] {
            assert_eq!(
                gate(&relay.conn, &d),
                Some(governance::GOVERNANCE_EVENT_PROTECTED)
            );
        }
    }

    /// Deleting an unrelated event, a panel definition (no projection table),
    /// or a 31403 the relay stored without projecting still works: the gate
    /// passes and the relay's own deletion statement removes the row.
    #[test]
    fn deleting_an_unrelated_or_unprojected_event_still_works() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);

        let note = sign(MEMBER, 1, 50, vec![], "a note");
        let panel = sign(
            MEMBER,
            governance::KIND_PANEL_DEFINITION,
            50,
            vec![tag(&["d", "a-panel"])],
            "{}",
        );
        // A legacy kanban decision (random `d`, never projected).
        let legacy = sign(
            MEMBER,
            governance::KIND_ACTION_RESPONSE,
            50,
            vec![tag(&["d", "random-d"]), tag(&["e", &request.id])],
            APPROVE,
        );
        for e in [&note, &panel, &legacy] {
            store(&relay, e);
            let d = by_id(MEMBER, e);
            assert_eq!(gate(&relay.conn, &d), None, "kind {}", e.kind);
            let n = relay
                .conn
                .execute(
                    "DELETE FROM events WHERE id = ?1 AND pubkey = ?2",
                    params![e.id, d.pubkey],
                )
                .unwrap();
            assert_eq!(n, 1, "the deletion removes kind {}", e.kind);
        }
        assert_eq!(gate(&relay.conn, &by_address(MEMBER, &panel)), None);
        // Nothing named at all.
        assert_eq!(gate(&relay.conn, &deletion(MEMBER, 1_000, vec![])), None);
        // The decision in force is still there.
        assert!(relay.stored(&decision.id));
        let _ = pubkey(MEMBER);
    }

    /// An `a` deletion dated before the protected version does not reach it
    /// (`process_deletion` removes only versions up to its `created_at`).
    #[test]
    fn an_address_deletion_older_than_the_decision_does_not_reach_it() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        let older = deletion(
            DECIDER,
            99,
            vec![tag(&["a", &format!("31403:{}:{CASE}", decision.pubkey)])],
        );
        assert_eq!(gate(&relay.conn, &older), None);
    }

    #[test]
    fn a_failed_lookup_refuses_with_a_retryable_error() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        let d = deletion(MEMBER, 1_000, vec![tag(&["e", &"a".repeat(64)])]);
        assert_eq!(gate(&conn, &d), Some(DELETION_LOOKUP_FAILED));
        assert!(DELETION_LOOKUP_FAILED.starts_with("error: "));
    }

    /// R13-1: the gate read an `a` tag's kind as an integer while the deleter
    /// read it as a decimal number, so `31403.0` (and the reviewer's other
    /// spellings) slipped past the gate and deleted the decision in force.
    /// Whatever the spelling, the gate must refuse it or the deleter must
    /// ignore it.
    #[test]
    fn r13_1_a_kind_spelled_as_a_decimal_neither_passes_the_gate_nor_deletes() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        let pk = decision.pubkey.clone();
        for kind in ["31403.0", "3.1403e4", "31403e0", "31403.000"] {
            let a = format!("{kind}:{pk}:{CASE}");
            let d = deletion(DECIDER, 1_000, vec![tag(&["a", &a])]);
            let refused = gate(&relay.conn, &d).is_some();
            let acts = crate::relay_do::nip_handlers::a_ref_target(&a, &pk, true).is_some();
            assert!(
                refused || !acts,
                "{a}: the gate admits it and the deleter acts on it"
            );
        }
    }

    /// R13-1: a coordinate that is not in canonical form (kind as plain
    /// decimal digits with no sign, point, exponent, leading zero or
    /// whitespace; a 64-hex lower-case pubkey) is refused as malformed, so no
    /// reader (the gate, the deleter, a client folding the stored kind-5)
    /// interprets it leniently. A trailing colon or extra segments are part of
    /// `d` (NIP-01 splits twice), so they name another address, and the gate
    /// and the deleter must agree on which.
    #[test]
    fn r13_1_a_non_canonical_coordinate_is_refused_and_extra_segments_agree() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        let pk = decision.pubkey.clone();
        let upper = pk.to_uppercase();
        let malformed = [
            format!("031403:{pk}:{CASE}"),
            format!("0031403:{pk}:{CASE}"),
            format!("+31403:{pk}:{CASE}"),
            format!(" 31403:{pk}:{CASE}"),
            format!("31403 :{pk}:{CASE}"),
            format!("31403: {pk}:{CASE}"),
            format!("0x7AAB:{pk}:{CASE}"),
            format!("7aab:{pk}:{CASE}"),
            format!("31403:{upper}:{CASE}"),
            format!("31403:{}:{CASE}", &pk[..63]),
            format!("\u{ff13}\u{ff11}\u{ff14}\u{ff10}\u{ff13}:{pk}:{CASE}"),
            format!("\u{663}\u{661}\u{664}\u{660}\u{663}:{pk}:{CASE}"),
            format!("-31403:{pk}:{CASE}"),
            format!(":{pk}:{CASE}"),
            format!("31403:{pk}"),
        ];
        for a in &malformed {
            let d = deletion(DECIDER, 1_000, vec![tag(&["a", a])]);
            assert!(
                gate(&relay.conn, &d).is_some_and(|r| r.starts_with("invalid:")),
                "{a:?} is not refused as malformed"
            );
        }
        // Canonical, but another address: both readers see the same `d`.
        for (a, d_seen) in [
            (format!("31403:{pk}:{CASE}:"), format!("{CASE}:")),
            (
                format!("31403:{pk}:{CASE}:extra:x"),
                format!("{CASE}:extra:x"),
            ),
        ] {
            let d = deletion(DECIDER, 1_000, vec![tag(&["a", &a])]);
            assert_eq!(gate(&relay.conn, &d), None, "{a}");
            let target = crate::relay_do::nip_handlers::a_ref_target(&a, &pk, true).unwrap();
            assert_eq!((target.kind, target.d_tag), (31403, d_seen.as_str()));
        }
    }

    /// R13-1, the `e` path: an id the relay would not match exactly (upper
    /// case, surrounding whitespace) but a client folding the kind-5 might
    /// still hide is refused as malformed, for every signer.
    #[test]
    fn r13_1_a_non_canonical_e_id_is_refused_as_malformed() {
        let (relay, request) = Relay::with_case("open", None);
        let decision = decide(DECIDER, 100, &request, APPROVE);
        decide_(&relay, &decision);
        for id in [
            decision.id.to_uppercase(),
            format!(" {}", decision.id),
            format!("{} ", decision.id),
            format!("{}\n", decision.id),
            decision.id[..63].to_string(),
        ] {
            let d = deletion(DECIDER, 1_000, vec![tag(&["e", &id])]);
            assert!(
                gate(&relay.conn, &d).is_some_and(|r| r.starts_with("invalid:")),
                "{id:?} is not refused as malformed"
            );
        }
    }

    /// In the EVENT handler the gate runs for every signer (it is not inside
    /// the member-only block) and before the save.
    #[test]
    fn the_handler_runs_the_gate_for_every_signer_before_storage() {
        let src = include_str!("nip_handlers.rs");
        let gate = src
            .find("self.governance_deletion_refusal(&event).await")
            .expect("the handler runs the KF-44 gate");
        let member_block_end = src
            .find("// NIP-29: Admin-only group management kinds")
            .expect("the end of the non-admin block");
        let save = src
            .find("None => self.save_event(&event, treatment).await,")
            .expect("the save");
        let process = src
            .find("self.process_deletion(&event, can_delete_any).await;")
            .expect("the deletion");
        assert!(member_block_end < gate && gate < save && save < process);
    }
}
