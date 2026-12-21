//! What the operator's own removal routes do to governance evidence (review
//! r13, the exits table in the ADR-2010 note of 2026-12-21).
//!
//! A governance event that has taken effect (a 31402 a case holds, a 31403
//! with a decision row, an admitted appeal) is evidence. The kind-5 path, the
//! NIP-40 expiry and addressable replacement cannot remove it any more. The
//! operator's deliberate acts are not blocked, but they are made honest:
//!
//! - **User purge** (`POST /api/admin/users/delete` with `delete_events`)
//!   skips the user's governance events that have taken effect, neither
//!   deleting nor tombstoning them, and reports how many it kept
//!   (`governance_events_kept`). An operator who must remove one for its
//!   content uses the report route, one event at a time.
//! - **Report "delete"** (a moderator removing one event for its content)
//!   still deletes it. What the target is is read first, and a lookup that
//!   fails removes nothing (review 17, R17-1). When it is a decision with a
//!   decision row, the redaction, the tombstones and the DELETE run as one D1
//!   batch ([`decision_removal_statements`]), and the tombstones and the
//!   DELETE act only once the row records the removal, so a removal never
//!   half-happens. The row's `signed_event` is replaced by a redacted record: the fields that bind the
//!   envelope (`id`, `pubkey`, `created_at`, `kind`, `tags`, `sig`), the
//!   SHA-256 of the removed content, and who removed it, when and by which
//!   route; the content itself goes, and so does the row's `reasoning`, which
//!   was read from it. A NIP-01 id commits to the content, so the redacted
//!   record cannot be verified on its own: the link is kept but becomes
//!   unverifiable, deliberately, because the point of the route is that the
//!   operator stops holding the content (keeping it "for admins only" would
//!   keep it). Anyone who holds the original can check it against the hash,
//!   id and signature. The decisions API serves `signed_event: null` and the
//!   record as `envelope_removed`, and the envelope repair never restores it.
//! - **Database reset** (`POST /api/admin/reset-db`) still empties `events`;
//!   it reports how many governance envelopes it removed and that the
//!   governance tables (and their signed copies) are kept, from which the
//!   envelope repair restores the decision envelopes.

use nostr_bbs_core::event::NostrEvent;
use serde_json::json;
use sha2::{Digest, Sha256};

/// The routes that can redact a decision row's envelope.
pub(crate) const ROUTE_REPORT_DELETE: &str = "report-delete";

/// The key of the removal record inside a redacted `signed_event`.
pub(crate) const REMOVED_KEY: &str = "removed";

/// The redacted record for `event`, removed by `by` at `at` through `route`,
/// with no signed attestation: the shape of a record written before review
/// 17, which the tests still build.
#[cfg(test)]
pub(crate) fn redacted_envelope(event: &NostrEvent, by: &str, at: u64, route: &str) -> String {
    redacted_envelope_attested(event, by, at, route, None)
}

/// The redacted record for `event`, removed by `by` at `at` through `route`,
/// carrying the moderator's signed kind-30914 removal attestation
/// (`nostr_bbs_core::moderation_events::build_removal_attestation`) under
/// `removed.attestation` (review 17, R17-3): the content cannot be verified
/// any more, but who removed it can.
pub(crate) fn redacted_envelope_attested(
    event: &NostrEvent,
    by: &str,
    at: u64,
    route: &str,
    attestation: Option<&NostrEvent>,
) -> String {
    let mut removed = json!({ "by": by, "at": at, "route": route });
    if let (Some(att), Some(fields)) = (attestation, removed.as_object_mut()) {
        fields.insert("attestation".into(), json!(att));
    }
    json!({
        "id": event.id,
        "pubkey": event.pubkey,
        "created_at": event.created_at,
        "kind": event.kind,
        "tags": event.tags,
        "sig": event.sig,
        "content_sha256": hex::encode(Sha256::digest(event.content.as_bytes())),
        REMOVED_KEY: removed,
    })
    .to_string()
}

/// The decision row's kept event for the 31403 `?1`, when it has one. Binds
/// `?1` the event id.
pub(crate) const DECISION_SIGNED_EVENT_SQL: &str = "SELECT signed_event FROM broker_decisions \
     WHERE decision_id = 'dec-' || substr(?1, 1, 16) LIMIT 1";

/// Whether the 31403 `?1` has a decision row. Binds `?1` the event id.
pub(crate) const HAS_DECISION_ROW_SQL: &str = "SELECT EXISTS (SELECT 1 FROM broker_decisions \
     WHERE decision_id = 'dec-' || substr(?1, 1, 16)) AS found";

/// Replace a decision row's envelope by its redacted record and clear the
/// reasoning read from the removed content. Binds `?1` the event id, `?2` the
/// record. Only the row this event projected (or a row with no kept event),
/// and never a row that already records a removal: when two moderators remove
/// one decision, the first removal's record and attestation stand and the
/// second changes nothing.
pub(crate) const REDACT_DECISION_SQL: &str = "UPDATE broker_decisions \
     SET signed_event = ?2, reasoning = '' \
     WHERE decision_id = 'dec-' || substr(?1, 1, 16) \
       AND (signed_event IS NULL OR NOT json_valid(signed_event) \
            OR (json_extract(signed_event, '$.id') = ?1 \
                AND json_type(signed_event, '$.removed') IS NULL))";

/// The condition, on a `broker_decisions` row aliased `rd` and the id bound
/// as `?1`, that it is the row this event projected and records its removal
/// (a redacted record with `removed`, whose `id` is the event's).
macro_rules! removal_recorded_row {
    () => {
        "rd.decision_id = 'dec-' || substr(?1, 1, 16) \
           AND json_valid(rd.signed_event) \
           AND json_extract(rd.signed_event, '$.id') = ?1 \
           AND json_type(rd.signed_event, '$.removed') = 'object'"
    };
}

/// The condition, on the id bound as `?1`, that the decision row this event
/// projected records its removal by the record bound as `$record`: the one
/// this batch's redaction wrote. The removal's delete runs only under it, so
/// a second removal whose redaction changed nothing changes nothing else.
macro_rules! removal_recorded {
    ($record:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM broker_decisions rd WHERE ",
            removal_recorded_row!(),
            " AND rd.signed_event = ",
            $record,
            ")"
        )
    };
}

/// Whether the decision row the 31403 `?1` projected already records a
/// moderator's removal (by anyone). Binds `?1` the event id.
pub(crate) const ALREADY_REMOVED_SQL: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM broker_decisions rd WHERE ",
    removal_recorded_row!(),
    ") AS found"
);

/// The id tombstone for a decision being removed, under its real author, only
/// once its row records this removal. Binds `?1` the event id, `?2` now,
/// `?3` the record the batch's redaction wrote.
///
/// Written from the decision row's removal record (its `id` and `pubkey`),
/// not from `events`: a decision in force whose envelope is not stored (an
/// orphan, or one a reset removed) is tombstoned too, so a resend of the
/// original is refused like any deleted event.
pub(crate) const DECISION_REMOVAL_TOMBSTONE_SQL: &str = concat!(
    "INSERT OR IGNORE INTO deleted_events (id, pubkey, deleted_at) \
     SELECT ?1, json_extract(rd.signed_event, '$.pubkey'), ?2 FROM broker_decisions rd \
     WHERE length(?1) = 64 AND ?1 NOT GLOB '*[^0-9a-f]*' AND rd.signed_event = ?3 AND ",
    removal_recorded_row!()
);

/// The address tombstone for a decision being removed (versions up to its
/// `created_at`, clamped to now), only once its row records this removal.
/// Binds `?1` the event id, `?2` now, `?3` the record. From the row's removal record too: kind
/// 31403, its signer, its `d` (the row's case, which a decision's `d` names)
/// and its `created_at`.
pub(crate) const DECISION_REMOVAL_ADDRESS_TOMBSTONE_SQL: &str = concat!(
    "INSERT INTO deleted_addresses (kind, pubkey, d_tag, deleted_until) \
     SELECT 31403, json_extract(rd.signed_event, '$.pubkey'), rd.case_id, \
            MIN(json_extract(rd.signed_event, '$.created_at'), ?2) FROM broker_decisions rd \
     WHERE json_extract(rd.signed_event, '$.kind') = 31403 AND rd.signed_event = ?3 AND ",
    removal_recorded_row!(),
    " ON CONFLICT (kind, pubkey, d_tag) DO UPDATE SET deleted_until = excluded.deleted_until \
     WHERE excluded.deleted_until > deleted_addresses.deleted_until"
);

/// Delete a decision's stored envelope, only once its row records this
/// removal: a redaction that did not land leaves the event stored, whatever
/// else ran. Binds `?1` the event id, `?2` the record.
pub(crate) const DECISION_REMOVAL_DELETE_SQL: &str = concat!(
    "DELETE FROM events WHERE id = ?1 AND ",
    removal_recorded!("?2")
);

/// The one D1 batch that removes a decision for its content: redact the row,
/// tombstone the id and the address, delete the envelope. D1 runs a batch as
/// one transaction, so it lands whole or not at all, and each statement after
/// the redaction acts only if the redaction is there. `record` is
/// [`redacted_envelope`] of the event.
pub(crate) fn decision_removal_statements(
    event_id: &str,
    record: &str,
    now: u64,
) -> Vec<(&'static str, Vec<crate::relay_do::decision_gate::Bind>)> {
    use crate::relay_do::decision_gate::Bind;
    let id = || Bind::Text(event_id.to_string());
    let rec = || Bind::Text(record.to_string());
    vec![
        (REDACT_DECISION_SQL, vec![id(), rec()]),
        (
            DECISION_REMOVAL_TOMBSTONE_SQL,
            vec![id(), Bind::Number(now as f64), rec()],
        ),
        (
            DECISION_REMOVAL_ADDRESS_TOMBSTONE_SQL,
            vec![id(), Bind::Number(now as f64), rec()],
        ),
        (DECISION_REMOVAL_DELETE_SQL, vec![id(), rec()]),
    ]
}

/// What a report deletion found the target to be, for the operator's reply.
pub(crate) const EVIDENCE_DECISION_REDACTED: &str =
    "a decision in force: its row keeps a redacted record (no content), served as envelope_removed";
/// A decision whose row the removal batch could not redact (its kept event is
/// another event's): nothing was removed.
pub(crate) const EVIDENCE_DECISION_KEPT: &str =
    "a decision in force whose row could not be redacted: the envelope was kept";
/// A decision whose content a moderator had already removed: the first
/// removal's record and attestation stand.
pub(crate) const EVIDENCE_DECISION_ALREADY_REMOVED: &str =
    "a decision whose content a moderator had already removed: the first removal's record \
     and attestation stand; nothing changed";
/// A decision row with no copy of the content and no stored envelope: there
/// was nothing to redact or delete.
pub(crate) const EVIDENCE_DECISION_NO_COPY: &str =
    "a decision row with no copy of the content (already removed, or never kept): nothing to remove";
/// A held request or admitted appeal: no copy is kept.
pub(crate) const EVIDENCE_REQUEST_REMOVED: &str =
    "a governance request or appeal that had taken effect: no signed copy remains";

/// The kind of governance evidence `?1` is, before it is deleted: `decision`,
/// `request` (a 31402 a case holds or an admitted appeal) or nothing. Binds
/// `?1` the event id.
pub(crate) const EVIDENCE_KIND_SQL: &str = concat!(
    "SELECT CASE WHEN e.kind = 31403 THEN 'decision' ELSE 'request' END AS what \
     FROM events e WHERE e.id = ?1 AND ",
    governance_taken_effect!(),
    " LIMIT 1"
);

// ── User purge ──────────────────────────────────────────────────────────────

/// How many of author `?1`'s stored events are governance events that have
/// taken effect (the purge keeps these).
pub(crate) const COUNT_AUTHOR_EVIDENCE_SQL: &str = concat!(
    "SELECT COUNT(*) AS n FROM events e WHERE e.pubkey = ?1 AND ",
    governance_taken_effect!()
);

/// Delete author `?1`'s stored events except governance events that have
/// taken effect.
pub(crate) const PURGE_AUTHOR_EVENTS_SQL: &str = concat!(
    "DELETE FROM events AS e WHERE e.pubkey = ?1 AND NOT ",
    governance_taken_effect!()
);

// ── Database reset ──────────────────────────────────────────────────────────

/// How many stored events are governance events that have taken effect (the
/// reset removes these and reports it).
pub(crate) const COUNT_EVIDENCE_SQL: &str = concat!(
    "SELECT COUNT(*) AS n FROM events e WHERE ",
    governance_taken_effect!()
);

/// How many decision rows keep a full signed event (the repair restores these).
pub(crate) const COUNT_RESTORABLE_DECISIONS_SQL: &str =
    "SELECT COUNT(*) AS n FROM broker_decisions \
     WHERE json_valid(signed_event) AND json_type(signed_event, '$.content') = 'text'";
