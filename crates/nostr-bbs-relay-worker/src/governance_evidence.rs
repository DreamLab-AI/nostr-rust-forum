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
//!   still deletes it. When it is a decision with a decision row, the row's
//!   `signed_event` is replaced by a redacted record: the fields that bind the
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

/// The redacted record for `event`, removed by `by` at `at` through `route`.
pub(crate) fn redacted_envelope(event: &NostrEvent, by: &str, at: u64, route: &str) -> String {
    json!({
        "id": event.id,
        "pubkey": event.pubkey,
        "created_at": event.created_at,
        "kind": event.kind,
        "tags": event.tags,
        "sig": event.sig,
        "content_sha256": hex::encode(Sha256::digest(event.content.as_bytes())),
        REMOVED_KEY: { "by": by, "at": at, "route": route },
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
/// record. Only the row this event projected (or a row with no kept event).
pub(crate) const REDACT_DECISION_SQL: &str = "UPDATE broker_decisions \
     SET signed_event = ?2, reasoning = '' \
     WHERE decision_id = 'dec-' || substr(?1, 1, 16) \
       AND (signed_event IS NULL OR NOT json_valid(signed_event) \
            OR json_extract(signed_event, '$.id') = ?1)";

/// What a report deletion found the target to be, for the operator's reply.
pub(crate) const EVIDENCE_DECISION_REDACTED: &str =
    "a decision in force: its row keeps a redacted record (no content), served as envelope_removed";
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

/// Write the redaction for `event_id` from `source` (the stored event, else
/// the row's kept event). `Ok(true)` when a row was redacted.
pub(crate) async fn redact_decision(
    db: &worker::D1Database,
    event_id: &str,
    source: Option<&NostrEvent>,
    by: &str,
    at: u64,
) -> Result<bool, String> {
    use wasm_bindgen::JsValue;
    #[derive(serde::Deserialize)]
    struct Kept {
        signed_event: Option<String>,
    }
    let kept: Option<NostrEvent> = match source {
        Some(_) => None,
        None => db
            .prepare(DECISION_SIGNED_EVENT_SQL)
            .bind(&[JsValue::from_str(event_id)])
            .map_err(|e| e.to_string())?
            .first::<Kept>(None)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|k| k.signed_event)
            .and_then(|t| serde_json::from_str(&t).ok())
            .filter(|e: &NostrEvent| e.id == event_id),
    };
    let Some(event) = source.or(kept.as_ref()) else {
        return Ok(false);
    };
    let record = redacted_envelope(event, by, at, ROUTE_REPORT_DELETE);
    let result = db
        .prepare(REDACT_DECISION_SQL)
        .bind(&[JsValue::from_str(event_id), JsValue::from_str(&record)])
        .map_err(|e| e.to_string())?
        .run()
        .await
        .map_err(|e| e.to_string())?;
    Ok(result
        .meta()
        .ok()
        .flatten()
        .and_then(|m| m.changes)
        .unwrap_or(0)
        > 0)
}
