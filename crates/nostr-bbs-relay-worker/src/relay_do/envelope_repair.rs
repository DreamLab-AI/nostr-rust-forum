//! The decision row is the durable record; the event store is repaired from it.
//!
//! A first-order 31403 is projected before it is stored (KF-42), and a
//! supersession is stored, projected and, if the projection did not commit,
//! withdrawn (KF-41). Between those steps a decision can come to be in force
//! with no stored envelope: an isolate lost after the projection batch, a store
//! that failed and whose undo was refused by its guards, a same-signer
//! supersession that pruned its target's envelope and was then withdrawn, or an
//! operator act that removed `events` rows (the database reset). Subscribers
//! never saw such a decision, and before this change only the publisher's
//! resend of the very same signed event could repair it.
//!
//! Every decision row since migration `0021` (and every older row the one-time
//! backfill could fill: see `lib.rs` `backfill_signed_events_once`) keeps the
//! full signed event in `broker_decisions.signed_event`. This pass finds rows
//! whose signed event is not in `events`, verifies each (its id recomputed and
//! its signature checked, its kind, `d` and decision id matching the row),
//! stores it, and broadcasts it once, when the store inserted it and it is
//! recent ([`REPAIR_ANNOUNCE_MAX_AGE_SECS`]); an older one is restored
//! silently: served to every REQ, sent to no live
//! subscription, so a database reset does not replay the past to every
//! subscriber. It runs from the cron (bounded: [`REPAIR_BATCH`] rows a tick)
//! inside the relay's Durable Object, so the broadcast reaches connected
//! subscribers. It pages through the candidates with a durable cursor
//! ([`REPAIR_CURSOR_SETTING`], newest first, wrapping to the start when a
//! page comes back short), so rows that never verify cannot hold the others
//! back for ever: each is looked at once a cycle.
//!
//! What it never restores (a deliberate removal is a fact the repair honours,
//! see `moderation.rs`):
//! - a row whose envelope was removed by a moderator for its content (the row
//!   keeps a redacted record with `removed` and no `content`, see
//!   `moderation.rs`), and any row whose kept event carries a removal record
//!   or has lost its content, whatever else it holds;
//! - an event whose id is tombstoned under its author, or whose address
//!   (31403, signer, case) is tombstoned up to or after its `created_at`: a
//!   moderator's removal tombstones both, and since KF-44 no kind-5 can
//!   tombstone a decision in force, so a tombstone on one is a deliberate
//!   removal (by a moderator, or by its signer before KF-44) and stands even
//!   if the row still holds the content (a removal whose redaction did not
//!   land). One exception: an id tombstone written no later than the relay
//!   accepted the decision (its receipt's `accepted_at`, the relay's clock)
//!   is ignored. The kind-5 that wrote it ran while the decision had not yet
//!   taken effect (between the ingest's tombstone check and the projection);
//!   its statement's "has not taken effect" condition could not see a
//!   decision that took effect after it, and a deliberate removal always
//!   comes after. An address tombstone records no time it was written, so it
//!   always stands;
//! - an envelope its signer has replaced by design: the rows record a newer
//!   decision by the same signer on the case, so the older one stays in its
//!   row only. This is read from `broker_decisions`, the chain the relay
//!   recorded, never from what `events` happens to hold:
//!   when the newer decision is itself removed by a moderator, or lost, the
//!   older one is still not its signer's current decision at the address
//!   (31403, signer, case), and re-storing it would make every NIP-33 reader
//!   show it as current. It stays evidence, served from its row by the
//!   decisions API;
//! - a decision projected under a minute ago ([`REPAIR_MIN_AGE_SECS`]): its own
//!   delivery may still be between the projection and the store;
//! - a row whose signed event does not verify (logged and counted; it is the
//!   operator's to look at).

use async_trait::async_trait;
use nostr_bbs_core::event::{verify_event, NostrEvent};
use nostr_bbs_core::governance;
use wasm_bindgen::JsValue;

use super::broadcast::EventTreatment;
use super::storage::Stored;
use super::NostrRelayDO;

/// Rows examined per run.
pub(crate) const REPAIR_BATCH: u32 = 25;

/// A projection younger than this (by its receipt's `accepted_at`, the relay's
/// own clock) is left to the delivery that made it.
pub(crate) const REPAIR_MIN_AGE_SECS: u64 = 60;

/// A restored decision signed longer ago than this (by its `created_at`) is
/// stored without a broadcast. An orphan left by a lost isolate is
/// repaired within a few cron ticks and is announced; a decision restored
/// after a database reset is usually older and is not.
pub(crate) const REPAIR_ANNOUNCE_MAX_AGE_SECS: u64 = 3_600;

/// `settings` key holding the repair's cursor: `<decided_at>:<decision_id>` of
/// the last row examined, or absent to start from the newest.
pub(crate) const REPAIR_CURSOR_SETTING: &str = "governance_envelope_repair_cursor";

/// Where a cycle starts: past every `decided_at` (2^53 - 1, exact in a
/// JavaScript number).
pub(crate) const REPAIR_CURSOR_START: u64 = 9_007_199_254_740_991;

/// The cursor: the `(decided_at, decision_id)` of the last row examined.
pub(crate) type RepairCursor = (u64, String);

/// Read a cursor stored as `<decided_at>:<decision_id>`.
pub(crate) fn parse_cursor(text: &str) -> Option<RepairCursor> {
    let (at, id) = text.split_once(':')?;
    Some((at.parse().ok()?, id.to_string()))
}

/// Decision rows whose full signed event is kept but not stored, newest first,
/// skipping rows that carry a removal record or no `content`, ids and
/// addresses tombstoned under the signer, rows that are not their signer's
/// decision in force on the case (a newer decision row by the same signer on
/// the case exists: replacement by design, read from the rows) and
/// projections accepted after `?1`, after the cursor (`?3` its `decided_at`,
/// `?4` its decision id). Binds `?1` the age cut-off, `?2` the batch size.
pub(crate) const ORPHANED_DECISIONS_SQL: &str = "SELECT d.decision_id AS decision_id, \
       d.case_id AS case_id, d.signed_event AS signed_event, d.decided_at AS decided_at \
     FROM broker_decisions d \
     WHERE (d.decided_at < ?3 OR (d.decided_at = ?3 AND d.decision_id < ?4)) \
       AND json_valid(d.signed_event) \
       AND json_type(d.signed_event, '$.content') = 'text' \
       AND json_type(d.signed_event, '$.removed') IS NULL \
       AND NOT EXISTS (SELECT 1 FROM events e WHERE e.id = json_extract(d.signed_event, '$.id')) \
       AND NOT EXISTS (SELECT 1 FROM deleted_events t \
             WHERE t.id = json_extract(d.signed_event, '$.id') \
               AND t.pubkey = json_extract(d.signed_event, '$.pubkey') \
               AND NOT EXISTS (SELECT 1 FROM governance_receipts ta \
                     WHERE ta.event_id = t.id AND ta.accepted_at IS NOT NULL \
                       AND t.deleted_at <= ta.accepted_at)) \
       AND NOT EXISTS (SELECT 1 FROM deleted_addresses a \
             WHERE a.kind = 31403 AND a.pubkey = json_extract(d.signed_event, '$.pubkey') \
               AND a.d_tag = d.case_id \
               AND a.deleted_until >= json_extract(d.signed_event, '$.created_at')) \
       AND NOT EXISTS (SELECT 1 FROM broker_decisions n \
             WHERE n.case_id = d.case_id AND n.decision_id <> d.decision_id \
               AND lower(n.broker_pubkey) = lower(d.broker_pubkey) \
               AND (n.decided_at > d.decided_at \
                    OR (n.decided_at = d.decided_at AND n.decision_id < d.decision_id))) \
       AND NOT EXISTS (SELECT 1 FROM governance_receipts r \
             WHERE r.event_id = json_extract(d.signed_event, '$.id') AND r.accepted_at > ?1) \
     ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT ?2";

/// One row [`ORPHANED_DECISIONS_SQL`] returns.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub(crate) struct OrphanRow {
    pub(crate) decision_id: String,
    pub(crate) case_id: String,
    pub(crate) signed_event: String,
    pub(crate) decided_at: f64,
}

/// What one run did.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct RepairReport {
    /// Rows found without a stored envelope.
    pub(crate) scanned: u32,
    /// Envelopes stored by this run.
    pub(crate) restored: u32,
    /// Of those, stored without a broadcast (older than
    /// [`REPAIR_ANNOUNCE_MAX_AGE_SECS`]).
    pub(crate) restored_silently: u32,
    /// Rows whose signed event did not verify or did not match the row.
    pub(crate) unverifiable: u32,
    /// Their decision ids, for the operator's log.
    pub(crate) unverifiable_ids: Vec<String>,
    /// Envelopes the store refused or failed to write (retried next run).
    pub(crate) not_stored: u32,
}

/// The signed event in `row`, if it verifies and matches the row.
pub(crate) fn verified_envelope(row: &OrphanRow) -> Option<NostrEvent> {
    let event: NostrEvent = serde_json::from_str(&row.signed_event).ok()?;
    let matches = event.kind == governance::KIND_ACTION_RESPONSE
        && governance::extract_d_tag(&event.tags) == Some(row.case_id.as_str())
        && governance::decision_id_for_event(&event.id) == row.decision_id;
    (matches && verify_event(&event)).then_some(event)
}

/// The reads and writes the repair needs, so the pass is one piece of code for
/// the relay and its SQLite tests.
#[async_trait(?Send)]
pub(crate) trait RepairIo {
    /// [`ORPHANED_DECISIONS_SQL`] after `after` (the cursor).
    async fn orphaned(
        &self,
        accepted_before: u64,
        after: &RepairCursor,
        limit: u32,
    ) -> Result<Vec<OrphanRow>, String>;
    /// The stored cursor (`None` to start from the newest; a read that fails
    /// is `None` too, so the pass still runs).
    async fn cursor(&self) -> Option<RepairCursor>;
    /// Store the cursor (`None` clears it). Best effort.
    async fn set_cursor(&self, cursor: Option<&RepairCursor>);
    /// Store the envelope as the addressable kind it is (insert, then prune
    /// what it replaces).
    async fn restore(&self, event: &NostrEvent) -> Stored;
    /// Send a restored envelope to connected subscribers.
    async fn announce(&self, event: &NostrEvent);
}

/// Whether [`ORPHANED_DECISIONS_SQL`] still returns `row`: the same read, of
/// one row, from just before it in the page order (decision ids are hex, so
/// `~` sorts after every one).
async fn still_orphaned<I: RepairIo + ?Sized>(
    io: &I,
    now: u64,
    row: &OrphanRow,
) -> Result<bool, String> {
    let just_before = (row.decided_at as u64, format!("{}~", row.decision_id));
    let found = io
        .orphaned(now.saturating_sub(REPAIR_MIN_AGE_SECS), &just_before, 1)
        .await?;
    Ok(found.first().map(|r| &r.decision_id) == Some(&row.decision_id))
}

/// One bounded run at `now`.
pub(crate) async fn repair_envelopes<I: RepairIo + ?Sized>(
    io: &I,
    now: u64,
) -> Result<RepairReport, String> {
    let after = io
        .cursor()
        .await
        .unwrap_or_else(|| (REPAIR_CURSOR_START, String::new()));
    let rows = io
        .orphaned(
            now.saturating_sub(REPAIR_MIN_AGE_SECS),
            &after,
            REPAIR_BATCH,
        )
        .await?;
    let mut report = RepairReport {
        scanned: rows.len() as u32,
        ..Default::default()
    };
    for row in &rows {
        let Some(event) = verified_envelope(row) else {
            report.unverifiable += 1;
            report.unverifiable_ids.push(row.decision_id.clone());
            continue;
        };
        // The page was read before the rows above were stored: ask again
        // whether this one is still to be restored (a removal, a deletion or
        // a newer decision may have landed since). A removal that lands even
        // after this is refused by the store (`storage::DECISION_INSERT_SQL`).
        match still_orphaned(io, now, row).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => {
                report.not_stored += 1;
                continue;
            }
        }
        match io.restore(&event).await {
            Stored::New => {
                report.restored += 1;
                if event
                    .created_at
                    .saturating_add(REPAIR_ANNOUNCE_MAX_AGE_SECS)
                    >= now
                {
                    io.announce(&event).await;
                } else {
                    report.restored_silently += 1;
                }
            }
            // Another delivery stored it since the read: nothing to announce.
            Stored::Known => {}
            Stored::Failed => report.not_stored += 1,
        }
    }
    // A full page: the next run continues after its last row. A short one:
    // the cycle is done, and the next run starts again from the newest.
    let next = (rows.len() as u32 == REPAIR_BATCH)
        .then(|| {
            rows.last()
                .map(|r| (r.decided_at as u64, r.decision_id.clone()))
        })
        .flatten();
    io.set_cursor(next.as_ref()).await;
    Ok(report)
}

#[async_trait(?Send)]
impl RepairIo for NostrRelayDO {
    async fn orphaned(
        &self,
        accepted_before: u64,
        after: &RepairCursor,
        limit: u32,
    ) -> Result<Vec<OrphanRow>, String> {
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;
        db.prepare(ORPHANED_DECISIONS_SQL)
            .bind(&[
                JsValue::from_f64(accepted_before as f64),
                JsValue::from_f64(limit as f64),
                JsValue::from_f64(after.0 as f64),
                JsValue::from_str(&after.1),
            ])
            .map_err(|e| e.to_string())?
            .all()
            .await
            .map_err(|e| e.to_string())?
            .results::<OrphanRow>()
            .map_err(|e| e.to_string())
    }

    async fn cursor(&self) -> Option<RepairCursor> {
        #[derive(serde::Deserialize)]
        struct Row {
            value: String,
        }
        let db = self.env.d1("DB").ok()?;
        db.prepare("SELECT value FROM settings WHERE key = ?1 LIMIT 1")
            .bind(&[JsValue::from_str(REPAIR_CURSOR_SETTING)])
            .ok()?
            .first::<Row>(None)
            .await
            .ok()
            .flatten()
            .and_then(|r| parse_cursor(&r.value))
    }

    async fn set_cursor(&self, cursor: Option<&RepairCursor>) {
        let Ok(db) = self.env.d1("DB") else {
            return;
        };
        let bound = match cursor {
            Some((at, id)) => db
                .prepare(crate::signed_event_backfill::BACKFILL_SETTING_PUT_SQL)
                .bind(&[
                    JsValue::from_str(REPAIR_CURSOR_SETTING),
                    JsValue::from_str(&format!("{at}:{id}")),
                ]),
            None => db
                .prepare("DELETE FROM settings WHERE key = ?1")
                .bind(&[JsValue::from_str(REPAIR_CURSOR_SETTING)]),
        };
        if let Err(e) = match bound {
            Ok(stmt) => stmt.run().await.map(|_| ()),
            Err(e) => Err(e),
        } {
            worker::console_warn!("envelope repair: cursor not stored: {e}");
        }
    }

    async fn restore(&self, event: &NostrEvent) -> Stored {
        self.save_event(event, EventTreatment::ParameterizedReplaceable)
            .await
    }

    async fn announce(&self, event: &NostrEvent) {
        self.broadcast_event(event).await;
    }
}

impl NostrRelayDO {
    /// The cron's request to the Durable Object: run one repair and answer
    /// its report as JSON.
    pub(crate) async fn handle_envelope_repair(&self) -> worker::Result<worker::Response> {
        match repair_envelopes(self, crate::auth::js_now_secs()).await {
            Ok(report) => {
                for id in &report.unverifiable_ids {
                    worker::console_error!(
                        "envelope repair: decision {id} keeps a signed event that does not verify"
                    );
                }
                if report.scanned > 0 {
                    worker::console_log!(
                        "envelope repair: scanned={} restored={} restored_silently={} unverifiable={} not_stored={}",
                        report.scanned,
                        report.restored,
                        report.restored_silently,
                        report.unverifiable,
                        report.not_stored
                    );
                }
                worker::Response::from_json(&report)
            }
            Err(e) => {
                worker::console_error!("envelope repair failed: {e}");
                worker::Response::error(format!("envelope repair failed: {e}"), 500)
            }
        }
    }
}

/// The path the cron posts to on the Durable Object. The Worker forwards only
/// WebSocket upgrades to the Durable Object, so this is reachable only from
/// the Worker's own `scheduled` handler.
pub(crate) const REPAIR_PATH: &str = "/internal/governance/repair-envelopes";
