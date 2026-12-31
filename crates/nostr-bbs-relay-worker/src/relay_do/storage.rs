//! D1 event storage and whitelist management.
//!
//! Handles persisting events to D1, querying events for subscriptions,
//! and whitelist/auto-whitelist logic including first-user-is-admin.

use nostr_bbs_core::event::NostrEvent;
use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::*;

use crate::auth;

use super::broadcast::EventTreatment;
use super::filter::{self, NostrFilter};
use super::readable::Readable;
use super::NostrRelayDO;

// ---------------------------------------------------------------------------
// Security limits
// ---------------------------------------------------------------------------

const MAX_QUERY_LIMIT: u32 = 1000;

/// DoS bound on the TOTAL rows a single REQ/COUNT frame may scan across ALL of
/// its filters. The dispatcher already caps a frame to `MAX_FILTERS` filters
/// and each filter is clamped to `MAX_QUERY_LIMIT` rows, but without a
/// frame-wide budget a client could still force `MAX_FILTERS * MAX_QUERY_LIMIT`
/// rows of D1 work per frame. This makes that worst case an explicit, enforced
/// ceiling: once the budget is spent, remaining filters are clamped or skipped.
pub(crate) const MAX_ROWS_PER_FRAME: u32 = super::MAX_FILTERS as u32 * MAX_QUERY_LIMIT;

// ---------------------------------------------------------------------------
// Addressable (3xxxx) replacement
// ---------------------------------------------------------------------------

/// Insert an addressable event unless a stored row for the same
/// `(kind, pubkey, d_tag)` supersedes it (newer `created_at`, or equal
/// `created_at` with a lower id). Binds `?1..?9` as the plain insert does.
pub(crate) const ADDRESSABLE_INSERT_SQL: &str = "\
INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 \
WHERE NOT EXISTS ( \
    SELECT 1 FROM events \
    WHERE pubkey = ?2 AND kind = ?4 AND d_tag = ?8 AND id <> ?1 \
      AND (created_at > ?3 OR (created_at = ?3 AND id < ?1)) \
) \
ON CONFLICT (id) DO NOTHING";

/// [`ADDRESSABLE_INSERT_SQL`] for a kind-31403: also refused when the decision
/// row it projected records a moderator's removal. The ingest and the envelope
/// repair check that before they store, but a removal can commit in between;
/// this check is in the write itself. Same binds.
pub(crate) const DECISION_INSERT_SQL: &str = concat!(
    "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 \
     WHERE NOT EXISTS ( \
         SELECT 1 FROM events \
         WHERE pubkey = ?2 AND kind = ?4 AND d_tag = ?8 AND id <> ?1 \
           AND (created_at > ?3 OR (created_at = ?3 AND id < ?1)) \
     ) \
     AND NOT EXISTS (SELECT 1 FROM broker_decisions rd WHERE ",
    removal_recorded_row!(),
    ") ON CONFLICT (id) DO NOTHING"
);

/// The insert an addressable event of `kind` runs.
pub(crate) fn addressable_insert_sql(kind: u64) -> &'static str {
    if kind == nostr_bbs_core::governance::KIND_ACTION_RESPONSE {
        DECISION_INSERT_SQL
    } else {
        ADDRESSABLE_INSERT_SQL
    }
}

/// Delete the rows for the same `(kind, pubkey, d_tag)` that the incoming
/// event supersedes. Binds `?1` id, `?2` pubkey, `?3` created_at, `?4` kind,
/// `?5` d_tag. A kind-31402 uses [`REQUEST_PRUNE_SQL`] instead
/// ([`addressable_prune_sql`]).
pub(crate) const ADDRESSABLE_PRUNE_SQL: &str = "\
DELETE FROM events \
WHERE pubkey = ?2 AND kind = ?4 AND d_tag = ?5 AND id <> ?1 \
  AND (created_at < ?3 OR (created_at = ?3 AND id > ?1))";

/// [`ADDRESSABLE_PRUNE_SQL`] for a kind-31402: never a 31402 that has taken
/// effect (a request a case holds, an admitted appeal). Same binds.
///
/// A request re-post that passed the pre-check while its
/// case was open could otherwise prune the request a decision had just come
/// to cite, and an appeal whose `d` collided with an address could prune that
/// address's held request. A re-post the case does take leaves the replaced
/// request stored until the handler prunes again after the projection, when
/// the case no longer holds it (`case_holding::prune_replaced_requests`). A
/// 31403 is still replaced by its signer's newer 31403 on the case, by design:
/// the decision row keeps the signed event, and the envelope repair never
/// restores a replaced one.
pub(crate) const REQUEST_PRUNE_SQL: &str = concat!(
    "DELETE FROM events AS e \
     WHERE e.pubkey = ?2 AND e.kind = ?4 AND e.d_tag = ?5 AND e.id <> ?1 \
       AND (e.created_at < ?3 OR (e.created_at = ?3 AND e.id > ?1)) \
       AND NOT ",
    governance_projected!()
);

/// The prune an addressable event of `kind` runs after its insert.
pub(crate) fn addressable_prune_sql(kind: u64) -> &'static str {
    if kind == nostr_bbs_core::governance::KIND_ACTION_REQUEST {
        REQUEST_PRUNE_SQL
    } else {
        ADDRESSABLE_PRUNE_SQL
    }
}

/// Plain replaceable (kind 0, 3, 10000-19999) counterpart of
/// [`ADDRESSABLE_INSERT_SQL`]: the key is `(kind, pubkey)` with no `d_tag`.
/// Same NIP-01 order, same binds `?1..?9`.
const REPLACEABLE_INSERT_SQL: &str = "\
INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 \
WHERE NOT EXISTS ( \
    SELECT 1 FROM events \
    WHERE pubkey = ?2 AND kind = ?4 AND id <> ?1 \
      AND (created_at > ?3 OR (created_at = ?3 AND id < ?1)) \
) \
ON CONFLICT (id) DO NOTHING";

/// Plain replaceable counterpart of [`ADDRESSABLE_PRUNE_SQL`]. Binds `?1` id,
/// `?2` pubkey, `?3` created_at, `?4` kind.
const REPLACEABLE_PRUNE_SQL: &str = "\
DELETE FROM events \
WHERE pubkey = ?2 AND kind = ?4 AND id <> ?1 \
  AND (created_at < ?3 OR (created_at = ?3 AND id > ?1))";

// ---------------------------------------------------------------------------
// D1 row type for query results
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct EventRow {
    id: String,
    pubkey: String,
    created_at: f64,
    kind: f64,
    tags: String,
    content: String,
    sig: String,
}

impl EventRow {
    pub(crate) fn into_nostr_event(self) -> Option<NostrEvent> {
        let tags: Vec<Vec<String>> = serde_json::from_str(&self.tags).ok()?;
        Some(NostrEvent {
            id: self.id,
            pubkey: self.pubkey,
            created_at: self.created_at as u64,
            kind: self.kind as u64,
            tags,
            content: self.content,
            sig: self.sig,
        })
    }
}

// ---------------------------------------------------------------------------
// D1 event storage
// ---------------------------------------------------------------------------

/// What a save did to the `events` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stored {
    /// The row was inserted by this save.
    New,
    /// A regular event whose id was already stored: `ON CONFLICT DO
    /// NOTHING` kept the existing row and changed nothing. The submission
    /// is still acknowledged, as a repeat always was.
    Known,
    /// Nothing was stored: the write failed, or a newer version of a
    /// replaceable event refused it.
    Failed,
}

impl Stored {
    /// The outcome of a regular event's `INSERT … ON CONFLICT (id) DO
    /// NOTHING` that ran without error, from D1's change count for it:
    /// zero rows changed is exactly "the id was already stored". A count
    /// D1 did not report is read as a new row, so that nothing which
    /// follows a new row is ever skipped.
    pub(crate) fn of_insert(changes: Option<usize>) -> Self {
        match changes {
            Some(0) => Stored::Known,
            _ => Stored::New,
        }
    }

    /// Whether the event is in the store after the save (new or not).
    pub(crate) fn is_saved(self) -> bool {
        self != Stored::Failed
    }
}

/// What [`NostrRelayDO::count_channel_messages_cached`] found.
pub(crate) enum MessageCount {
    /// `(own channel, n)` for each channel, and the messages that expire.
    Groups(Vec<(String, u64)>, Vec<NostrEvent>),
    /// More channels than get a zone lookup each, more expiring messages than
    /// are kept, or no snapshot of a channel that is closed to whoever asks: the
    /// answer is counted from what they may read ([`NostrRelayDO::count_readable`]).
    Spread,
    /// The request itself is not one a snapshot serves.
    NotKept,
}

impl NostrRelayDO {
    pub(crate) async fn save_event(&self, event: &NostrEvent, treatment: EventTreatment) -> Stored {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return Stored::Failed,
        };

        let d_tag = filter::d_tag_value(event);
        let tags_json = match serde_json::to_string(&event.tags) {
            Ok(j) => j,
            Err(_) => return Stored::Failed,
        };
        let now = auth::js_now_secs();

        let insert_stmt = db.prepare(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (id) DO NOTHING",
        );

        let insert_binds = [
            JsValue::from_str(&event.id),
            JsValue::from_str(&event.pubkey),
            JsValue::from_f64(event.created_at as f64),
            JsValue::from_f64(event.kind as f64),
            JsValue::from_str(&tags_json),
            JsValue::from_str(&event.content),
            JsValue::from_str(&event.sig),
            JsValue::from_str(&d_tag),
            JsValue::from_f64(now as f64),
        ];

        let outcome = match treatment {
            EventTreatment::Replaceable => {
                // Same NIP-01 total order as the addressable arm below, keyed
                // on (kind, pubkey) alone. Before this, a late older kind 0 or
                // 10050 was stored beside the current one and acknowledged.
                let insert_stmt = db.prepare(REPLACEABLE_INSERT_SQL);
                let prune_stmt = db.prepare(REPLACEABLE_PRUNE_SQL);
                let prune_binds = [
                    JsValue::from_str(&event.id),
                    JsValue::from_str(&event.pubkey),
                    JsValue::from_f64(event.created_at as f64),
                    JsValue::from_f64(event.kind as f64),
                ];

                let insert_bound = match insert_stmt.bind(&insert_binds) {
                    Ok(s) => s,
                    Err(_) => return Stored::Failed,
                };
                let prune_bound = match prune_stmt.bind(&prune_binds) {
                    Ok(s) => s,
                    Err(_) => return Stored::Failed,
                };

                match db.batch(vec![insert_bound, prune_bound]).await {
                    Ok(results) => {
                        let landed = results
                            .first()
                            .and_then(|r| r.meta().ok().flatten())
                            .and_then(|m| m.changes)
                            .is_some_and(|n| n > 0);
                        if landed {
                            Stored::New
                        } else {
                            Stored::Failed
                        }
                    }
                    Err(_) => Stored::Failed,
                }
            }
            EventTreatment::ParameterizedReplaceable => {
                // NIP-01 replacement is a total order on (created_at, id):
                // the newer event wins and, on equal created_at, the
                // lexicographically lowest id. Insert only if no stored row
                // for this (kind, pubkey, d_tag) beats the incoming event,
                // then drop whatever the incoming event beats. The prune is
                // harmless when the insert was refused: a row the incoming
                // event beats is beaten by the row that refused it.
                let insert_stmt = db.prepare(addressable_insert_sql(event.kind));
                let prune_stmt = db.prepare(addressable_prune_sql(event.kind));
                let prune_binds = [
                    JsValue::from_str(&event.id),
                    JsValue::from_str(&event.pubkey),
                    JsValue::from_f64(event.created_at as f64),
                    JsValue::from_f64(event.kind as f64),
                    JsValue::from_str(&d_tag),
                ];

                let insert_bound = match insert_stmt.bind(&insert_binds) {
                    Ok(s) => s,
                    Err(_) => return Stored::Failed,
                };
                let prune_bound = match prune_stmt.bind(&prune_binds) {
                    Ok(s) => s,
                    Err(_) => return Stored::Failed,
                };

                // Report whether the INSERT landed. A stale event is refused by
                // the WHERE NOT EXISTS guard with no error, and the caller must
                // not broadcast or project an event the store did not keep
                // (moderation and broker projections are 3xxxx kinds too).
                match db.batch(vec![insert_bound, prune_bound]).await {
                    Ok(results) => {
                        let landed = results
                            .first()
                            .and_then(|r| r.meta().ok().flatten())
                            .and_then(|m| m.changes)
                            .is_some_and(|n| n > 0);
                        if landed {
                            Stored::New
                        } else {
                            Stored::Failed
                        }
                    }
                    Err(_) => Stored::Failed,
                }
            }
            EventTreatment::Regular => match insert_stmt.bind(&insert_binds) {
                // A repeat of a stored id conflicts, changes nothing and is
                // still a success; the change count tells the two apart.
                Ok(s) => match s.run().await {
                    Ok(result) => {
                        Stored::of_insert(result.meta().ok().flatten().and_then(|m| m.changes))
                    }
                    Err(_) => Stored::Failed,
                },
                Err(_) => Stored::Failed,
            },
            EventTreatment::Ephemeral => Stored::New,
        };
        let stored = outcome.is_saved();

        // Sprint v10: kind-0 ingest hook. Project the most-recent kind-0
        // metadata into the `profiles` table so name resolution and @mention
        // typeahead don't have to JSON-parse `events.content` on every read.
        // Failures are swallowed -- a bad kind-0 must never block event storage.
        if stored && event.kind == 0 {
            self.upsert_profile(event).await;
        }

        // Persist the channel creator at creation. `is_channel_creator` reads
        // this row, so a kind-5 deletion of the kind-40 event cannot strip the
        // creator's kind-41 rights. First write wins; failures never block storage.
        if stored && event.kind == 40 {
            if let Ok(stmt) = db
                .prepare(
                    "INSERT INTO channel_creators (channel_id, pubkey, created_at) \
                     VALUES (?1, ?2, ?3) ON CONFLICT (channel_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&event.id),
                    JsValue::from_str(&event.pubkey),
                    JsValue::from_f64(event.created_at as f64),
                ])
            {
                let _ = stmt.run().await;
            }
        }

        outcome
    }

    /// Parse `event.content` as a NIP-01 metadata JSON object and UPSERT
    /// the relevant fields into the `profiles` projection.
    ///
    /// Last-write-wins on `last_kind0_at` (driven by `event.created_at`); if
    /// an older kind-0 races in after a newer one, the WHERE guard keeps the
    /// newer record intact.
    async fn upsert_profile(&self, event: &NostrEvent) {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return,
        };

        let parsed: serde_json::Value = match serde_json::from_str(&event.content) {
            Ok(v) => v,
            Err(_) => return, // Malformed kind-0 content; skip silently.
        };

        let obj = match parsed.as_object() {
            Some(o) => o,
            None => return,
        };

        fn str_field(o: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
            o.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
        }

        let name = str_field(obj, "name");
        let display_name = str_field(obj, "display_name").or_else(|| str_field(obj, "displayName"));
        let picture = str_field(obj, "picture");
        let banner = str_field(obj, "banner");
        let about = str_field(obj, "about");
        let nip05 = str_field(obj, "nip05");
        let lud16 = str_field(obj, "lud16");

        let raw_event = match serde_json::to_string(&serde_json::json!({
            "id": event.id,
            "pubkey": event.pubkey,
            "created_at": event.created_at,
            "kind": event.kind,
            "tags": event.tags,
            "content": event.content,
            "sig": event.sig,
        })) {
            Ok(s) => s,
            Err(_) => return,
        };

        fn js_opt(v: Option<&str>) -> JsValue {
            match v {
                Some(s) => JsValue::from_str(s),
                None => JsValue::NULL,
            }
        }

        let stmt = db.prepare(
            "INSERT INTO profiles \
                (pubkey, name, display_name, picture, banner, about, nip05, lud16, \
                 last_kind0_at, raw_event) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (pubkey) DO UPDATE SET \
                 name = excluded.name, \
                 display_name = excluded.display_name, \
                 picture = excluded.picture, \
                 banner = excluded.banner, \
                 about = excluded.about, \
                 nip05 = excluded.nip05, \
                 lud16 = excluded.lud16, \
                 last_kind0_at = excluded.last_kind0_at, \
                 raw_event = excluded.raw_event \
             WHERE excluded.last_kind0_at >= profiles.last_kind0_at",
        );

        let binds = [
            JsValue::from_str(&event.pubkey),
            js_opt(name.as_deref()),
            js_opt(display_name.as_deref()),
            js_opt(picture.as_deref()),
            js_opt(banner.as_deref()),
            js_opt(about.as_deref()),
            js_opt(nip05.as_deref()),
            js_opt(lud16.as_deref()),
            JsValue::from_f64(event.created_at as f64),
            JsValue::from_str(&raw_event),
        ];

        if let Ok(bound) = stmt.bind(&binds) {
            let _ = bound.run().await;
        }
    }

    /// Run the grouped half of a message count: `(own channel, n)` pairs.
    /// `None` when D1 is unavailable or the statement fails.
    async fn run_count_groups(&self, q: &filter::FilterQuery) -> Option<Vec<(String, u64)>> {
        #[derive(Deserialize)]
        struct Group {
            ch: Option<String>,
            n: f64,
        }
        let db = self.env.d1("DB").ok()?;
        let params: Vec<JsValue> = q
            .params
            .iter()
            .map(|p| match p {
                filter::SqlParam::Text(s) => JsValue::from_str(s),
                filter::SqlParam::Int(n) => JsValue::from_f64(*n as f64),
            })
            .collect();
        let groups: Vec<Group> = db
            .prepare(&q.sql)
            .bind(&params)
            .ok()?
            .all()
            .await
            .ok()?
            .results()
            .ok()?;
        Some(
            groups
                .into_iter()
                .filter_map(|g| g.ch.map(|ch| (ch, g.n as u64)))
                .collect(),
        )
    }

    /// [`Self::count_channel_messages`] for `#e = value` from `since` to
    /// `until`, served from a snapshot (`read_cache::CountSnapshot`).
    ///
    /// A big channel's count reads every message in it (seconds of D1 time
    /// for the imported history, which froze D1 for every member). Now:
    /// - the snapshot is kept in DO storage, so it survives the DO
    ///   hibernating, and is taken once per channel;
    /// - taking it runs in windows of `COUNT_WINDOW_ROWS` rows with a pause
    ///   between them, so no single statement holds D1 for long;
    /// - only one full count per key runs at a time in this isolate;
    /// - a request reaching the snapshot adds the newer messages, one ending
    ///   a little before it subtracts the gap, both through the
    ///   `(name, value, created_at)` index.
    ///
    /// `open`: whether whoever asks may read the messages of `value`, a channel or
    /// a topic. For anybody else no snapshot is taken: how long that takes, and
    /// whether it is done in time, says how much there is.
    ///
    /// `Err`: D1 could not answer, and the caller must not report a count.
    pub(crate) async fn count_channel_messages_cached(
        &self,
        value: &str,
        open: bool,
        since: Option<u64>,
        until: Option<u64>,
    ) -> std::result::Result<MessageCount, String> {
        use super::read_cache::{
            count_key, merge_groups, plan_count, subtract_groups, CountPlan, COUNT_MAX_TS,
        };
        const FAILED: &str = "count read failed";
        let Some(key) = count_key(value, since) else {
            return Ok(MessageCount::NotKept);
        };
        let until = until.map(|u| u.min(COUNT_MAX_TS));
        let now = auth::js_now_secs();
        if !open
            && self.count_cache.get(&key, now).is_none()
            && self.load_count_snapshot(&key, now).await.is_none()
        {
            return Ok(MessageCount::Spread);
        }
        let snap = self.count_snapshot(&key, value, now).await?;
        // Too many expiring rows to keep: the snapshot cannot serve counts.
        let Some(base_rows) = snap.exceptions.clone() else {
            return Ok(MessageCount::Spread);
        };
        let (groups, rows) = match plan_count(&snap, until) {
            CountPlan::Delta { from } => {
                let q = filter::build_channel_count(value, Some(from), until);
                let newer = self.run_count_groups(&q.grouped).await.ok_or(FAILED)?;
                let mut rows = base_rows;
                rows.extend(
                    self.count_exception_rows(&q, MAX_ROWS_PER_FRAME)
                        .await
                        .ok_or(FAILED)?,
                );
                (merge_groups(&snap.groups, &newer), rows)
            }
            CountPlan::Subtract { lo, hi } => {
                let q = filter::build_channel_count(value, Some(lo), Some(hi));
                let gap = self.run_count_groups(&q.grouped).await.ok_or(FAILED)?;
                let cutoff = until.unwrap_or(u64::MAX);
                let rows = base_rows
                    .into_iter()
                    .filter(|e| e.created_at <= cutoff)
                    .collect();
                (subtract_groups(&snap.groups, &gap), rows)
            }
            // A request ending long before the snapshot: not served here
            // (uncached and attacker-triggerable); the generic path is
            // row-capped.
            CountPlan::Fresh => return Ok(MessageCount::NotKept),
        };
        if groups.len() > filter::COUNT_MAX_GROUPS {
            return Ok(MessageCount::Spread);
        }
        Ok(MessageCount::Groups(groups, drop_expired(rows, now)))
    }

    /// How many messages naming `value` the viewer may read, and whether there
    /// are more than were counted (`filter::build_readable_count`).
    pub(crate) async fn count_readable(
        &self,
        value: &str,
        since: Option<u64>,
        until: Option<u64>,
        viewer: &Readable,
    ) -> Option<(u64, bool)> {
        let q = filter::build_readable_count(value, since, until, auth::js_now_secs(), viewer);
        let n = self.run_count_groups(&q).await?.first()?.1;
        let most = filter::READABLE_COUNT_MAX;
        Some((n.min(most), n > most))
    }

    /// The current snapshot for `key`, rolled forward when old: memory, else
    /// DO storage, else a windowed full count to the present. Full counts and
    /// rolls are single-flight per key and at most
    /// `COUNT_FULL_MAX_CONCURRENT` at once across keys.
    async fn count_snapshot(
        &self,
        key: &str,
        value: &str,
        now: u64,
    ) -> std::result::Result<super::read_cache::CountSnapshot, String> {
        use super::read_cache::{
            merge_groups, should_roll, snapshot_exceptions, snapshot_horizon, CountSnapshot,
        };
        let current = match self.count_cache.get(key, now) {
            Some(s) => Some(s),
            None => self.load_count_snapshot(key, now).await,
        };
        if let Some(s) = &current {
            if !should_roll(s, now) {
                return Ok(s.clone());
            }
        }
        // A first build or a roll is needed. Never wait on one already
        // running: an older snapshot answers, else "busy, try again".
        if self.count_inflight.borrow().contains(key)
            || self.count_full_running.get() >= super::read_cache::COUNT_FULL_MAX_CONCURRENT
        {
            return current.ok_or_else(|| "count busy".to_string());
        }
        let _guard = InflightGuard::claim(&self.count_inflight, &self.count_full_running, key);
        let started = js_sys::Date::now();
        let snap = match current {
            Some(old) => {
                // Roll forward: fold in what arrived since, drop expired rows.
                let h = snapshot_horizon(now);
                let Some((groups, rows, windows)) = self
                    .windowed_count_n(value, Some(old.as_of.saturating_add(1)), h)
                    .await
                else {
                    // A failed roll still leaves a usable (older) snapshot.
                    return Ok(old);
                };
                let snap = CountSnapshot {
                    as_of: h,
                    groups: merge_groups(&old.groups, &groups),
                    exceptions: old.exceptions.and_then(|mut base| {
                        base.extend(rows);
                        snapshot_exceptions(&drop_expired(base, now))
                    }),
                    windows: old.windows,
                };
                console_log!(
                    "count roll {}: {} windows, {} messages, {:.0} ms",
                    &key[..8.min(key.len())],
                    windows,
                    snap.total(),
                    js_sys::Date::now() - started
                );
                snap
            }
            None => match self.build_snapshot_paced(key, value, now).await? {
                Some(snap) => snap,
                None => return Err("count building".into()),
            },
        };
        self.keep_count_snapshot(key, &snap, now).await;
        Ok(snap)
    }

    /// Build the first snapshot of `key` in paced windows, resuming saved
    /// progress and saving it after every window. `Ok(None)`: the request's
    /// time budget ran out first (progress kept for the next request).
    async fn build_snapshot_paced(
        &self,
        key: &str,
        value: &str,
        now: u64,
    ) -> std::result::Result<Option<super::read_cache::CountSnapshot>, String> {
        use super::read_cache::{
            next_window, partial_storage_key, snapshot_horizon, CountPartial,
            COUNT_BUILD_BUDGET_MS, COUNT_WINDOW_PAUSE_MS, COUNT_WINDOW_ROWS,
        };
        #[derive(Deserialize)]
        struct Edge {
            created_at: f64,
        }
        const FAILED: &str = "count read failed";
        let storage = self.state.storage();
        let pk = partial_storage_key(key);
        let mut part = match storage.get::<String>(&pk).await {
            Ok(Some(json)) => serde_json::from_str::<CountPartial>(&json)
                .unwrap_or_else(|_| CountPartial::start(snapshot_horizon(now))),
            _ => CountPartial::start(snapshot_horizon(now)),
        };
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;
        let started = js_sys::Date::now();
        let mut windows = 0u32;
        loop {
            let edge: Option<Edge> = db
                .prepare(filter::COUNT_WINDOW_EDGE_SQL)
                .bind(&[
                    JsValue::from_str(value),
                    JsValue::from_f64(part.lo as f64),
                    JsValue::from_f64(part.hi as f64),
                    JsValue::from_f64(f64::from(COUNT_WINDOW_ROWS)),
                ])
                .map_err(|e| e.to_string())?
                .first::<Edge>(None)
                .await
                .map_err(|e| e.to_string())?;
            let (w_lo, w_hi, next) =
                next_window(part.lo, edge.map(|e| e.created_at as u64), part.hi);
            let q = filter::build_channel_count(value, Some(w_lo), Some(w_hi));
            let groups = self.run_count_groups(&q.grouped).await.ok_or(FAILED)?;
            let rows = self
                .count_exception_rows(&q, MAX_ROWS_PER_FRAME)
                .await
                .ok_or(FAILED)?;
            part.absorb(&groups, rows);
            windows += 1;
            let Some(n) = next else {
                let snap = part.finish().built_in(windows);
                console_log!(
                    "count built {}: +{} windows, {} messages",
                    &key[..8.min(key.len())],
                    windows,
                    snap.total()
                );
                return Ok(Some(snap));
            };
            part.lo = n;
            // Too many own channels for the fast path: finish now, unservable.
            if part.groups.len() > filter::COUNT_MAX_GROUPS {
                return Ok(Some(part.finish().built_in(u32::MAX)));
            }
            if let Ok(json) = serde_json::to_string(&part) {
                if let Err(e) = storage.put(&pk, json).await {
                    console_error!("count partial not saved: {e:?}");
                }
            }
            if js_sys::Date::now() - started > COUNT_BUILD_BUDGET_MS {
                console_log!(
                    "count building {}: +{} windows, at {} of {}",
                    &key[..8.min(key.len())],
                    windows,
                    part.lo,
                    part.hi
                );
                return Ok(None);
            }
            worker::Delay::from(std::time::Duration::from_millis(COUNT_WINDOW_PAUSE_MS)).await;
        }
    }

    /// The snapshot persisted for `key`, if any (also put back in memory).
    async fn load_count_snapshot(
        &self,
        key: &str,
        now: u64,
    ) -> Option<super::read_cache::CountSnapshot> {
        let k = super::read_cache::snapshot_storage_key(key);
        let json = self
            .state
            .storage()
            .get::<String>(&k)
            .await
            .ok()
            .flatten()?;
        let s = serde_json::from_str::<super::read_cache::CountSnapshot>(&json).ok()?;
        self.count_cache.insert(key, s.clone(), now);
        Some(s)
    }

    /// Keep `snap` in memory, and in DO storage when big enough to matter.
    async fn keep_count_snapshot(
        &self,
        key: &str,
        snap: &super::read_cache::CountSnapshot,
        now: u64,
    ) {
        // A one-window count (a random id, a quiet channel) is cheap to
        // redo and is not cached, so such requests cannot flush the cache.
        if snap.windows <= 1 && !super::read_cache::persist_snapshot(snap) {
            return;
        }
        if self.count_cache.len() >= super::read_cache::COUNT_CACHE_MAX {
            self.count_cache.clear();
        }
        self.count_cache.insert(key, snap.clone(), now);
        if super::read_cache::persist_snapshot(snap) || snap.windows > 1 {
            if let Ok(json) = serde_json::to_string(snap) {
                let k = super::read_cache::snapshot_storage_key(key);
                if let Err(e) = self.state.storage().put(&k, json).await {
                    console_error!("count snapshot not persisted: {e:?}");
                    return;
                }
            }
        }
        // Stored: any part-built progress for this key is now obsolete.
        let _ = self
            .state
            .storage()
            .delete(&super::read_cache::partial_storage_key(key))
            .await;
    }

    /// A count of `#e = value` from `since` to `hi`, in windows, with the
    /// number of windows. Each window covers about `COUNT_WINDOW_ROWS` tag
    /// rows (edges read from the tag index); a pause between windows lets
    /// other queries run.
    async fn windowed_count_n(
        &self,
        value: &str,
        since: Option<u64>,
        hi: u64,
    ) -> Option<(Vec<(String, u64)>, Vec<NostrEvent>, u32)> {
        use super::read_cache::{merge_groups, next_window, COUNT_WINDOW_PAUSE_MS};
        let db = self.env.d1("DB").ok()?;
        let mut lo = since.unwrap_or(0);
        let mut groups: Vec<(String, u64)> = Vec::new();
        let mut rows: Vec<NostrEvent> = Vec::new();
        let mut windows = 0u32;
        loop {
            #[derive(Deserialize)]
            struct Edge {
                created_at: f64,
            }
            let edge: Option<Edge> = db
                .prepare(filter::COUNT_WINDOW_EDGE_SQL)
                .bind(&[
                    JsValue::from_str(value),
                    JsValue::from_f64(lo as f64),
                    JsValue::from_f64(hi as f64),
                    JsValue::from_f64(f64::from(super::read_cache::COUNT_WINDOW_ROWS)),
                ])
                .ok()?
                .first::<Edge>(None)
                .await
                .ok()?;
            let (w_lo, w_hi, next) = next_window(lo, edge.map(|e| e.created_at as u64), hi);
            let q = filter::build_channel_count(value, Some(w_lo), Some(w_hi));
            groups = merge_groups(&groups, &self.run_count_groups(&q.grouped).await?);
            rows.extend(self.count_exception_rows(&q, MAX_ROWS_PER_FRAME).await?);
            windows += 1;
            match next {
                Some(n) => {
                    lo = n;
                    worker::Delay::from(std::time::Duration::from_millis(COUNT_WINDOW_PAUSE_MS))
                        .await;
                }
                None => break,
            }
        }
        Some((groups, rows, windows))
    }

    /// Run an admin's count of a whole kind (`filter::build_admin_kind_count`):
    /// the number of events that never expire, those that do but have not yet,
    /// and whether the latter were cut at `MAX_ROWS_PER_FRAME` (the same DoS
    /// bound as every read; normally there are none). `None` when D1 is
    /// unavailable or a statement fails, so the caller can fall back to the
    /// generic path.
    pub(crate) async fn count_admin_kind(
        &self,
        kind: u64,
        since: Option<u64>,
        until: Option<u64>,
    ) -> Option<(u64, Vec<NostrEvent>, bool)> {
        let q = filter::build_admin_kind_count(kind, since, until, auth::js_now_secs());
        let groups = self.run_count_groups(&q.grouped).await?;
        let (rows, cut) = cut_rows(self.count_rows(&q.exceptions).await?);
        Some((groups.iter().map(|(_, n)| *n).sum(), rows, cut))
    }

    /// The exception rows of a message count, at most `limit`, as the
    /// statement returns them.
    async fn count_exception_rows(
        &self,
        q: &filter::ChannelCountQueries,
        limit: u32,
    ) -> Option<Vec<NostrEvent>> {
        self.count_rows(&filter::FilterQuery {
            sql: format!("{} LIMIT {limit}", q.exceptions.sql),
            params: q.exceptions.params.clone(),
        })
        .await
    }

    /// The events a message count's statement returns.
    async fn count_rows(&self, q: &filter::FilterQuery) -> Option<Vec<NostrEvent>> {
        let db = self.env.d1("DB").ok()?;
        let bind = |p: &[filter::SqlParam]| -> Vec<JsValue> {
            p.iter()
                .map(|p| match p {
                    filter::SqlParam::Text(s) => JsValue::from_str(s),
                    filter::SqlParam::Int(n) => JsValue::from_f64(*n as f64),
                })
                .collect()
        };
        let rows: Vec<EventRow> = db
            .prepare(&q.sql)
            .bind(&bind(&q.params))
            .ok()?
            .all()
            .await
            .ok()?
            .results()
            .ok()?;
        Some(
            rows.into_iter()
                .filter_map(EventRow::into_nostr_event)
                .collect(),
        )
    }

    /// The events matching `filters`, without those `viewer` keeps from its
    /// reader (they take no place under a limit), or `Err` when D1 could not answer (for
    /// example "D1 DB is overloaded"): the caller must not present a failed
    /// read as a complete empty one.
    pub(crate) async fn query_events_checked(
        &self,
        filters: &[NostrFilter],
        viewer: &Readable,
    ) -> std::result::Result<Vec<NostrEvent>, String> {
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;

        let now = auth::js_now_secs();
        let mut events = Vec::new();

        // Per-frame row budget (DoS bound). Spent down as each filter's clamped
        // limit is consumed; once exhausted, remaining filters are skipped so a
        // single REQ/COUNT can never scan more than `MAX_ROWS_PER_FRAME` rows.
        let mut rows_budget: u32 = MAX_ROWS_PER_FRAME;

        for filter in filters {
            if rows_budget == 0 {
                break;
            }

            let limit = filter
                .limit
                .unwrap_or(500)
                .min(MAX_QUERY_LIMIT)
                .min(rows_budget);
            rows_budget -= limit;

            // One statement per filter; see `filter::build_filter_query` for
            // how a tag filter walks `idx_event_tags_time` newest-first so a
            // page costs about `limit` rows, not the whole channel.
            let query = filter::build_filter_query(filter, limit, Some(viewer));
            let sql = query.sql;
            let params: Vec<JsValue> = query
                .params
                .iter()
                .map(|p| match p {
                    filter::SqlParam::Text(s) => JsValue::from_str(s),
                    filter::SqlParam::Int(n) => JsValue::from_f64(*n as f64),
                })
                .collect();

            // A statement that cannot be built is this filter's own fault
            // (skipped, as before); a statement D1 fails to run is not.
            let Ok(stmt) = db.prepare(&sql).bind(&params) else {
                continue;
            };
            let result = stmt.all().await.map_err(|e| e.to_string())?;
            let rows: Vec<EventRow> = result.results().map_err(|e| e.to_string())?;

            let parsed: Vec<NostrEvent> = rows
                .into_iter()
                .filter_map(EventRow::into_nostr_event)
                .collect();
            // NIP-40: skip expired events at the application layer, except a
            // governance event that has taken effect, looked up in
            // one statement for the expired 31402/31403s of this page.
            let to_check: Vec<&str> = parsed
                .iter()
                .filter(|e| expiry_needs_lookup(e, now))
                .map(|e| e.id.as_str())
                .collect();
            let kept = if to_check.is_empty() {
                std::collections::HashSet::new()
            } else {
                self.taken_effect_among(&db, &to_check).await
            };
            for event in parsed {
                if !hidden_at_read(&event, now, kept.contains(event.id.as_str())) {
                    events.push(event);
                }
            }
        }

        Ok(events)
    }

    /// The ids among `ids` that are governance events that have taken effect.
    /// A lookup that fails keeps them all: evidence errs towards being served.
    async fn taken_effect_among(
        &self,
        db: &D1Database,
        ids: &[&str],
    ) -> std::collections::HashSet<String> {
        #[derive(Deserialize)]
        struct Row {
            id: String,
        }
        let all = || ids.iter().map(|s| s.to_string()).collect();
        let Ok(json) = serde_json::to_string(ids) else {
            return all();
        };
        let Ok(stmt) = db
            .prepare(super::governance_deletion::TAKEN_EFFECT_AMONG_SQL)
            .bind(&[JsValue::from_str(&json)])
        else {
            return all();
        };
        match stmt.all().await.and_then(|r| r.results::<Row>()) {
            Ok(rows) => rows.into_iter().map(|r| r.id).collect(),
            Err(e) => {
                console_error!("expiry exemption lookup failed, serving all: {e}");
                all()
            }
        }
    }
}

/// Marks a count key as being counted, and holds one of the isolate's full
/// count slots, until dropped (any exit path).
struct InflightGuard<'a> {
    set: &'a std::cell::RefCell<std::collections::HashSet<String>>,
    running: &'a std::cell::Cell<u32>,
    key: String,
}

impl<'a> InflightGuard<'a> {
    fn claim(
        set: &'a std::cell::RefCell<std::collections::HashSet<String>>,
        running: &'a std::cell::Cell<u32>,
        key: &str,
    ) -> Self {
        set.borrow_mut().insert(key.to_string());
        running.set(running.get() + 1);
        Self {
            set,
            running,
            key: key.to_string(),
        }
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.set.borrow_mut().remove(&self.key);
        self.running.set(self.running.get().saturating_sub(1));
    }
}

/// Whether `event` carries a NIP-40 `expiration` (unix seconds) that has
/// passed at `now`.
pub(crate) fn nip40_expired(event: &NostrEvent, now: u64) -> bool {
    filter::tag_value(event, "expiration")
        .and_then(|exp| exp.parse::<u64>().ok())
        .is_some_and(|exp_ts| exp_ts < now)
}

/// Whether the REQ path hides `event` at `now`: it has expired (NIP-40) and
/// is not a governance event that has taken effect (`taken_effect`, read by
/// [`super::governance_deletion::TAKEN_EFFECT_AMONG_SQL`]):
/// such an event is evidence, served for as long as its effect stands.
pub(crate) fn hidden_at_read(event: &NostrEvent, now: u64, taken_effect: bool) -> bool {
    nip40_expired(event, now) && !taken_effect
}

/// Whether an expired `event` must be looked up before it is hidden: only a
/// 31402 or 31403 can have taken effect.
pub(crate) fn expiry_needs_lookup(event: &NostrEvent, now: u64) -> bool {
    matches!(event.kind, 31402 | 31403) && nip40_expired(event, now)
}

/// The first `MAX_ROWS_PER_FRAME` of `rows`, and whether there were more.
pub(crate) fn cut_rows<T>(mut rows: Vec<T>) -> (Vec<T>, bool) {
    let cut = rows.len() > MAX_ROWS_PER_FRAME as usize;
    rows.truncate(MAX_ROWS_PER_FRAME as usize);
    (rows, cut)
}

/// `rows` without those whose NIP-40 `expiration` has passed at `now`.
/// Used for kind-42 message counts only, which hold no governance event.
fn drop_expired(rows: Vec<NostrEvent>, now: u64) -> Vec<NostrEvent> {
    rows.into_iter()
        .filter(|event| !nip40_expired(event, now))
        .collect()
}

// ---------------------------------------------------------------------------
// Whitelist check
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Whether `pubkey` is on the whitelist, failing closed: a lookup D1
    /// could not answer counts as "no".
    pub(crate) async fn is_whitelisted(&self, pubkey: &str) -> bool {
        self.whitelist_lookup(pubkey).await.unwrap_or(false)
    }

    /// Whether `pubkey` is on the whitelist, or `Err` when D1 could not
    /// answer, so a write refused for that reason can say so rather than
    /// telling a member they are not allowed to post.
    ///
    /// The lookup is a read, so a failed attempt is retried after each pause
    /// in [`WHITELIST_RETRY_PAUSES_MS`] before the error is returned: one D1
    /// hiccup (a dropped connection, a query queued behind a slow one) no
    /// longer refuses a member's post. Still fails closed when every attempt
    /// fails.
    pub(crate) async fn whitelist_lookup(&self, pubkey: &str) -> std::result::Result<bool, String> {
        let mut attempt = 0usize;
        loop {
            match self.whitelist_lookup_once(pubkey).await {
                Ok(found) => return Ok(found),
                Err(e) => {
                    let Some(pause) = WHITELIST_RETRY_PAUSES_MS.get(attempt) else {
                        return Err(e);
                    };
                    attempt += 1;
                    console_error!("whitelist lookup attempt {attempt} failed, retrying: {e}");
                    worker::Delay::from(std::time::Duration::from_millis(*pause)).await;
                }
            }
        }
    }

    /// One attempt of [`Self::whitelist_lookup`].
    async fn whitelist_lookup_once(&self, pubkey: &str) -> std::result::Result<bool, String> {
        let db = self.env.d1("DB").map_err(|e| e.to_string())?;
        let now = auth::js_now_secs();
        let stmt = db
            .prepare(WHITELIST_LOOKUP_SQL)
            .bind(&[JsValue::from_str(pubkey), JsValue::from_f64(now as f64)])
            .map_err(|e| e.to_string())?;
        stmt.first::<serde_json::Value>(None)
            .await
            .map(|row| row.is_some())
            .map_err(|e| e.to_string())
    }
}

/// Whether a pubkey is an unexpired member. Binds: `?1` pubkey (compared as
/// written, so callers pass lower case), `?2` now.
pub(crate) const WHITELIST_LOOKUP_SQL: &str = "SELECT 1 as found FROM whitelist \
    WHERE pubkey = ?1 AND (expires_at IS NULL OR expires_at > ?2)";

/// Pauses before the second and third attempts of a whitelist lookup. Short
/// enough that a member does not notice, long enough to outlast one slow query
/// ahead of it in D1's queue.
const WHITELIST_RETRY_PAUSES_MS: [u64; 2] = [80, 250];

#[cfg(test)]
mod addressable_tests {
    use super::*;
    use rusqlite::{params, Connection};

    const PK: &str = "aa";
    const KIND: i64 = 30023;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
        conn
    }

    /// Run the same two statements `save_event` batches, in the same order.
    fn save(conn: &Connection, id: &str, created_at: i64, d_tag: &str) {
        conn.execute(
            ADDRESSABLE_INSERT_SQL,
            params![id, PK, created_at, KIND, "[]", "c", "s", d_tag, 0],
        )
        .unwrap();
        conn.execute(
            ADDRESSABLE_PRUNE_SQL,
            params![id, PK, created_at, KIND, d_tag],
        )
        .unwrap();
    }

    fn ids(conn: &Connection, d_tag: &str) -> Vec<String> {
        let mut st = conn
            .prepare("SELECT id FROM events WHERE d_tag = ?1 ORDER BY id")
            .unwrap();
        st.query_map([d_tag], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn newer_event_replaces_older() {
        let conn = db();
        save(&conn, "old", 100, "x");
        save(&conn, "new", 200, "x");
        assert_eq!(ids(&conn, "x"), ["new"]);
    }

    #[test]
    fn late_older_event_is_refused() {
        let conn = db();
        save(&conn, "new", 200, "x");
        save(&conn, "old", 100, "x");
        assert_eq!(ids(&conn, "x"), ["new"]);
    }

    #[test]
    fn same_second_lower_id_wins() {
        let conn = db();
        save(&conn, "bbb", 100, "x");
        save(&conn, "aaa", 100, "x");
        assert_eq!(ids(&conn, "x"), ["aaa"]);
    }

    #[test]
    fn same_second_higher_id_is_refused() {
        let conn = db();
        save(&conn, "aaa", 100, "x");
        save(&conn, "bbb", 100, "x");
        assert_eq!(ids(&conn, "x"), ["aaa"]);
    }

    #[test]
    fn resending_the_stored_event_keeps_it_and_other_d_tags_are_independent() {
        let conn = db();
        save(&conn, "aaa", 100, "x");
        save(&conn, "aaa", 100, "x");
        save(&conn, "zzz", 50, "y");
        assert_eq!(ids(&conn, "x"), ["aaa"]);
        assert_eq!(ids(&conn, "y"), ["zzz"]);
    }

    // Plain replaceable kinds (0, 3, 1xxxx): same order, keyed on (kind, pubkey).

    const RKIND: i64 = 10050;

    fn save_r(conn: &Connection, id: &str, created_at: i64) -> usize {
        let n = conn
            .execute(
                REPLACEABLE_INSERT_SQL,
                params![id, PK, created_at, RKIND, "[]", "c", "s", "", 0],
            )
            .unwrap();
        conn.execute(REPLACEABLE_PRUNE_SQL, params![id, PK, created_at, RKIND])
            .unwrap();
        n
    }

    fn ids_r(conn: &Connection) -> Vec<String> {
        let mut st = conn
            .prepare("SELECT id FROM events WHERE pubkey = ?1 AND kind = ?2 ORDER BY id")
            .unwrap();
        st.query_map(params![PK, RKIND], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn replaceable_newer_replaces_older_and_reports_one_change() {
        let conn = db();
        assert_eq!(save_r(&conn, "old", 100), 1);
        assert_eq!(save_r(&conn, "new", 200), 1);
        assert_eq!(ids_r(&conn), ["new"]);
    }

    #[test]
    fn replaceable_late_older_event_is_refused_and_reports_zero_changes() {
        let conn = db();
        save_r(&conn, "new", 200);
        assert_eq!(save_r(&conn, "old", 100), 0);
        assert_eq!(ids_r(&conn), ["new"]);
    }

    #[test]
    fn replaceable_same_second_lower_id_wins() {
        let conn = db();
        save_r(&conn, "bbb", 100);
        assert_eq!(save_r(&conn, "aaa", 100), 1);
        assert_eq!(ids_r(&conn), ["aaa"]);
        assert_eq!(save_r(&conn, "ccc", 100), 0);
        assert_eq!(ids_r(&conn), ["aaa"]);
    }

    #[test]
    fn replaceable_is_independent_of_addressable_rows() {
        let conn = db();
        save(&conn, "addr", 100, "x");
        save_r(&conn, "repl", 50);
        assert_eq!(ids(&conn, "x"), ["addr"]);
        assert_eq!(ids_r(&conn), ["repl"]);
    }
}
