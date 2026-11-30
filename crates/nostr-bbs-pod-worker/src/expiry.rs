//! Automatic removal of zone videos 14 days after upload.
//!
//! Each video upload writes a `media_expiry` row (in `REPLAY_DB`, beside
//! `quota_usage`) BEFORE the R2 object, so a video never exists without a row.
//! The hourly cron ([`sweep`]) deletes due objects and returns their bytes to
//! the owner's quota. The refund is one D1 batch that updates `quota_usage`
//! only while the row exists and then deletes the row, so however a sweep, a
//! retry and an owner or admin DELETE interleave, the bytes come back once.
//!
//! After a successful R2 put the upload re-reads its row ([`row_state`]). A
//! DELETE that raced the put has already removed the row and refunded the bytes,
//! so the object that then landed is deleted again and the upload fails: a
//! video never outlives its row, and the bytes are never refunded twice.
//!
//! Schema changes here are additive only (`CREATE … IF NOT EXISTS`).

use nostr_bbs_core::d1_helpers::{js_i64, js_str};
use worker::*;

/// The expiry table.
pub const DDL_MEDIA_EXPIRY: &str = "CREATE TABLE IF NOT EXISTS media_expiry (\
     r2_key TEXT PRIMARY KEY, \
     owner TEXT NOT NULL, \
     bytes INTEGER NOT NULL CHECK (bytes >= 0), \
     created_at INTEGER NOT NULL, \
     expires_at INTEGER NOT NULL)";

/// Index for the sweep's due-row scan.
pub const DDL_MEDIA_EXPIRY_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS idx_media_expiry_due ON media_expiry (expires_at)";

/// Record a video before its object is written. Binds: key, owner, bytes,
/// created_at, expires_at. A conflict changes no row (the caller answers 412).
pub const SQL_INSERT: &str = "INSERT INTO media_expiry \
     (r2_key, owner, bytes, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5) \
     ON CONFLICT(r2_key) DO NOTHING";

/// Refund half of the refund batch: return `?2` bytes to `?1` only while the
/// row `?4` still exists. Binds: owner, bytes, now, key.
pub const SQL_REFUND_IF_ROW: &str = "UPDATE quota_usage \
     SET used_bytes = MAX(0, used_bytes - ?2), updated_at = ?3 \
     WHERE pubkey = ?1 AND EXISTS (SELECT 1 FROM media_expiry WHERE r2_key = ?4)";

/// Delete half of the refund batch. Binds: key.
pub const SQL_DELETE_ROW: &str = "DELETE FROM media_expiry WHERE r2_key = ?1";

/// Every row of one pod, for deprovision. Binds: `pods/<owner>/` (compared as
/// a literal prefix, so no `LIKE` escaping is involved).
pub const SQL_DELETE_POD_ROWS: &str =
    "DELETE FROM media_expiry WHERE substr(r2_key, 1, length(?1)) = ?1";

/// Rows per page of the sweep's due scan.
pub const SWEEP_PAGE: usize = 100;

/// Pages one sweep run may read (bounds the run's subrequests: each row costs
/// an R2 delete and a D1 batch).
pub const MAX_SWEEP_PAGES: usize = 2;

/// One page of due rows. Binds: now.
pub const SQL_DUE: &str = "SELECT r2_key, owner, bytes FROM media_expiry \
     WHERE expires_at <= ?1 ORDER BY expires_at LIMIT 100";

/// The row for one key. Binds: key.
pub const SQL_ROW_FOR_KEY: &str = "SELECT r2_key, owner, bytes FROM media_expiry WHERE r2_key = ?1";

/// Prefix under which every key of one pod lives.
pub fn pod_prefix(owner: &str) -> String {
    format!("pods/{owner}/")
}

/// Whether the sweep should read another page: the last page was full, it
/// made progress (a page of failing deletes would only return itself), and
/// the page budget is not spent.
pub fn read_next_page(page_len: usize, progressed: usize, pages_read: usize) -> bool {
    page_len >= SWEEP_PAGE && progressed > 0 && pages_read < MAX_SWEEP_PAGES
}

/// How the R2 put of an upload ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutResult {
    /// Written.
    Written,
    /// Refused by the create-only condition: nothing of ours was written.
    Refused,
    /// R2 errored; the write may or may not have landed.
    Errored,
}

/// What to do with the reservation (and, for a video, the row) after a put.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settle {
    /// Leave both: the upload stands, or the outcome is unknown and the sweep
    /// is the backstop.
    Keep,
    /// Return the reservation (an EPUB: no row exists).
    RefundReservation,
    /// Return the reservation and drop the row in one batch (a video).
    RefundAndForget,
}

/// The post-put decision. `object_absent` is a head that verifiably found no
/// object; it is consulted only for [`PutResult::Errored`], where a refund
/// without it could leave a stored object unbilled.
pub fn settle_after_put(put: PutResult, video: bool, object_absent: bool) -> Settle {
    let refund = if video {
        Settle::RefundAndForget
    } else {
        Settle::RefundReservation
    };
    match put {
        PutResult::Written => Settle::Keep,
        PutResult::Refused => refund,
        PutResult::Errored if object_absent => refund,
        PutResult::Errored => Settle::Keep,
    }
}

/// A bind value, shared by the D1 calls and the SQLite tests so both run the
/// same statements with the same arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// TEXT.
    Text(String),
    /// INTEGER.
    Int(i64),
}

impl Arg {
    fn to_js(&self) -> wasm_bindgen::JsValue {
        match self {
            Arg::Text(s) => js_str(s),
            Arg::Int(n) => js_i64(*n),
        }
    }
}

fn to_js(args: &[Arg]) -> Vec<wasm_bindgen::JsValue> {
    args.iter().map(Arg::to_js).collect()
}

/// Arguments for [`SQL_INSERT`].
pub fn insert_args(key: &str, owner: &str, bytes: u64, now: u64, expires_at: u64) -> [Arg; 5] {
    [
        Arg::Text(key.into()),
        Arg::Text(owner.into()),
        Arg::Int(bytes as i64),
        Arg::Int(now as i64),
        Arg::Int(expires_at as i64),
    ]
}

/// Arguments for [`SQL_REFUND_IF_ROW`].
pub fn refund_args(owner: &str, bytes: u64, now: u64, key: &str) -> [Arg; 4] {
    [
        Arg::Text(owner.into()),
        Arg::Int(bytes as i64),
        Arg::Int(now as i64),
        Arg::Text(key.into()),
    ]
}

/// Arguments for [`SQL_DELETE_ROW`] and [`SQL_ROW_FOR_KEY`].
pub fn key_args(key: &str) -> [Arg; 1] {
    [Arg::Text(key.into())]
}

/// A `media_expiry` row as the sweep and DELETE read it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ExpiryRow {
    /// `pods/<owner>/media/zones/<zone>/<name>`.
    pub r2_key: String,
    /// Quota account (pod owner hex).
    pub owner: String,
    /// Bytes reserved for the object.
    #[serde(deserialize_with = "de_u64")]
    pub bytes: u64,
}

/// D1 hands integers to JS as numbers (f64).
fn de_u64<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let v = <f64 as serde::Deserialize>::deserialize(d)?;
    Ok(if v.is_finite() && v > 0.0 {
        v as u64
    } else {
        0
    })
}

/// Counters for the one log line a sweep writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepStats {
    /// Due rows read this run.
    pub due: usize,
    /// R2 deletes that succeeded.
    pub deleted: usize,
    /// R2 deletes that failed (row kept; retried next run).
    pub r2_failed: usize,
    /// Refund batches that failed (row kept; retried next run).
    pub d1_failed: usize,
}

impl SweepStats {
    /// `{"media_sweep":{"due":n,"deleted":d,"r2_failed":f,"d1_failed":g}}`.
    pub fn log_line(&self) -> String {
        format!(
            r#"{{"media_sweep":{{"due":{},"deleted":{},"r2_failed":{},"d1_failed":{}}}}}"#,
            self.due, self.deleted, self.r2_failed, self.d1_failed
        )
    }
}

/// Create the expiry table and index (idempotent; errors ignored, as the
/// other bootstraps do).
pub async fn ensure_media_schema(db: &D1Database) {
    for ddl in [DDL_MEDIA_EXPIRY, DDL_MEDIA_EXPIRY_INDEX] {
        let _ = db.prepare(ddl).run().await;
    }
}

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Outcome of [`record_upload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Row written.
    Recorded,
    /// A row for this key already exists.
    Exists,
}

/// Write the row for a video about to be stored.
pub async fn record_upload(
    db: &D1Database,
    key: &str,
    owner: &str,
    bytes: u64,
    expires_at: u64,
) -> Result<RecordOutcome> {
    let args = insert_args(key, owner, bytes, now_secs(), expires_at);
    let result = db.prepare(SQL_INSERT).bind(&to_js(&args))?.run().await?;
    let changed = match result.meta()? {
        Some(meta) => meta.changes.or(meta.rows_written),
        None => None,
    };
    match changed {
        Some(0) => Ok(RecordOutcome::Exists),
        Some(_) => Ok(RecordOutcome::Recorded),
        None => Err(Error::RustError(
            "D1 omitted the changed-row count for media_expiry".into(),
        )),
    }
}

/// The row for `key`, if any.
pub async fn row_for_key(db: &D1Database, key: &str) -> Result<Option<ExpiryRow>> {
    db.prepare(SQL_ROW_FOR_KEY)
        .bind(&to_js(&key_args(key)))?
        .first::<ExpiryRow>(None)
        .await
}

/// Whether a video's row is still there once its object has been written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowState {
    /// The row exists: the upload stands.
    Present,
    /// The row is gone (a DELETE or sweep took it and refunded the bytes).
    Gone,
    /// D1 could not say.
    Unknown,
}

/// Re-read the row for `key` after the R2 put.
pub async fn row_state(db: &D1Database, key: &str) -> RowState {
    match row_for_key(db, key).await {
        Ok(Some(_)) => RowState::Present,
        Ok(None) => RowState::Gone,
        Err(_) => RowState::Unknown,
    }
}

/// Delete every row of `owner`'s pod (deprovision; the objects and their
/// bytes are accounted for by the caller, so no refund happens here).
pub async fn forget_pod(db: &D1Database, owner: &str) -> Result<()> {
    db.prepare(SQL_DELETE_POD_ROWS)
        .bind(&to_js(&[Arg::Text(pod_prefix(owner))]))?
        .run()
        .await?;
    Ok(())
}

/// The refund batch: return `bytes` to `owner` if the row for `key` exists,
/// and delete the row, in one D1 transaction.
pub async fn refund_and_forget(db: &D1Database, owner: &str, bytes: u64, key: &str) -> Result<()> {
    let refund =
        db.prepare(SQL_REFUND_IF_ROW)
            .bind(&to_js(&refund_args(owner, bytes, now_secs(), key)))?;
    let forget = db.prepare(SQL_DELETE_ROW).bind(&to_js(&key_args(key)))?;
    db.batch(vec![refund, forget]).await?;
    Ok(())
}

/// The hourly sweep: schema first (a cron isolate may run before any fetch),
/// then up to [`MAX_SWEEP_PAGES`] pages of due rows; per row, R2 delete then the refund batch. A
/// failure keeps the row for the next run. Logs one line.
pub async fn sweep(env: &Env) {
    crate::payments::ensure_payment_schema(env, "REPLAY_DB").await;
    let Ok(db) = env.d1("REPLAY_DB") else {
        console_error!("{{\"media_sweep\":{{\"error\":\"REPLAY_DB unbound\"}}}}");
        return;
    };
    ensure_media_schema(&db).await;
    let Ok(bucket) = env.bucket("PODS") else {
        console_error!("{{\"media_sweep\":{{\"error\":\"PODS unbound\"}}}}");
        return;
    };
    let mut stats = SweepStats::default();
    let mut pages_read = 0;
    loop {
        let due = match db
            .prepare(SQL_DUE)
            .bind(&to_js(&[Arg::Int(now_secs() as i64)]))
        {
            Ok(stmt) => stmt.all().await.and_then(|r| r.results::<ExpiryRow>()),
            Err(e) => Err(e),
        };
        let rows = match due {
            Ok(rows) => rows,
            Err(_) => {
                console_error!("{{\"media_sweep\":{{\"error\":\"due query failed\"}}}}");
                break;
            }
        };
        pages_read += 1;
        stats.due += rows.len();
        let page_len = rows.len();
        let mut progressed = 0;
        for row in rows {
            if bucket.delete(&row.r2_key).await.is_err() {
                stats.r2_failed += 1;
                continue;
            }
            stats.deleted += 1;
            if refund_and_forget(&db, &row.owner, row.bytes, &row.r2_key)
                .await
                .is_err()
            {
                stats.d1_failed += 1;
            } else {
                progressed += 1;
            }
        }
        if !read_next_page(page_len, progressed, pages_read) {
            break;
        }
    }
    console_log!("{}", stats.log_line());
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::pay_ledger::{DDL_QUOTA_USAGE, DDL_QUOTA_USAGE_LIMIT_EXPLICIT};
    use rusqlite::{params_from_iter, types::Value, Connection};

    const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KEY: &str = "pods/aaaa/media/zones/zone1/1800000000000-0a1b-clip.mp4";

    fn sql(args: &[Arg]) -> Vec<Value> {
        args.iter()
            .map(|a| match a {
                Arg::Text(s) => Value::Text(s.clone()),
                Arg::Int(n) => Value::Integer(*n),
            })
            .collect()
    }

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(DDL_QUOTA_USAGE).unwrap();
        db.execute_batch(DDL_QUOTA_USAGE_LIMIT_EXPLICIT).unwrap();
        db.execute_batch(DDL_MEDIA_EXPIRY).unwrap();
        db.execute_batch(DDL_MEDIA_EXPIRY_INDEX).unwrap();
        // Idempotent: a second bootstrap changes nothing.
        db.execute_batch(DDL_MEDIA_EXPIRY).unwrap();
        db.execute_batch(DDL_MEDIA_EXPIRY_INDEX).unwrap();
        db.execute(
            "INSERT INTO quota_usage (pubkey, limit_bytes, used_bytes, updated_at) VALUES (?1, ?2, ?3, 0)",
            rusqlite::params![OWNER, 1_i64 << 31, 0],
        )
        .unwrap();
        db
    }

    /// Reserve + record, as the upload path does.
    fn upload(db: &Connection, key: &str, bytes: u64, expires_at: u64) -> usize {
        db.execute(
            "UPDATE quota_usage SET used_bytes = used_bytes + ?2 WHERE pubkey = ?1",
            rusqlite::params![OWNER, bytes as i64],
        )
        .unwrap();
        db.execute(
            SQL_INSERT,
            params_from_iter(sql(&insert_args(key, OWNER, bytes, 1, expires_at))),
        )
        .unwrap()
    }

    /// The refund batch as one transaction, with the production binds.
    fn refund(db: &mut Connection, owner: &str, bytes: u64, key: &str) {
        let tx = db.transaction().unwrap();
        tx.execute(
            SQL_REFUND_IF_ROW,
            params_from_iter(sql(&refund_args(owner, bytes, 9, key))),
        )
        .unwrap();
        tx.execute(SQL_DELETE_ROW, params_from_iter(sql(&key_args(key))))
            .unwrap();
        tx.commit().unwrap();
    }

    fn due(db: &Connection, now: u64) -> Vec<(String, String, u64)> {
        let mut stmt = db.prepare(SQL_DUE).unwrap();
        stmt.query_map(params_from_iter(sql(&[Arg::Int(now as i64)])), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn used(db: &Connection) -> i64 {
        db.query_row(
            "SELECT used_bytes FROM quota_usage WHERE pubkey = ?1",
            [OWNER],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn sweep_once(db: &mut Connection, now: u64) -> usize {
        let rows = due(db, now);
        for (key, owner, bytes) in &rows {
            refund(db, owner, *bytes, key);
        }
        rows.len()
    }

    #[test]
    fn a_duplicate_key_records_nothing() {
        let db = db();
        assert_eq!(upload(&db, KEY, 100, 50), 1);
        assert_eq!(upload(&db, KEY, 100, 50), 0, "conflict changes no row");
    }

    #[test]
    fn a_double_sweep_refunds_exactly_once() {
        let mut db = db();
        upload(&db, KEY, 1000, 50);
        upload(&db, "other", 7, 10_000);
        assert_eq!(used(&db), 1007);
        assert_eq!(sweep_once(&mut db, 100), 1);
        assert_eq!(used(&db), 7);
        // The R2 delete succeeded but suppose the log was lost and the batch
        // is replayed for the same row: nothing more comes back.
        refund(&mut db, OWNER, 1000, KEY);
        assert_eq!(sweep_once(&mut db, 100), 0);
        assert_eq!(used(&db), 7);
    }

    #[test]
    fn sweep_and_owner_delete_refund_once_between_them() {
        let mut db = db();
        upload(&db, KEY, 1000, 50);
        // Both read the row before either deletes it.
        let rows = due(&db, 100);
        refund(&mut db, OWNER, 1000, KEY); // owner/admin DELETE
        for (key, owner, bytes) in &rows {
            refund(&mut db, owner, *bytes, key); // sweep
        }
        assert_eq!(used(&db), 0);
        let rows: i64 = db
            .query_row("SELECT COUNT(*) FROM media_expiry", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn an_orphan_row_returns_its_reservation() {
        // Crash between the row insert and the R2 put: the reservation and the
        // row exist, the object does not. The sweep returns the bytes.
        let mut db = db();
        upload(&db, KEY, 4096, 50);
        assert_eq!(used(&db), 4096);
        assert_eq!(sweep_once(&mut db, 50), 1, "due at expires_at");
        assert_eq!(used(&db), 0);
    }

    #[test]
    fn rows_not_yet_due_are_left() {
        let mut db = db();
        upload(&db, KEY, 10, 500);
        assert_eq!(sweep_once(&mut db, 499), 0);
        assert_eq!(used(&db), 10);
    }

    #[test]
    fn refunds_clamp_at_zero_and_never_touch_other_accounts() {
        let mut db = db();
        upload(&db, KEY, 10, 50);
        db.execute(
            "UPDATE quota_usage SET used_bytes = 3 WHERE pubkey = ?1",
            [OWNER],
        )
        .unwrap();
        refund(&mut db, OWNER, 10, KEY);
        assert_eq!(used(&db), 0);
    }

    #[test]
    fn the_due_page_is_bounded_and_oldest_first() {
        let mut db = db();
        for i in 0..150u64 {
            upload(&db, &format!("k{i:03}"), 1, 1000 - i);
        }
        let page = due(&db, 10_000);
        assert_eq!(page.len(), SWEEP_PAGE, "SQL_DUE's LIMIT matches SWEEP_PAGE");
        assert_eq!(page[0].0, "k149");
        sweep_once(&mut db, 10_000);
        assert_eq!(due(&db, 10_000).len(), 50);
    }

    fn row_count(db: &Connection) -> i64 {
        db.query_row("SELECT COUNT(*) FROM media_expiry", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_delete_that_beat_the_put_leaves_no_row_to_confirm() {
        // F1: upload reserves and records, DELETE refunds and drops the row
        // while the R2 put is in flight; the post-put re-read must see Gone.
        let mut db = db();
        upload(&db, KEY, 1000, 50);
        refund(&mut db, OWNER, 1000, KEY);
        let found: Option<String> = db
            .query_row(
                SQL_ROW_FOR_KEY,
                params_from_iter(sql(&key_args(KEY))),
                |r| r.get(0),
            )
            .ok();
        assert_eq!(
            found, None,
            "the row is gone, so the object must be removed"
        );
        assert_eq!(used(&db), 0, "refunded once, by the DELETE");
        // Without a race the row is there to be found.
        upload(&db, KEY, 1000, 50);
        let found: String = db
            .query_row(
                SQL_ROW_FOR_KEY,
                params_from_iter(sql(&key_args(KEY))),
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, KEY);
    }

    #[test]
    fn deprovision_drops_only_that_pods_rows_so_a_sweep_cannot_refund_again() {
        // F3.
        let mut db = db();
        let mine = "pods/aaaa/media/zones/z/1800000000000-0a1b-a.mp4";
        let mine2 = "pods/aaaa/media/zones/z/1800000000001-0a1b-b.mp4";
        let near = "pods/aaaab/media/zones/z/1800000000000-0a1b-c.mp4";
        let other = "pods/bbbb/media/zones/z/1800000000000-0a1b-d.mp4";
        for k in [mine, mine2, near, other] {
            upload(&db, k, 10, 50);
        }
        db.execute(
            SQL_DELETE_POD_ROWS,
            params_from_iter(sql(&[Arg::Text(pod_prefix("aaaa"))])),
        )
        .unwrap();
        assert_eq!(row_count(&db), 2);
        // Deprovision already took the pod's bytes off; a later sweep finds
        // only the other pods' rows.
        db.execute("UPDATE quota_usage SET used_bytes = 20", [])
            .unwrap();
        let mut keys: Vec<String> = due(&db, 100).into_iter().map(|r| r.0).collect();
        keys.sort();
        assert_eq!(keys, vec![near.to_string(), other.to_string()]);
        assert_eq!(sweep_once(&mut db, 100), 2);
        assert_eq!(used(&db), 0);
    }

    #[test]
    fn settle_after_put_covers_every_outcome_for_video_and_epub() {
        use {PutResult::*, Settle::*};
        for (put, video, absent, want) in [
            (Written, true, false, Keep),
            (Written, false, false, Keep),
            (Refused, true, false, RefundAndForget),
            (Refused, false, false, RefundReservation),
            (Errored, true, true, RefundAndForget),
            (Errored, false, true, RefundReservation),
            // F5: an unverified error must not refund an EPUB that may exist.
            (Errored, false, false, Keep),
            (Errored, true, false, Keep),
        ] {
            assert_eq!(
                settle_after_put(put, video, absent),
                want,
                "{put:?} {video} {absent}"
            );
        }
    }

    #[test]
    fn the_sweep_reads_more_pages_only_while_it_is_making_progress() {
        assert!(read_next_page(SWEEP_PAGE, 1, 1));
        assert!(!read_next_page(SWEEP_PAGE - 1, 5, 1), "short page: drained");
        assert!(!read_next_page(SWEEP_PAGE, 0, 1), "no progress: stop");
        assert!(read_next_page(SWEEP_PAGE, 1, MAX_SWEEP_PAGES - 1));
        assert_eq!(MAX_SWEEP_PAGES, 2);
        assert!(
            !read_next_page(SWEEP_PAGE, 100, MAX_SWEEP_PAGES),
            "budget spent"
        );
    }

    #[test]
    fn the_log_line_shape() {
        let s = SweepStats {
            due: 3,
            deleted: 2,
            r2_failed: 1,
            d1_failed: 0,
        };
        assert_eq!(
            s.log_line(),
            r#"{"media_sweep":{"due":3,"deleted":2,"r2_failed":1,"d1_failed":0}}"#
        );
    }
}
