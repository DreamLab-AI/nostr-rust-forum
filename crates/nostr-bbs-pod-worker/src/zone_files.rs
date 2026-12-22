//! Storing, removing and sweeping the zone files that have a `media_expiry`
//! row (see [`crate::expiry`]).
//!
//! The order of the steps is what keeps a file, its row and its owner's quota
//! in step, whatever fails or runs at the same time. So the steps are written
//! once, over [`Files`]: the worker runs them on R2 and D1 ([`Stored`]), the
//! tests on a model that uses the same SQL.

use worker::{console_error, Bucket, D1Database, HttpMetadata};

use crate::expiry::{
    self, ExpiryRow, PutResult, RecordOutcome, RowState, Settle, SweepStats, PENDING_SECS,
};
use crate::media_types::{has_expiry, has_row, Upload};

/// The storage the steps run on. An `Err(())` is a store that did not answer.
#[allow(async_fn_in_trait)]
pub trait Files {
    /// Unix seconds.
    fn now(&self) -> u64;
    /// Reserve quota; the error is the quota store's message.
    async fn reserve(&self, owner: &str, bytes: u64) -> Result<(), String>;
    /// Return a reservation that has no row.
    async fn unreserve(&self, owner: &str, bytes: u64);
    /// Write the row of an object about to be stored.
    async fn record(
        &self,
        key: &str,
        owner: &str,
        bytes: u64,
        expires_at: u64,
    ) -> Result<RecordOutcome, ()>;
    /// Create the object, never replacing one.
    async fn put_new(&self, key: &str, content_type: &str, data: Vec<u8>) -> PutResult;
    /// The object's size, `None` when there is none.
    async fn size(&self, key: &str) -> Result<Option<u64>, ()>;
    /// Delete the object (no error when there is none).
    async fn delete_object(&self, key: &str) -> Result<(), ()>;
    /// The row for `key`.
    async fn row(&self, key: &str) -> Result<Option<ExpiryRow>, ()>;
    /// Keep the object for good.
    async fn confirm(&self, key: &str) -> RowState;
    /// Return the bytes of the row for `key` and delete the row, as one step.
    async fn refund(&self, key: &str) -> Result<(), ()>;
    /// Drop the row without a refund.
    async fn forget(&self, key: &str) -> Result<(), ()>;
    /// The first rows that are due.
    async fn due(&self) -> Result<Vec<ExpiryRow>, ()>;
}

/// [`Files`] over the worker's bindings.
pub struct Stored<'a> {
    /// The pods' bucket.
    pub bucket: &'a Bucket,
    /// The database with `quota_usage` and `media_expiry`.
    pub db: &'a D1Database,
    /// The quota of a pod that has none of its own.
    pub quota_limit: u64,
}

impl Files for Stored<'_> {
    fn now(&self) -> u64 {
        expiry::now_secs()
    }
    async fn reserve(&self, owner: &str, bytes: u64) -> Result<(), String> {
        crate::quota::check_and_reserve_d1(self.db, owner, bytes, self.quota_limit)
            .await
            .map_err(|e| e.to_string())
    }
    async fn unreserve(&self, owner: &str, bytes: u64) {
        crate::refund_reservation(self.db, owner, bytes, self.quota_limit).await;
    }
    async fn record(
        &self,
        key: &str,
        owner: &str,
        bytes: u64,
        expires_at: u64,
    ) -> Result<RecordOutcome, ()> {
        expiry::record_upload(self.db, key, owner, bytes, expires_at)
            .await
            .map_err(|_| ())
    }
    async fn put_new(&self, key: &str, content_type: &str, data: Vec<u8>) -> PutResult {
        let put = self
            .bucket
            .put(key, data)
            .http_metadata(HttpMetadata {
                content_type: Some(content_type.to_string()),
                ..Default::default()
            })
            .only_if(crate::create_only_condition());
        match put.execute().await {
            Ok(Some(_)) => PutResult::Written,
            Ok(None) => PutResult::Refused,
            Err(e) => {
                console_error!("zone file put failed: {e}");
                PutResult::Errored
            }
        }
    }
    async fn size(&self, key: &str) -> Result<Option<u64>, ()> {
        let head = self.bucket.head(key).await.map_err(|_| ())?;
        Ok(head.map(|o| o.size()))
    }
    async fn delete_object(&self, key: &str) -> Result<(), ()> {
        self.bucket.delete(key).await.map_err(|e| {
            console_error!("zone file delete failed: {e}");
        })
    }
    async fn row(&self, key: &str) -> Result<Option<ExpiryRow>, ()> {
        expiry::row_for_key(self.db, key).await.map_err(|_| ())
    }
    async fn confirm(&self, key: &str) -> RowState {
        expiry::confirm_upload(self.db, key).await
    }
    async fn refund(&self, key: &str) -> Result<(), ()> {
        expiry::refund_and_forget(self.db, key)
            .await
            .map_err(|_| ())
    }
    async fn forget(&self, key: &str) -> Result<(), ()> {
        expiry::forget(self.db, key).await.map_err(|_| ())
    }
    async fn due(&self) -> Result<Vec<ExpiryRow>, ()> {
        expiry::due_rows(self.db).await.map_err(|_| ())
    }
}

/// How [`store`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Stored, billed and, for a file that is kept, confirmed.
    Stored,
    /// The quota store refused, with its message.
    NotReserved(String),
    /// The name is taken.
    Exists,
    /// A store did not answer; nothing was kept.
    Busy,
    /// A DELETE took the file while it was being written.
    Cancelled,
    /// R2 failed.
    PutFailed,
}

/// Store an accepted file, for as long as `upload` says.
///
/// Reserve quota, write the row, then the create-only put, so an object never
/// exists without its row; any later failure removes both. The row of a file
/// to keep is due within the hour until the put is confirmed, so an upload that
/// never completes is swept. After the put the row is looked at again; if a
/// racing DELETE took it, the object is removed again. A put error refunds only
/// when the object is verifiably absent.
pub async fn store(
    files: &impl Files,
    owner: &str,
    key: &str,
    upload: Upload,
    content_type: &str,
    data: Vec<u8>,
) -> Outcome {
    let expires_at = upload.expires_at();
    let bytes = data.len() as u64;
    if let Err(message) = files.reserve(owner, bytes).await {
        return Outcome::NotReserved(message);
    }
    let due = expires_at.unwrap_or_else(|| files.now() + PENDING_SECS);
    match files.record(key, owner, bytes, due).await {
        Ok(RecordOutcome::Recorded) => {}
        Ok(RecordOutcome::Exists) => {
            files.unreserve(owner, bytes).await;
            return Outcome::Exists;
        }
        Err(()) => {
            files.unreserve(owner, bytes).await;
            return Outcome::Busy;
        }
    }

    let put = files.put_new(key, content_type, data).await;
    let absent = put == PutResult::Errored && files.size(key).await == Ok(None);
    if expiry::settle_after_put(put, absent) == Settle::RefundAndForget {
        // Refused by the create-only condition: the object there is not ours.
        if put == PutResult::Refused {
            files.refund(key).await.ok();
        } else {
            remove(files, key).await;
        }
    }
    match put {
        PutResult::Written => {}
        PutResult::Refused => return Outcome::Exists,
        PutResult::Errored => return Outcome::PutFailed,
    }

    // A DELETE (or sweep) that ran while the put was in flight removed the
    // row and refunded the bytes, then found no object to delete. The object
    // just written would be unbilled and never swept: remove it. The refund
    // already happened, so there is none here. If D1 cannot say, a temporary
    // file's row is taken to be there (the usual case) and the sweep stays the
    // backstop; one to keep may still be pending, so it is removed and not
    // reported stored.
    let state = if expires_at.is_none() {
        files.confirm(key).await
    } else {
        match files.row(key).await {
            Ok(Some(_)) => RowState::Present,
            Ok(None) => RowState::Gone,
            Err(()) => RowState::Unknown,
        }
    };
    match state {
        RowState::Gone => {
            files.delete_object(key).await.ok();
            Outcome::Cancelled
        }
        RowState::Unknown if expires_at.is_none() => {
            remove(files, key).await;
            Outcome::Busy
        }
        RowState::Present | RowState::Unknown => Outcome::Stored,
    }
}

/// How far [`remove`] came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// Nothing changed: the object could not be deleted.
    ObjectKept,
    /// The object is gone; its row and its bytes are still there.
    NotRefunded,
    /// All gone.
    Done,
}

/// Remove an object that has a row, and return its bytes: every removal of a
/// file with a row goes through here (DELETE, the sweep, an upload undone).
///
/// The object is deleted once more after the row is gone. An upload of the
/// same name racing this has either not yet looked at its row, so it finds it
/// gone and removes its own object, or has seen it present, in which case its
/// write came before that look and so before the second delete, which removes
/// it. A failed second delete is only logged: there is no row to retry by.
pub async fn remove(files: &impl Files, key: &str) -> Removal {
    if files.delete_object(key).await.is_err() {
        return Removal::ObjectKept;
    }
    if files.refund(key).await.is_err() {
        return Removal::NotRefunded;
    }
    files.delete_object(key).await.ok();
    Removal::Done
}

/// How [`delete`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deleted {
    /// Gone, and refunded once however many DELETEs ran.
    Done,
    /// There was no such object.
    Missing,
    /// It has no row and needs none: the ordinary DELETE applies.
    NoRow,
    /// A store did not answer. Without the row it is not known which refund
    /// applies, and refunding by size could count twice against a later sweep.
    Busy,
}

/// DELETE of the zone file `name`, stored under `key`, if it is of a kind that
/// has a row. EPUBs had none at first, temporary files always did, so a kept
/// file without one is given one first.
///
/// If the refund fails the row stays; the object is already gone. The sweep
/// refunds a temporary file at its expiry, the next DELETE one that is kept.
pub async fn delete(files: &impl Files, owner: &str, name: &str, key: &str) -> Deleted {
    if !has_row(name) {
        return Deleted::NoRow;
    }
    let mut row = files.row(key).await;
    if !has_expiry(name) && matches!(row, Ok(None)) {
        row = claim_unrecorded(files, owner, key).await;
        if matches!(row, Ok(None)) {
            return Deleted::Missing;
        }
    }
    match row {
        Err(()) => Deleted::Busy,
        Ok(None) => Deleted::NoRow,
        Ok(Some(_)) => match remove(files, key).await {
            Removal::ObjectKept => Deleted::Busy,
            Removal::NotRefunded | Removal::Done => Deleted::Done,
        },
    }
}

/// Give a stored object that has no row one, so that however many DELETEs run
/// together they share a single refund. `None`: there is no such object. A
/// claim that is never followed up is due at once, and the sweep finishes the
/// delete.
async fn claim_unrecorded(
    files: &impl Files,
    owner: &str,
    key: &str,
) -> Result<Option<ExpiryRow>, ()> {
    let Some(bytes) = files.size(key).await? else {
        return Ok(None);
    };
    let claimed = files.record(key, owner, bytes, files.now()).await?;
    // Another DELETE may have finished between the two. It removes the object
    // before its row, so the object is then gone, and refunded.
    if claimed == RecordOutcome::Recorded && files.size(key).await?.is_none() {
        files.forget(key).await?;
        return Ok(None);
    }
    files.row(key).await
}

/// Remove what is due, up to [`expiry::MAX_SWEEP_PAGES`] pages. A failure keeps
/// the row for the next run.
pub async fn sweep(files: &impl Files) -> SweepStats {
    let mut stats = SweepStats::default();
    let mut pages_read = 0;
    loop {
        let Ok(rows) = files.due().await else {
            console_error_due();
            break;
        };
        pages_read += 1;
        stats.due += rows.len();
        let page_len = rows.len();
        let mut progressed = 0;
        for row in rows {
            match remove(files, &row.r2_key).await {
                Removal::ObjectKept => stats.r2_failed += 1,
                Removal::NotRefunded => {
                    stats.deleted += 1;
                    stats.d1_failed += 1;
                }
                Removal::Done => {
                    stats.deleted += 1;
                    progressed += 1;
                }
            }
        }
        if !expiry::read_next_page(page_len, progressed, pages_read) {
            break;
        }
    }
    stats
}

fn console_error_due() {
    #[cfg(target_arch = "wasm32")]
    console_error!("{{\"media_sweep\":{{\"error\":\"due query failed\"}}}}");
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::expiry::tests::{db, refund, row_count, sql, used, OWNER};
    use crate::expiry::{
        confirm_args, insert_args, key_args, Arg, SQL_CONFIRM, SQL_DELETE_ROW, SQL_DUE, SQL_INSERT,
        SQL_ROW_FOR_KEY,
    };
    use rusqlite::{params_from_iter, Connection, OptionalExtension};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    const BOOK: &str = "pods/aaaa/media/zones/zone1/1800000000000-0a1b-book.epub";
    const SEALED: &str = "pods/aaaa/media/zones/zone1/1800000000000-0a1b-keep.age";
    const VIDEO: &str = "pods/aaaa/media/zones/zone1/1800000000000-0a1b-clip.mp4";
    const START: u64 = 1_800_000_000;
    const HOUR: u64 = 3600;

    fn until(expires_at: u64) -> Upload {
        Upload::Video { expires_at }
    }

    /// The model never waits, and its hooks run one flow inside another.
    fn done<T>(steps: impl std::future::Future<Output = T>) -> T {
        futures::FutureExt::now_or_never(steps).expect("the model never waits")
    }

    /// The bucket in memory and the database in SQLite, with the worker's SQL.
    struct Model {
        db: RefCell<Connection>,
        objects: RefCell<HashMap<String, usize>>,
        clock: Cell<u64>,
        /// Run once: before the object is written.
        before_put: Cell<Option<fn(&Model)>>,
        /// Run once: after a removal deleted the object, before its refund.
        before_refund: Cell<Option<fn(&Model)>>,
        /// The put reports an error although the object was (`true`) or was
        /// not (`false`) written.
        put_errors: Cell<Option<bool>>,
        confirm_is_down: Cell<bool>,
        head_is_down: Cell<bool>,
    }

    impl Model {
        fn new() -> Self {
            Self {
                db: RefCell::new(db()),
                objects: Default::default(),
                clock: Cell::new(START),
                before_put: Default::default(),
                before_refund: Default::default(),
                put_errors: Default::default(),
                confirm_is_down: Default::default(),
                head_is_down: Default::default(),
            }
        }
        /// (stored objects, rows, billed bytes)
        fn state(&self) -> (usize, i64, i64) {
            let db = self.db.borrow();
            (self.objects.borrow().len(), row_count(&db), used(&db))
        }
        fn put(&self, key: &str, upload: Upload, bytes: usize) -> Outcome {
            let data = vec![0; bytes];
            done(store(self, OWNER, key, upload, "x/y", data))
        }
        fn delete(&self, key: &str) -> Deleted {
            let name = key.rsplit('/').next().unwrap();
            done(delete(self, OWNER, name, key))
        }
        fn sweep_at(&self, now: u64) -> SweepStats {
            self.clock.set(now);
            done(sweep(self))
        }
        fn run(&self, sql_text: &str, args: &[Arg]) -> usize {
            let db = self.db.borrow();
            db.execute(sql_text, params_from_iter(sql(args))).unwrap()
        }
        fn bill(&self, bytes: i64) {
            let db = self.db.borrow();
            db.execute(
                "UPDATE quota_usage SET used_bytes = used_bytes + ?1",
                [bytes],
            )
            .unwrap();
        }
    }

    fn a_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ExpiryRow> {
        Ok(ExpiryRow {
            r2_key: r.get(0)?,
            owner: r.get(1)?,
            bytes: r.get::<_, i64>(2)? as u64,
        })
    }

    impl Files for Model {
        fn now(&self) -> u64 {
            self.clock.get()
        }
        async fn reserve(&self, _: &str, bytes: u64) -> Result<(), String> {
            if used(&self.db.borrow()) + bytes as i64 > 1 << 31 {
                return Err("quota exceeded".into());
            }
            self.bill(bytes as i64);
            Ok(())
        }
        async fn unreserve(&self, _: &str, bytes: u64) {
            self.bill(-(bytes as i64));
        }
        async fn record(
            &self,
            key: &str,
            owner: &str,
            bytes: u64,
            expires_at: u64,
        ) -> Result<RecordOutcome, ()> {
            let args = insert_args(key, owner, bytes, self.now(), expires_at);
            Ok(match self.run(SQL_INSERT, &args) {
                0 => RecordOutcome::Exists,
                _ => RecordOutcome::Recorded,
            })
        }
        async fn put_new(&self, key: &str, _: &str, data: Vec<u8>) -> PutResult {
            if let Some(f) = self.before_put.take() {
                f(self);
            }
            if self.objects.borrow().contains_key(key) {
                return PutResult::Refused;
            }
            let error = self.put_errors.get();
            if error != Some(false) {
                self.objects.borrow_mut().insert(key.into(), data.len());
            }
            if error.is_some() {
                PutResult::Errored
            } else {
                PutResult::Written
            }
        }
        async fn size(&self, key: &str) -> Result<Option<u64>, ()> {
            if self.head_is_down.get() {
                return Err(());
            }
            Ok(self.objects.borrow().get(key).map(|n| *n as u64))
        }
        async fn delete_object(&self, key: &str) -> Result<(), ()> {
            self.objects.borrow_mut().remove(key);
            Ok(())
        }
        async fn row(&self, key: &str) -> Result<Option<ExpiryRow>, ()> {
            let db = self.db.borrow();
            let args = params_from_iter(sql(&key_args(key)));
            Ok(db
                .query_row(SQL_ROW_FOR_KEY, args, a_row)
                .optional()
                .unwrap())
        }
        async fn confirm(&self, key: &str) -> RowState {
            if self.confirm_is_down.get() {
                return RowState::Unknown;
            }
            match self.run(SQL_CONFIRM, &confirm_args(key)) {
                0 => RowState::Gone,
                _ => RowState::Present,
            }
        }
        async fn refund(&self, key: &str) -> Result<(), ()> {
            if let Some(f) = self.before_refund.take() {
                f(self);
            }
            refund(&mut self.db.borrow_mut(), key);
            Ok(())
        }
        async fn forget(&self, key: &str) -> Result<(), ()> {
            self.run(SQL_DELETE_ROW, &key_args(key));
            Ok(())
        }
        async fn due(&self) -> Result<Vec<ExpiryRow>, ()> {
            let db = self.db.borrow();
            let mut due = db.prepare(SQL_DUE).unwrap();
            let now = sql(&[Arg::Int(self.now() as i64)]);
            let rows = due.query_map(params_from_iter(now), a_row).unwrap();
            Ok(rows.map(Result::unwrap).collect())
        }
    }

    #[test]
    fn a_stored_epub_survives_every_sweep() {
        kept_for_good(BOOK, Upload::Epub);
    }

    #[test]
    fn a_kept_encrypted_file_survives_every_sweep() {
        kept_for_good(SEALED, Upload::Sealed { expires_at: None });
    }

    fn kept_for_good(key: &str, upload: Upload) {
        let m = Model::new();
        assert_eq!(m.put(key, upload, 1000), Outcome::Stored);
        for later in [HOUR, 2 * HOUR, 15 * 24 * HOUR, 10 * 365 * 24 * HOUR] {
            assert_eq!(m.sweep_at(START + later).due, 0, "{later}");
        }
        assert_eq!(m.state(), (1, 1, 1000));
        assert_eq!(m.delete(key), Deleted::Done);
        assert_eq!(m.state(), (0, 0, 0));
    }

    #[test]
    fn an_epub_whose_upload_never_ended_is_swept_after_an_hour() {
        // R2 errored and could not be asked: the object may be there.
        let m = Model::new();
        m.put_errors.set(Some(true));
        m.head_is_down.set(true);
        assert_eq!(m.put(BOOK, Upload::Epub, 1000), Outcome::PutFailed);
        assert_eq!(m.state(), (1, 1, 1000));
        assert_eq!(m.sweep_at(START + HOUR - 1).due, 0);
        assert_eq!(m.sweep_at(START + HOUR).deleted, 1);
        assert_eq!(m.state(), (0, 0, 0));
    }

    #[test]
    fn a_video_is_removed_at_its_time_and_not_before() {
        let m = Model::new();
        let end = START + 14 * 24 * HOUR;
        assert_eq!(m.put(VIDEO, until(end), 1000), Outcome::Stored);
        assert_eq!(m.sweep_at(end - 1).due, 0);
        assert_eq!(m.state(), (1, 1, 1000));
        assert_eq!(m.sweep_at(end).deleted, 1);
        assert_eq!(m.state(), (0, 0, 0));
    }

    #[test]
    fn an_upload_that_fails_leaves_nothing_behind() {
        let m = Model::new();
        m.put_errors.set(Some(false));
        assert_eq!(m.put(BOOK, Upload::Epub, 1000), Outcome::PutFailed);
        assert_eq!(m.state(), (0, 0, 0));
        // Written, but it cannot be confirmed: not reported as stored.
        m.put_errors.set(None);
        m.confirm_is_down.set(true);
        assert_eq!(m.put(BOOK, Upload::Epub, 1000), Outcome::Busy);
        assert_eq!(m.state(), (0, 0, 0));
        // More than the quota.
        m.confirm_is_down.set(false);
        m.bill(1 << 31);
        assert!(matches!(
            m.put(BOOK, Upload::Epub, 1000),
            Outcome::NotReserved(_)
        ));
        assert_eq!(m.state(), (0, 0, 1 << 31));
    }

    #[test]
    fn a_name_that_is_taken_keeps_its_file_and_its_bill() {
        let m = Model::new();
        m.put(BOOK, Upload::Epub, 1000);
        assert_eq!(m.put(BOOK, Upload::Epub, 50), Outcome::Exists);
        assert_eq!(m.state(), (1, 1, 1000));
        // An object from before EPUBs had rows.
        let m = Model::new();
        m.objects.borrow_mut().insert(BOOK.into(), 700);
        m.bill(700);
        assert_eq!(m.put(BOOK, Upload::Epub, 50), Outcome::Exists);
        assert_eq!(m.state(), (1, 0, 700));
    }

    #[test]
    fn a_delete_during_an_upload_cancels_it() {
        for (key, upload) in [(BOOK, Upload::Epub), (VIDEO, until(START + HOUR))] {
            let m = Model::new();
            m.before_put.set(Some(|m| {
                for key in [BOOK, VIDEO] {
                    m.delete(key);
                }
            }));
            assert_eq!(m.put(key, upload, 1000), Outcome::Cancelled);
            assert_eq!(m.state(), (0, 0, 0));
        }
    }

    #[test]
    fn an_upload_that_lands_during_a_removal_is_removed_with_it() {
        // The put lands, and is confirmed, after the object was deleted and
        // before the row is.
        let m = Model::new();
        m.put(BOOK, Upload::Epub, 1000);
        m.before_refund.set(Some(|m| {
            m.objects.borrow_mut().insert(BOOK.into(), 1000);
            assert_eq!(m.run(SQL_CONFIRM, &confirm_args(BOOK)), 1);
        }));
        assert_eq!(m.delete(BOOK), Deleted::Done);
        assert_eq!(m.state(), (0, 0, 0), "stored without a row, and unbilled");
    }

    #[test]
    fn a_refund_is_what_the_row_says_not_what_was_read_before() {
        // A DELETE reads the row of a 20 MiB file. Before it refunds, that file
        // is gone and a 1,000-byte one has its name.
        let m = Model::new();
        m.put(VIDEO, until(START + HOUR), 30 << 20);
        m.put(BOOK, Upload::Epub, 20 << 20);
        m.before_refund.set(Some(|m| {
            refund(&mut m.db.borrow_mut(), BOOK);
            m.put(BOOK, Upload::Epub, 1000);
        }));
        assert_eq!(m.delete(BOOK), Deleted::Done);
        assert_eq!(m.state(), (1, 1, 30 << 20));
    }

    #[test]
    fn an_epub_from_before_the_rows_is_refunded_once() {
        let m = Model::new();
        m.objects.borrow_mut().insert(BOOK.into(), 700);
        m.bill(1700);
        // A second DELETE runs while the first has yet to refund.
        m.before_refund.set(Some(|m| {
            m.delete(BOOK);
        }));
        assert_eq!(m.delete(BOOK), Deleted::Done);
        assert_eq!(m.state(), (0, 0, 1000));
        assert_eq!(m.delete(BOOK), Deleted::Missing);
        assert_eq!(m.state(), (0, 0, 1000));
    }

    #[test]
    fn a_video_without_a_row_is_left_to_the_ordinary_delete() {
        let m = Model::new();
        m.objects.borrow_mut().insert(VIDEO.into(), 700);
        assert_eq!(m.delete(VIDEO), Deleted::NoRow);
        assert_eq!(m.state(), (1, 0, 0));
    }
}
