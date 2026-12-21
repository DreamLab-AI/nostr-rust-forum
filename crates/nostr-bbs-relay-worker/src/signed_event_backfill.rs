//! Fill `broker_decisions.signed_event` for rows written before migration
//! `0021`, from the envelopes the relay still stores (review r13, R13-7).
//!
//! Migration `0021` added the column and said rows before it could not be
//! filled in. They can, while the envelope is still in `events`: a decision id
//! is `dec-` and the first 16 hex characters of the 31403's id. Each candidate
//! is verified before it is written (its id recomputed from its fields, its
//! signature checked, its kind 31403, its `d` the row's case and its full id
//! giving the row's decision id), and written only into a row that is still
//! NULL, so the job is idempotent and never overwrites a row the projection
//! wrote.
//!
//! Bounded and resumable: one run handles at most [`BACKFILL_MAX_PAGES`] pages
//! of [`BACKFILL_PAGE`] rows, ordered by decision id, writes each page's rows
//! in one D1 batch, and records the last decision id it examined in
//! `settings` ([`BACKFILL_CURSOR_SETTING`]). The next run continues after it.
//! A page is found by a range on the `events` primary key (an id between the
//! row's 16-digit prefix and that prefix followed by `g`), so its cost grows
//! with the rows it reads, not with the table (review 17, R17-8; the join on
//! `substr(e.id, 1, 16)` it replaced scanned every stored 31403 for each
//! row). When a page comes back short the job is done and
//! [`BACKFILL_DONE_SETTING`] records when. It runs at the end of each schema
//! pass (with the other one-time jobs) and on every cron tick; once done, a
//! run only checks ([`BACKFILL_PENDING_SQL`]) whether a decision row without
//! its signed copy has a stored envelope received after that time (a row
//! written by an older worker during a rollback, whose envelope the relay
//! stored then), and if so starts again from the first row. Rows whose
//! envelope the relay no longer stores (replaced by the signer's newer 31403,
//! or deleted before KF-44) stay NULL: their signature is not recoverable
//! from the relay.

use async_trait::async_trait;
use nostr_bbs_core::event::{verify_event, NostrEvent};
use nostr_bbs_core::governance;

/// Rows per page.
pub(crate) const BACKFILL_PAGE: u32 = 50;
/// Pages per run.
pub(crate) const BACKFILL_MAX_PAGES: u32 = 10;
/// `settings` key holding the last decision id examined.
pub(crate) const BACKFILL_CURSOR_SETTING: &str = "governance_signed_event_backfill_cursor";
/// `settings` key marking the backfill done for this database; its value is
/// the unix time it finished (`1` from a relay before review 17).
pub(crate) const BACKFILL_DONE_SETTING: &str = "governance_signed_events_backfilled";

/// Rows still without a signed event whose envelope is stored, after the
/// cursor. Binds `?1` the cursor (`''` to start), `?2` the page size. The
/// envelope is found by a range on the `events` primary key; the unary `+`
/// on `e.kind` keeps SQLite from choosing a `kind` index instead, which
/// would scan every stored 31403 for each row.
pub(crate) const BACKFILL_PAGE_SQL: &str = "SELECT d.decision_id AS decision_id, \
       d.case_id AS case_id, e.id AS id, e.pubkey AS pubkey, e.created_at AS created_at, \
       e.kind AS kind, e.tags AS tags, e.content AS content, e.sig AS sig \
     FROM broker_decisions d \
     JOIN events e ON e.id >= substr(d.decision_id, 5) \
                  AND e.id < substr(d.decision_id, 5) || 'g' AND +e.kind = 31403 \
     WHERE d.signed_event IS NULL AND d.decision_id > ?1 \
     ORDER BY d.decision_id LIMIT ?2";

/// Whether, after the backfill finished at `?1`, a decision row without its
/// signed event has an envelope the relay stored since: the job runs again.
pub(crate) const BACKFILL_PENDING_SQL: &str = "SELECT EXISTS (SELECT 1 FROM broker_decisions d \
       JOIN events e ON e.id >= substr(d.decision_id, 5) \
                    AND e.id < substr(d.decision_id, 5) || 'g' AND +e.kind = 31403 \
       WHERE d.signed_event IS NULL AND e.received_at > ?1) AS pending";

/// Write one verified event into a row that is still NULL. Binds `?1`
/// decision id, `?2` the event JSON.
pub(crate) const BACKFILL_WRITE_SQL: &str =
    "UPDATE broker_decisions SET signed_event = ?2 WHERE decision_id = ?1 AND signed_event IS NULL";

/// One row of [`BACKFILL_PAGE_SQL`].
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub(crate) struct BackfillRow {
    pub(crate) decision_id: String,
    pub(crate) case_id: String,
    pub(crate) id: String,
    pub(crate) pubkey: String,
    pub(crate) created_at: f64,
    pub(crate) kind: f64,
    pub(crate) tags: String,
    pub(crate) content: String,
    pub(crate) sig: String,
}

/// The JSON to write for `row`, if its event verifies and matches the row (the
/// same serialisation the projection writes, `receipts::signed_event_json`).
pub(crate) fn verified_json(row: &BackfillRow) -> Option<String> {
    let event = NostrEvent {
        id: row.id.clone(),
        pubkey: row.pubkey.clone(),
        created_at: row.created_at as u64,
        kind: row.kind as u64,
        tags: serde_json::from_str(&row.tags).ok()?,
        content: row.content.clone(),
        sig: row.sig.clone(),
    };
    let matches = event.kind == governance::KIND_ACTION_RESPONSE
        && governance::extract_d_tag(&event.tags) == Some(row.case_id.as_str())
        && governance::decision_id_for_event(&event.id) == row.decision_id;
    (matches && verify_event(&event))
        .then(|| crate::relay_do::receipts::signed_event_json(&event))
        .filter(|json| !json.is_empty())
}

/// What one run did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct BackfillReport {
    pub(crate) examined: u32,
    pub(crate) written: u32,
    pub(crate) unverifiable: u32,
    pub(crate) done: bool,
}

/// The reads and writes the backfill needs.
#[async_trait(?Send)]
pub(crate) trait BackfillIo {
    /// When the backfill finished ([`BACKFILL_DONE_SETTING`]), `None` when it
    /// has not (`Err` when unknown).
    async fn done(&self) -> Result<Option<u64>, String>;
    /// [`BACKFILL_PENDING_SQL`].
    async fn pending_since(&self, done_at: u64) -> Result<bool, String>;
    /// Clear [`BACKFILL_DONE_SETTING`] and the cursor, to start again.
    async fn reopen(&self) -> Result<(), String>;
    /// The stored cursor, `""` when none.
    async fn cursor(&self) -> Result<String, String>;
    /// [`BACKFILL_PAGE_SQL`].
    async fn page(&self, after: &str, limit: u32) -> Result<Vec<BackfillRow>, String>;
    /// [`BACKFILL_WRITE_SQL`] for each `(decision id, json)`, as one batch:
    /// how many rows changed.
    async fn write_all(&self, rows: &[(String, String)]) -> Result<u32, String>;
    /// Record the cursor.
    async fn set_cursor(&self, decision_id: &str) -> Result<(), String>;
    /// Set [`BACKFILL_DONE_SETTING`] to `at`.
    async fn mark_done(&self, at: u64) -> Result<(), String>;
}

/// One bounded run. Stops at the first error, keeping the cursor of the last
/// page it finished, so the next run resumes there.
pub(crate) async fn run<I: BackfillIo + ?Sized>(
    io: &I,
    now: u64,
) -> Result<BackfillReport, String> {
    let mut report = BackfillReport::default();
    if let Some(done_at) = io.done().await? {
        if !io.pending_since(done_at).await? {
            report.done = true;
            return Ok(report);
        }
        // Rows written without their signed copy since it finished (R17-8).
        io.reopen().await?;
    }
    let mut cursor = io.cursor().await?;
    for _ in 0..BACKFILL_MAX_PAGES {
        let rows = io.page(&cursor, BACKFILL_PAGE).await?;
        let mut writes = Vec::new();
        for row in &rows {
            report.examined += 1;
            match verified_json(row) {
                Some(json) => writes.push((row.decision_id.clone(), json)),
                None => report.unverifiable += 1,
            }
        }
        if !writes.is_empty() {
            report.written += io.write_all(&writes).await?;
        }
        if let Some(last) = rows.last() {
            cursor = last.decision_id.clone();
            io.set_cursor(&cursor).await?;
        }
        if (rows.len() as u32) < BACKFILL_PAGE {
            io.mark_done(now).await?;
            report.done = true;
            break;
        }
    }
    Ok(report)
}

/// The D1 implementation.
pub(crate) struct D1Backfill<'a>(pub(crate) &'a worker::D1Database);

#[async_trait(?Send)]
impl BackfillIo for D1Backfill<'_> {
    async fn done(&self) -> Result<Option<u64>, String> {
        setting(self.0, BACKFILL_DONE_SETTING)
            .await
            .map(|v| v.map(|t| t.parse().unwrap_or(0)))
    }

    async fn pending_since(&self, done_at: u64) -> Result<bool, String> {
        #[derive(serde::Deserialize)]
        struct Row {
            pending: f64,
        }
        self.0
            .prepare(BACKFILL_PENDING_SQL)
            .bind(&[wasm_bindgen::JsValue::from_f64(done_at as f64)])
            .map_err(|e| e.to_string())?
            .first::<Row>(None)
            .await
            .map(|r| r.is_some_and(|r| r.pending != 0.0))
            .map_err(|e| e.to_string())
    }

    async fn reopen(&self) -> Result<(), String> {
        let mut statements = Vec::new();
        for key in [BACKFILL_DONE_SETTING, BACKFILL_CURSOR_SETTING] {
            statements.push(
                self.0
                    .prepare("DELETE FROM settings WHERE key = ?1")
                    .bind(&[key.into()])
                    .map_err(|e| e.to_string())?,
            );
        }
        self.0
            .batch(statements)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn cursor(&self) -> Result<String, String> {
        setting(self.0, BACKFILL_CURSOR_SETTING)
            .await
            .map(Option::unwrap_or_default)
    }

    async fn page(&self, after: &str, limit: u32) -> Result<Vec<BackfillRow>, String> {
        self.0
            .prepare(BACKFILL_PAGE_SQL)
            .bind(&[after.into(), wasm_bindgen::JsValue::from_f64(limit as f64)])
            .map_err(|e| e.to_string())?
            .all()
            .await
            .map_err(|e| e.to_string())?
            .results::<BackfillRow>()
            .map_err(|e| e.to_string())
    }

    async fn write_all(&self, rows: &[(String, String)]) -> Result<u32, String> {
        let mut statements = Vec::new();
        for (decision_id, json) in rows {
            statements.push(
                self.0
                    .prepare(BACKFILL_WRITE_SQL)
                    .bind(&[decision_id.as_str().into(), json.as_str().into()])
                    .map_err(|e| e.to_string())?,
            );
        }
        let results = self.0.batch(statements).await.map_err(|e| e.to_string())?;
        Ok(results
            .iter()
            .filter(|r| r.meta().ok().flatten().and_then(|m| m.changes).unwrap_or(0) > 0)
            .count() as u32)
    }

    async fn set_cursor(&self, decision_id: &str) -> Result<(), String> {
        put_setting(self.0, BACKFILL_CURSOR_SETTING, decision_id).await
    }

    async fn mark_done(&self, at: u64) -> Result<(), String> {
        put_setting(self.0, BACKFILL_DONE_SETTING, &at.to_string()).await
    }
}

/// `settings.value` for `key`.
async fn setting(db: &worker::D1Database, key: &str) -> Result<Option<String>, String> {
    #[derive(serde::Deserialize)]
    struct Row {
        value: String,
    }
    db.prepare("SELECT value FROM settings WHERE key = ?1 LIMIT 1")
        .bind(&[key.into()])
        .map_err(|e| e.to_string())?
        .first::<Row>(None)
        .await
        .map(|r| r.map(|r| r.value))
        .map_err(|e| e.to_string())
}

/// Insert or replace `settings[key] = value` (a system string).
async fn put_setting(db: &worker::D1Database, key: &str, value: &str) -> Result<(), String> {
    db.prepare(BACKFILL_SETTING_PUT_SQL)
        .bind(&[key.into(), value.into()])
        .map_err(|e| e.to_string())?
        .run()
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Binds `?1` key, `?2` value.
pub(crate) const BACKFILL_SETTING_PUT_SQL: &str =
    "INSERT INTO settings (key, value, type, category) VALUES (?1, ?2, 'string', 'system') \
     ON CONFLICT (key) DO UPDATE SET value = excluded.value";

/// Run once from the schema pass or the cron; logs and never fails its caller.
pub(crate) async fn backfill_signed_events_once(db: &worker::D1Database) {
    match run(&D1Backfill(db), crate::auth::js_now_secs()).await {
        Ok(r) if r.examined > 0 || (r.done && r.written > 0) => worker::console_log!(
            "signed_event backfill: examined={} written={} unverifiable={} done={}",
            r.examined,
            r.written,
            r.unverifiable,
            r.done
        ),
        Ok(_) => {}
        Err(e) => worker::console_error!("signed_event backfill stopped (resumes next run): {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::governance_harness::{block_on, decide, Relay, CASE, DECIDER};
    use rusqlite::{params, OptionalExtension};

    struct Sqlite<'a>(&'a rusqlite::Connection);

    #[async_trait(?Send)]
    impl BackfillIo for Sqlite<'_> {
        async fn done(&self) -> Result<Option<u64>, String> {
            Ok(self
                .get(BACKFILL_DONE_SETTING)
                .map(|t| t.parse().unwrap_or(0)))
        }
        async fn pending_since(&self, done_at: u64) -> Result<bool, String> {
            Ok(self
                .0
                .query_row(BACKFILL_PENDING_SQL, [done_at as i64], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
                != 0)
        }
        async fn reopen(&self) -> Result<(), String> {
            for key in [BACKFILL_DONE_SETTING, BACKFILL_CURSOR_SETTING] {
                self.0
                    .execute("DELETE FROM settings WHERE key = ?1", [key])
                    .unwrap();
            }
            Ok(())
        }
        async fn cursor(&self) -> Result<String, String> {
            Ok(self.get(BACKFILL_CURSOR_SETTING).unwrap_or_default())
        }
        async fn page(&self, after: &str, limit: u32) -> Result<Vec<BackfillRow>, String> {
            let mut st = self.0.prepare(BACKFILL_PAGE_SQL).unwrap();
            let rows = st
                .query_map(params![after, limit as i64], |r| {
                    Ok(BackfillRow {
                        decision_id: r.get(0)?,
                        case_id: r.get(1)?,
                        id: r.get(2)?,
                        pubkey: r.get(3)?,
                        created_at: r.get::<_, i64>(4)? as f64,
                        kind: r.get::<_, i64>(5)? as f64,
                        tags: r.get(6)?,
                        content: r.get(7)?,
                        sig: r.get(8)?,
                    })
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            Ok(rows)
        }
        async fn write_all(&self, rows: &[(String, String)]) -> Result<u32, String> {
            let tx = self.0.unchecked_transaction().unwrap();
            let mut n = 0;
            for (decision_id, json) in rows {
                n += tx
                    .execute(BACKFILL_WRITE_SQL, params![decision_id, json])
                    .unwrap() as u32;
            }
            tx.commit().unwrap();
            Ok(n)
        }
        async fn set_cursor(&self, decision_id: &str) -> Result<(), String> {
            self.put(BACKFILL_CURSOR_SETTING, decision_id);
            Ok(())
        }
        async fn mark_done(&self, at: u64) -> Result<(), String> {
            self.put(BACKFILL_DONE_SETTING, &at.to_string());
            Ok(())
        }
    }

    impl Sqlite<'_> {
        fn get(&self, key: &str) -> Option<String> {
            self.0
                .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                    r.get(0)
                })
                .optional()
                .unwrap()
        }
        fn put(&self, key: &str, value: &str) {
            self.0
                .execute(BACKFILL_SETTING_PUT_SQL, params![key, value])
                .unwrap();
        }
    }

    fn signed_event(relay: &Relay, decision_id: &str) -> Option<String> {
        relay
            .conn
            .query_row(
                "SELECT signed_event FROM broker_decisions WHERE decision_id = ?1",
                [decision_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// R13-7: a pre-0021 row (`signed_event` NULL) is filled from the stored
    /// envelope, verified, once; a row whose stored event does not verify is
    /// left NULL; the job is resumable and stops when done.
    #[test]
    fn r13_7_pre_0021_decision_rows_are_backfilled_from_stored_envelopes() {
        let (relay, request) = Relay::with_case("open", None);
        relay
            .conn
            .execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, \
                 type TEXT NOT NULL DEFAULT 'string', category TEXT NOT NULL DEFAULT 'general')",
            )
            .unwrap();
        let decision = decide(
            DECIDER,
            100,
            &request,
            r#"{"action":"approve","reasoning":"the grant holds"}"#,
        );
        let admitted = block_on(crate::relay_do::decision_gate::admit(&relay, &decision))
            .unwrap()
            .unwrap();
        block_on(crate::relay_do::decision_gate::project_and_store(
            &relay, &decision, &admitted,
        ))
        .unwrap();
        let id = governance::decision_id_for_event(&decision.id);
        let projected = signed_event(&relay, &id).unwrap();
        // As a relay before 0021 left it.
        relay
            .conn
            .execute("UPDATE broker_decisions SET signed_event = NULL", [])
            .unwrap();
        // A second pre-0021 row whose stored envelope was tampered with.
        relay
            .conn
            .execute(
                "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, decided_at) \
                 VALUES (?1, ?2, 'approve', ?3, 1)",
                params![format!("dec-{}", "e".repeat(16)), CASE, decision.pubkey],
            )
            .unwrap();
        relay
            .conn
            .execute(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) \
                 VALUES (?1, ?2, 1, 31403, ?3, 'forged', ?4, ?5)",
                params![
                    "e".repeat(64),
                    decision.pubkey,
                    format!(r#"[["d","{CASE}"]]"#),
                    decision.sig,
                    CASE
                ],
            )
            .unwrap();
        let io = Sqlite(&relay.conn);
        let report = block_on(run(&io, 1_000)).unwrap();
        assert_eq!(
            (
                report.examined,
                report.written,
                report.unverifiable,
                report.done
            ),
            (2, 1, 1, true)
        );
        assert_eq!(
            signed_event(&relay, &id).as_deref(),
            Some(projected.as_str())
        );
        assert_eq!(
            signed_event(&relay, &format!("dec-{}", "e".repeat(16))),
            None
        );
        // Done: a second run touches nothing, and a row the projection wrote
        // is never overwritten.
        assert_eq!(
            block_on(run(&io, 1_000)).unwrap(),
            BackfillReport {
                done: true,
                ..Default::default()
            }
        );
        relay
            .conn
            .execute(
                "DELETE FROM settings WHERE key = ?1",
                [BACKFILL_DONE_SETTING],
            )
            .unwrap();
        relay
            .conn
            .execute(
                "DELETE FROM settings WHERE key = ?1",
                [BACKFILL_CURSOR_SETTING],
            )
            .unwrap();
        assert_eq!(block_on(run(&io, 1_000)).unwrap().written, 0);
    }

    fn with_settings(relay: &Relay) {
        relay
            .conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, \
                 type TEXT NOT NULL DEFAULT 'string', category TEXT NOT NULL DEFAULT 'general')",
            )
            .unwrap();
    }

    /// R17-8: the page query joined on `substr(e.id, 1, 16)`, which no index
    /// serves: for each NULL row it scanned every stored 31403 (4.9 s for one
    /// page at 5,000 x 5,000 on SQLite). It is now a range on the events
    /// primary key.
    #[test]
    fn r17_8_the_backfill_page_is_keyed_on_the_event_id() {
        let (relay, _) = Relay::with_case("open", None);
        // The indexes a deployed relay has on `events` (`ensure_schema`).
        relay
            .conn
            .execute_batch(
                "CREATE INDEX idx_events_kind ON events(kind); \
                 CREATE INDEX idx_events_kind_time ON events(kind, created_at);",
            )
            .unwrap();
        let plan_of = |sql: &str, binds: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut st = relay
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            st.query_map(binds, |r| r.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let pending = plan_of(BACKFILL_PENDING_SQL, &[&0i64]);
        assert!(
            pending
                .iter()
                .any(|d| d.contains("sqlite_autoindex_events_1") && d.contains("id>")),
            "the pending check does not search events by id: {pending:?}"
        );
        let plan = plan_of(BACKFILL_PAGE_SQL, &[&"", &50i64]);
        assert!(
            plan.iter()
                .any(|d| d.contains("sqlite_autoindex_events_1") && d.contains("id>")),
            "the page query does not search events by id: {plan:?}"
        );
        assert!(
            !plan.iter().any(|d| d.starts_with("SCAN e")),
            "the page query scans events: {plan:?}"
        );
    }

    /// R17-8: once "done" the backfill never ran again, so decision rows
    /// written without the signed copy afterwards (by `main`'s worker during a
    /// rollback, whose envelopes are stored) stayed empty for ever, and the
    /// repair cannot restore an empty row. It resumes when such a row exists.
    #[test]
    fn r17_8_the_backfill_resumes_for_rows_written_empty_after_it_finished() {
        let (relay, request) = Relay::with_case("open", None);
        with_settings(&relay);
        let io = Sqlite(&relay.conn);
        assert!(block_on(run(&io, 1_000)).unwrap().done);
        // A rollback worker projects a decision without the column and stores
        // its envelope after the backfill finished.
        let decision = decide(
            DECIDER,
            100,
            &request,
            r#"{"action":"approve","reasoning":"the grant holds"}"#,
        );
        relay
            .conn
            .execute(
                "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, decided_at) \
                 VALUES (?1, ?2, 'approve', ?3, 100)",
                params![governance::decision_id_for_event(&decision.id), CASE, decision.pubkey],
            )
            .unwrap();
        relay
            .conn
            .execute(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
                 VALUES (?1, ?2, ?3, 31403, ?4, ?5, ?6, ?7, ?8)",
                params![
                    decision.id,
                    decision.pubkey,
                    decision.created_at as i64,
                    serde_json::to_string(&decision.tags).unwrap(),
                    decision.content,
                    decision.sig,
                    CASE,
                    4_000_000_000i64
                ],
            )
            .unwrap();
        let report = block_on(run(&io, 1_000)).unwrap();
        assert_eq!(
            report.written, 1,
            "a row written empty after the backfill finished stays empty"
        );
        assert!(signed_event(&relay, &governance::decision_id_for_event(&decision.id)).is_some());
    }

    /// Resumable: a run stops after its pages and the next continues from the
    /// cursor rather than starting again.
    #[test]
    fn the_backfill_resumes_from_its_cursor() {
        let (relay, _) = Relay::with_case("open", None);
        relay
            .conn
            .execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, \
                 type TEXT NOT NULL DEFAULT 'string', category TEXT NOT NULL DEFAULT 'general')",
            )
            .unwrap();
        let io = Sqlite(&relay.conn);
        io.put(BACKFILL_CURSOR_SETTING, "dec-zzzz");
        let report = block_on(run(&io, 1_000)).unwrap();
        assert_eq!(report.examined, 0);
        assert!(report.done);
        assert_eq!(io.get(BACKFILL_CURSOR_SETTING).as_deref(), Some("dec-zzzz"));
    }
}
