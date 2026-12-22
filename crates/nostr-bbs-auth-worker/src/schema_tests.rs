//! The auth worker's migration files against SQLite, and the contract between them and
//! `schema::ensure_schema`. The relay worker has the matching module
//! (`nostr-bbs-relay-worker/src/schema_replay_tests.rs`); both read the files through
//! `tests/support/migration_check.rs`.
//!
//! The contract is the same: the numbered files are **apply-once** (`0003` and `0006` end in a
//! bare `ADD COLUMN`, so a second run, or a run on a database the worker already updated, fails
//! with `duplicate column name`), and the worker's bootstrap is the idempotent path. The bootstrap
//! is replayed here from [`bootstrap_statements`] and [`COLUMN_ADDITIONS`], the same values
//! `bootstrap` issues; the worker's probe-then-`ALTER` step is reproduced in [`ensure`].

use std::path::Path;

use rusqlite::Connection;

use crate::schema::{add_columns, bootstrap_statements, ColumnStatements, COLUMN_ADDITIONS};

#[path = "../../../tests/support/migration_check.rs"]
mod check;
use check::Migration;

/// Files whose second run fails with `duplicate column name`, with why. Exact: a new bare
/// `ADD COLUMN` file, or one of these made re-runnable, fails until this list is edited.
const APPLY_ONCE: &[(&str, &str)] = &[
    (
        "0003_username_reservations.sql",
        "bare ADD COLUMN username_reservations.real_name; the bootstrap adds it behind a probe",
    ),
    (
        "0006_quota_usage_profile_layout.sql",
        "bare ADD COLUMN quota_usage.profile_layout (the file says so itself); the bootstrap adds it behind a probe",
    ),
];

/// Numbers used by more than one file that predate the check. None in this directory.
const PREDATES_DUPLICATE_CHECK: &[(u32, [&str; 2])] = &[];

/// Files from `0012` on with a destructive statement, with the reason. None: this directory ends
/// at `0006`. (`0005` drops a never-written table; it is below the guarded range.)
const DESTRUCTIVE_ALLOWED: &[(&str, &str)] = &[];

const FIRST_GUARDED: u32 = 12;

fn migrations() -> Vec<Migration> {
    check::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"))
}

fn fresh() -> Connection {
    Connection::open_in_memory().expect("in-memory sqlite")
}

fn apply_all(db: &Connection, ms: &[Migration]) {
    for m in ms {
        check::apply_file(db, m).unwrap_or_else(|e| panic!("{} does not apply: {e}", m.name));
    }
}

/// One bootstrap pass: the batch, then the column step through the worker's own
/// [`add_columns`]. Any error panics: nothing here is allowed to fail.
fn ensure(db: &Connection) {
    assert!(
        bootstrap(db, Fault::None).is_ok(),
        "a clean bootstrap completes"
    );
}

/// Where to inject a transient (non-duplicate) failure into the column step.
#[derive(Clone, Copy)]
enum Fault<'a> {
    None,
    /// This ALTER answers a transient error instead of running.
    Alter(&'a str),
    /// This probe answers a transient error once, instead of running.
    ProbeOnce(&'a str),
}

/// SQLite behind [`ColumnStatements`], with an injected fault.
struct Replay<'a> {
    db: &'a Connection,
    fault: Fault<'a>,
    probe_faulted: std::cell::Cell<bool>,
    alters: std::cell::RefCell<Vec<String>>,
}

const TRANSIENT: &str = "D1_ERROR: database is locked: SQLITE_BUSY";

impl ColumnStatements for Replay<'_> {
    type Error = String;
    async fn probe(&self, sql: &str) -> Result<(), String> {
        if let Fault::ProbeOnce(p) = self.fault {
            if p == sql && !self.probe_faulted.replace(true) {
                return Err(TRANSIENT.into());
            }
        }
        self.db.prepare(sql).map(|_| ()).map_err(|e| e.to_string())
    }
    async fn alter(&self, sql: &str) -> Result<(), String> {
        self.alters.borrow_mut().push(sql.to_string());
        if matches!(self.fault, Fault::Alter(a) if a == sql) {
            return Err(TRANSIENT.into());
        }
        self.db.execute_batch(sql).map_err(|e| e.to_string())
    }
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTAB)
    }
    static VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable's functions ignore the null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTAB)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// `bootstrap` against SQLite: `Ok` is what lets `ensure_schema` mark the isolate ready.
/// Returns the ALTERs issued.
fn bootstrap(db: &Connection, fault: Fault) -> Result<Vec<String>, String> {
    for sql in bootstrap_statements() {
        db.execute_batch(sql)
            .unwrap_or_else(|e| panic!("bootstrap statement failed: {e}\n{sql}"));
    }
    let replay = Replay {
        db,
        fault,
        probe_faulted: std::cell::Cell::new(false),
        alters: std::cell::RefCell::new(Vec::new()),
    };
    block_on(add_columns(&replay, &COLUMN_ADDITIONS))?;
    Ok(replay.alters.into_inner())
}

fn has_column(db: &Connection, probe: &str) -> bool {
    db.prepare(probe).is_ok()
}

/// Every column of the step, in turn, with its ALTER failing for a reason other than a
/// duplicate column: the bootstrap fails (the isolate stays unready), the column is absent, and
/// the next bootstrap adds it and completes. Read in full, `COLUMN_ADDITIONS` already followed
/// this rule (an ALTER failure is re-probed, never ignored); this pins it.
#[test]
fn a_non_duplicate_alter_failure_leaves_the_bootstrap_unready_until_a_pass_adds_the_column() {
    let reference = fresh();
    ensure(&reference);
    let complete = check::schema(&reference);
    for (probe, ddl) in COLUMN_ADDITIONS {
        let db = fresh();
        assert_eq!(
            bootstrap(&db, Fault::Alter(ddl)),
            Err(TRANSIENT.to_string()),
            "{ddl}: the bootstrap fails"
        );
        assert!(!has_column(&db, probe), "{ddl}: the column is absent");
        assert!(
            bootstrap(&db, Fault::None).is_ok(),
            "{ddl}: the retry completes"
        );
        let d = check::diff("clean", &complete, "failed then clean", &check::schema(&db));
        assert!(
            d.is_empty(),
            "{ddl}: the retry ends on the complete schema: {d:#?}"
        );
        assert_eq!(
            bootstrap(&db, Fault::None),
            Ok(vec![]),
            "{ddl}: a later pass issues no ALTER"
        );
    }
}

/// A probe that fails transiently on a database that has the column: the ALTER answers
/// `duplicate column name`, the second probe finds the column, and the bootstrap completes.
#[test]
fn a_transient_probe_failure_on_an_existing_column_is_confirmed_by_the_second_probe() {
    for (probe, ddl) in COLUMN_ADDITIONS {
        let db = fresh();
        ensure(&db);
        assert_eq!(
            bootstrap(&db, Fault::ProbeOnce(probe)),
            Ok(vec![ddl.to_string()]),
            "{ddl}: one ALTER, refused as a duplicate, then confirmed"
        );
    }
}

#[test]
fn every_numbered_file_applies_in_order_to_an_empty_database() {
    let ms = migrations();
    // Numeric order: `002_` comes before `0003_` (a lexical sort would reverse them).
    assert_eq!(ms[0].name, "002_mod_wot_invites_welcome.sql");
    apply_all(&fresh(), &ms);
}

#[test]
fn files_are_apply_once_and_exactly_the_listed_ones_refuse_a_second_run() {
    let ms = migrations();
    let db = fresh();
    apply_all(&db, &ms);
    let mut refused = Vec::new();
    for m in &ms {
        match check::apply_file(&db, m) {
            Ok(()) => {}
            Err(e) if check::is_duplicate_column(&e) => refused.push(m.name.clone()),
            Err(e) => panic!(
                "{} fails a second run for a reason other than a duplicate column: {e}",
                m.name
            ),
        }
    }
    let expected: Vec<String> = APPLY_ONCE.iter().map(|(n, _)| (*n).to_string()).collect();
    assert_eq!(
        refused, expected,
        "files that refuse a second run must be exactly APPLY_ONCE"
    );
}

#[test]
fn bootstrap_is_idempotent_and_changes_nothing_on_a_second_pass() {
    let db = fresh();
    ensure(&db);
    let first = check::schema(&db);
    ensure(&db);
    let d = check::diff("first pass", &first, "second pass", &check::schema(&db));
    assert!(d.is_empty(), "a second pass changed the schema: {d:#?}");
}

/// Tables the bootstrap creates and no file does.
const BOOTSTRAP_ONLY_TABLES: &[&str] = &[
    "admin_user_groups",
    "challenges",
    "invite_fulfilment",
    "registration_salts",
    "webauthn_credentials",
    "welcome_messages",
];

#[test]
fn upgrade_in_either_order_ends_on_the_same_schema() {
    let ms = migrations();

    // Files, then the worker.
    let a = fresh();
    apply_all(&a, &ms);
    let files_only = check::schema(&a);
    ensure(&a);
    let files_then_worker = check::schema(&a);

    // What the worker adds beyond the files is exactly the recorded set.
    for (t, cols) in &files_only.tables {
        let now = files_then_worker
            .tables
            .get(t)
            .unwrap_or_else(|| panic!("table {t} lost"));
        for c in cols {
            assert!(now.contains(c), "{t}.{} changed or lost", c.0);
        }
    }
    let added: Vec<&str> = files_then_worker
        .tables
        .keys()
        .filter(|t| !files_only.tables.contains_key(*t))
        .map(String::as_str)
        .collect();
    assert_eq!(
        added, BOOTSTRAP_ONLY_TABLES,
        "tables only the bootstrap creates"
    );

    // The worker first, then every file by hand, then the worker again.
    let b = fresh();
    ensure(&b);
    let mut refused = Vec::new();
    for m in &ms {
        match check::apply_file(&b, m) {
            Ok(()) => {}
            Err(e) if check::is_duplicate_column(&e) => refused.push(m.name.clone()),
            Err(e) => panic!("{} after the bootstrap: {e}", m.name),
        }
    }
    ensure(&b);
    let worker_files_worker = check::schema(&b);

    let expected: Vec<String> = APPLY_ONCE.iter().map(|(n, _)| (*n).to_string()).collect();
    assert_eq!(refused, expected, "files refused after the bootstrap");
    let d = check::diff(
        "files then worker",
        &files_then_worker,
        "worker, files, worker",
        &worker_files_worker,
    );
    assert!(
        d.is_empty(),
        "the two orders disagree on the schema: {d:#?}"
    );
}

#[test]
fn no_migration_number_is_used_twice() {
    let found = check::duplicate_numbers(&migrations());
    let expected: Vec<(u32, Vec<String>)> = PREDATES_DUPLICATE_CHECK
        .iter()
        .map(|(n, names)| (*n, names.iter().map(|s| (*s).to_string()).collect()))
        .collect();
    assert_eq!(found, expected, "a migration number was reused");
}

#[test]
fn migrations_from_0012_on_have_no_unlisted_destructive_statement() {
    let v = check::destructive_violations(&migrations(), FIRST_GUARDED, DESTRUCTIVE_ALLOWED);
    assert!(v.is_empty(), "{v:#?}");
}

// The operator's fold of mixed-case keys (not a migration; nothing runs it but an operator).
const FOLD: &str = include_str!("../../../scripts/sql/normalise-mixed-case-pubkeys-auth.sql");
const PLAN: &str = include_str!("../../../scripts/sql/mixed-case-pubkeys-plan-auth.sql");
const LOG: &str = include_str!("../../../scripts/sql/mixed-case-pubkeys-log-auth.sql");
const UNDO: &str = include_str!("../../../scripts/sql/undo-mixed-case-pubkeys-auth.sql");

#[test]
fn the_mixed_case_fold_merges_rows_without_raising_an_admin_flag() {
    let db = fresh();
    ensure(&db);
    let (a, b) = ("ab".repeat(32), "cd".repeat(32));
    let (au, bu) = (a.to_uppercase(), b.to_uppercase());
    db.execute_batch(&format!(
        "INSERT INTO members (pubkey, is_admin, created_at) VALUES ('{a}', 0, 20), ('{au}', 1, 10), ('{bu}', 1, 5);
         INSERT INTO wot_entries VALUES ('{a}', 1, 'referente'), ('{au}', 2, 'manual_override'), ('{bu}', 3, 'referente');
         INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at)
           VALUES ('m1', 'ban', '{bu}', '{a}', 'e1', 1);
         INSERT INTO mod_reports (id, reporter_pubkey, target_event_id, target_pubkey, reason, event_id, created_at)
           VALUES ('r1', '{a}', 'e', '{bu}', 'spam', 'e2', 1);
         UPDATE instance_settings SET wot_referente_pubkey = '{au}' WHERE id = 1;"
    ))
    .unwrap();
    let rows = |sql: &str| -> Vec<String> {
        let mut st = db.prepare(sql).unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    // The runbook's check finds every table the fold changes, then nothing.
    const COUNTS: &str = include_str!("../../../scripts/sql/mixed-case-pubkeys-counts-auth.sql");
    let left = || {
        let mut st = db.prepare(COUNTS).unwrap();
        st.query_map([], |r| r.get::<_, i64>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    };
    assert_eq!(left(), [2, 2, 1, 1, 1]);
    db.execute_batch(LOG).unwrap();
    let plan = || -> Vec<(String, String)> {
        let mut st = db.prepare(PLAN).unwrap();
        assert!(st.readonly());
        st.query_map([], |r| Ok((r.get("effect")?, r.get("review_sql")?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        plan().into_iter().map(|p| p.0).collect::<Vec<_>>(),
        [
            "respells the web-of-trust referente",
            "merges the member record",
            "MAKES THE WEB-OF-TRUST ENTRY a manual_override",
            "adds a member record",
            "files the report under the member",
            "BANS: was not banned, not muted; becomes banned, not muted",
            "ADDS TO THE WEB OF TRUST as referente",
        ]
    );
    // Without a review, and with reviews nobody gave a reason for, nothing changes.
    db.execute_batch(FOLD).unwrap();
    assert_eq!(left(), [2, 2, 1, 1, 1]);
    for (_, review) in plan() {
        db.execute_batch(&review).unwrap();
    }
    db.execute_batch(FOLD).unwrap();
    assert_eq!(left(), [2, 2, 1, 1, 1]);
    for (_, review) in plan() {
        db.execute_batch(&review.replace("<why>", "checked"))
            .unwrap();
    }
    // A row that changed since its review waits for another.
    db.execute("UPDATE moderation_actions SET action = 'unban'", [])
        .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(left(), [0, 0, 1, 0, 0]);
    db.execute("UPDATE moderation_actions SET action = 'ban'", [])
        .unwrap();
    for (_, review) in plan() {
        db.execute_batch(&review.replace("<why>", "checked again"))
            .unwrap();
    }
    let judge = &PLAN[PLAN.find("WITH plan").unwrap()..PLAN.find("SELECT effect, target").unwrap()];
    assert_eq!(FOLD.matches(judge).count(), 2);
    for pass in 1..=2 {
        db.execute_batch(FOLD)
            .unwrap_or_else(|e| panic!("pass {pass}: {e}"));
        assert_eq!(left(), [0; 5]);
        assert_eq!(
            rows("SELECT pubkey || ':' || is_admin || ':' || created_at FROM members ORDER BY 1"),
            [format!("{a}:0:10"), format!("{b}:0:5")]
        );
        assert_eq!(
            rows("SELECT pubkey || ':' || source FROM wot_entries ORDER BY 1"),
            [format!("{a}:manual_override"), format!("{b}:referente")]
        );
        assert_eq!(
            rows("SELECT target_pubkey FROM moderation_actions"),
            std::slice::from_ref(&b)
        );
        assert_eq!(
            rows("SELECT target_pubkey FROM mod_reports"),
            std::slice::from_ref(&b)
        );
        assert_eq!(
            rows("SELECT wot_referente_pubkey FROM instance_settings"),
            std::slice::from_ref(&a)
        );
        // One record per row changed, holding it as it was.
        assert_eq!(
            rows(
                "SELECT target_id FROM pubkey_case_log WHERE action = 'pubkey_case_merge' \
                 AND new_value = 'folded' AND instr(previous_value, upper(target_pubkey)) > 0 ORDER BY 1"
            ),
            [
                "instance_settings:1".to_string(),
                format!("members:{au}"),
                format!("members:{bu}"),
                "mod_reports:r1".to_string(),
                "moderation_actions:m1".to_string(),
                format!("wot_entries:{au}"),
                format!("wot_entries:{bu}"),
            ]
        );
    }
}

fn strings(db: &Connection, sql: &str) -> Vec<String> {
    let mut st = db.prepare(sql).unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Review every row the dry run lists, with a reason.
fn review_all(db: &Connection) {
    let reviews: Vec<String> = {
        let mut st = db.prepare(PLAN).unwrap();
        st.query_map([], |r| r.get("review_sql"))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for review in reviews {
        db.execute_batch(&review.replace("<why>", "checked"))
            .unwrap();
    }
}

/// What became of each fold: `target_id new_value`.
fn records(db: &Connection) -> Vec<String> {
    strings(
        db,
        "SELECT target_id || ' ' || ifnull(new_value, 'open') FROM pubkey_case_log \
         WHERE action = 'pubkey_case_merge' ORDER BY id",
    )
}

/// The text of `sql` up to the end of each of its statements.
fn cuts(sql: &str) -> Vec<&str> {
    let ends: Vec<&str> = sql
        .match_indices(";\n")
        .map(|(i, _)| &sql[..=i])
        .filter(|cut| !cut.lines().last().unwrap().starts_with("--"))
        .collect();
    assert_eq!(ends.len(), check::split_statements(sql).len());
    ends
}

/// One ban stored under an upper-case key, `m1`, and the fold's log table.
fn one_ban() -> (Connection, String) {
    let db = fresh();
    ensure(&db);
    db.execute_batch(LOG).unwrap();
    let key = "ab".repeat(32);
    ban(&db, "m1", &key.to_uppercase(), 5);
    (db, key)
}

fn ban(db: &Connection, id: &str, target: &str, at: i64) {
    db.execute(
        "INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at) \
         VALUES (?1, 'ban', ?2, 'admin', ?1, ?3)",
        rusqlite::params![id, target, at],
    )
    .unwrap();
}

/// Each reason for which the fold refuses a reviewed row, alone.
#[test]
fn the_auth_fold_refuses_what_is_not_as_it_was_reviewed() {
    let none = Vec::<String>::new();
    // The row changed, though its effect did not.
    let (db, _) = one_ban();
    review_all(&db);
    db.execute("UPDATE moderation_actions SET reason = 'other'", [])
        .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(records(&db), none);

    // The effect changed, though the row did not: somebody banned them since.
    let (db, key) = one_ban();
    review_all(&db);
    ban(&db, "m2", &key, 4);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(records(&db), none);

    // A review counts once: the same row, stored that way again, needs another.
    let (db, key) = one_ban();
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(records(&db), ["moderation_actions:m1 folded"]);
    db.execute(
        "UPDATE moderation_actions SET target_pubkey = upper(target_pubkey)",
        [],
    )
    .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(records(&db).len(), 1);
    assert_eq!(
        strings(&db, "SELECT target_pubkey FROM moderation_actions"),
        [key.to_uppercase()]
    );
}

/// A run stopped after its work list was written, and what the review rested
/// on changed before the next run.
#[test]
fn a_stopped_auth_run_does_not_finish_a_change_that_is_no_longer_the_reviewed_one() {
    const CHANGED: &str = "abandoned: the row, the member or the effect changed";
    let key = "ab".repeat(32);
    for change in [
        "UPDATE moderation_actions SET reason = 'other' WHERE id = 'm1'".to_string(),
        format!(
            "INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at) \
             VALUES ('m2', 'ban', '{key}', 'admin', 'e2', 4)"
        ),
    ] {
        let (db, _) = one_ban();
        review_all(&db);
        db.execute_batch(cuts(FOLD)[1]).unwrap();
        assert_eq!(records(&db), ["moderation_actions:m1 open"]);
        db.execute_batch(&change).unwrap();
        for _ in 0..2 {
            db.execute_batch(FOLD).unwrap();
            assert_eq!(
                records(&db),
                [format!("moderation_actions:m1 {CHANGED}")],
                "{change}"
            );
            assert_eq!(
                strings(&db, "SELECT target_pubkey FROM moderation_actions WHERE id = 'm1'"),
                [key.to_uppercase()]
            );
        }
    }
    // The member's own row changed, though the effect did not.
    let (db, _) = one_ban();
    db.execute_batch(&format!(
        "DELETE FROM moderation_actions; \
         INSERT INTO members (pubkey, created_at) VALUES ('{key}', 1), (upper('{key}'), 2)"
    ))
    .unwrap();
    review_all(&db);
    db.execute_batch(cuts(FOLD)[1]).unwrap();
    db.execute(
        "UPDATE members SET first_seen_at = 7 WHERE pubkey = ?1",
        [&key],
    )
    .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(
        records(&db),
        [format!("members:{} {CHANGED}", key.to_uppercase())]
    );
    // The same where the lower-case row is deleted: the entry stays away.
    for cut in cuts(FOLD) {
        let (db, _) = one_ban();
        db.execute_batch(&format!(
            "DELETE FROM moderation_actions; \
             INSERT INTO wot_entries VALUES ('{key}', 1, 'referente'), (upper('{key}'), 2, 'manual_override')"
        ))
        .unwrap();
        review_all(&db);
        db.execute_batch(cut).unwrap();
        db.execute("DELETE FROM wot_entries WHERE pubkey = ?1", [&key])
            .unwrap();
        db.execute_batch(FOLD).unwrap();
        db.execute_batch(FOLD).unwrap();
        assert!(
            !strings(&db, "SELECT pubkey FROM wot_entries").contains(&key),
            "cut at byte {}",
            cut.len()
        );
    }
}

/// Two rows of one key take two runs, and come off in the reverse order; the
/// newest review of a row is the one that counts; a later change survives.
#[test]
fn the_auth_fold_takes_one_row_per_key_and_undoes_the_newest_first() {
    let db = fresh();
    ensure(&db);
    db.execute_batch(LOG).unwrap();
    let key = "ab".repeat(32);
    db.execute_batch(&format!(
        "INSERT INTO members (pubkey, created_at)
           VALUES ('{key}', 9), (upper('{key}'), 5), ('{}', 3)",
        "aB".repeat(32)
    ))
    .unwrap();
    let ages = || strings(&db, "SELECT created_at || '' FROM members ORDER BY pubkey");
    let was = ages();
    // A second review, with no reason yet, takes the first one's place.
    review_all(&db);
    let mut st = db.prepare(PLAN).unwrap();
    let blank: Vec<String> = st
        .query_map([], |r| r.get("review_sql"))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    db.execute_batch(&blank.concat()).unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(records(&db).len(), 0);

    for folds in 1..=2 {
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        assert_eq!(records(&db).len(), folds);
    }
    assert_eq!(ages(), ["3"]);
    let ask =
        "INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, created_at)
        SELECT 'operator', 'pubkey_case_undo', target_pubkey, id, 1
        FROM pubkey_case_log WHERE action = 'pubkey_case_merge' AND new_value = 'folded'";
    let answers =
        "SELECT new_value FROM pubkey_case_log WHERE action = 'pubkey_case_undo' ORDER BY id";
    db.execute(ask, []).unwrap();
    db.execute_batch(UNDO).unwrap();
    assert_eq!(
        strings(&db, answers),
        ["refused: undo the newer fold of this key first", "undone"]
    );
    db.execute(ask, []).unwrap();
    db.execute_batch(UNDO).unwrap();
    assert_eq!(ages(), was);

    // Folded again, then changed by hand: the undo leaves that value alone.
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    db.execute(
        "UPDATE members SET created_at = 77 WHERE pubkey = ?1",
        [&key],
    )
    .unwrap();
    db.execute(ask, []).unwrap();
    db.execute_batch(UNDO).unwrap();
    let mine = format!("SELECT created_at || '' FROM members WHERE pubkey = '{key}'");
    assert_eq!(strings(&db, &mine), ["77"]);
}

/// Every table the auth fold changes, stopped anywhere and run again, then
/// undone, also stopped anywhere.
#[test]
fn the_auth_fold_finishes_after_a_stop_and_its_undo_puts_every_row_back() {
    let (a, b) = ("ab".repeat(32), "cd".repeat(32));
    let (au, bu) = (a.to_uppercase(), b.to_uppercase());
    let seeded = || {
        let db = fresh();
        ensure(&db);
        db.execute_batch(LOG).unwrap();
        db.execute_batch(&format!(
            "INSERT INTO members (pubkey, is_admin, joined_via_invite_id, first_seen_at, created_at)
               VALUES ('{a}', 0, NULL, 9, 20), ('{au}', 1, 'i', 3, 10), ('{bu}', 1, NULL, 4, 5);
             INSERT INTO wot_entries VALUES ('{a}', 1, 'referente'), ('{au}', 2, 'manual_override'), ('{bu}', 3, 'referente');
             INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at)
               VALUES ('m1', 'ban', '{bu}', '{a}', 'e1', 1);
             INSERT INTO mod_reports (id, reporter_pubkey, target_event_id, target_pubkey, reason, event_id, created_at)
               VALUES ('r1', '{a}', 'e', '{bu}', 'spam', 'e2', 1);
             UPDATE instance_settings SET wot_referente_pubkey = '{au}' WHERE id = 1;"
        ))
        .unwrap();
        db
    };
    let state = |db: &Connection| {
        strings(
            db,
            "SELECT json_array('m', pubkey, is_admin, joined_via_invite_id, first_seen_at, created_at) AS j FROM members \
             UNION ALL SELECT json_array('w', pubkey, added_at, source) FROM wot_entries \
             UNION ALL SELECT json_array('a', id, action, target_pubkey, created_at) FROM moderation_actions \
             UNION ALL SELECT json_array('r', id, target_pubkey, status) FROM mod_reports \
             UNION ALL SELECT json_array('i', id, wot_referente_pubkey) FROM instance_settings ORDER BY j",
        )
    };
    let ask = |db: &Connection| {
        db.execute(
            "INSERT INTO pubkey_case_log (actor_pubkey, action, target_pubkey, target_id, reason, created_at) \
             SELECT 'operator', 'pubkey_case_undo', target_pubkey, id, 'a mistake', 1 \
             FROM pubkey_case_log WHERE action = 'pubkey_case_merge' AND new_value = 'folded'",
            [],
        )
        .unwrap();
    };
    let whole = seeded();
    let was = state(&whole);
    review_all(&whole);
    whole.execute_batch(FOLD).unwrap();
    let folded = state(&whole);
    assert_eq!(records(&whole).len(), 7);
    for cut in cuts(FOLD) {
        let db = seeded();
        review_all(&db);
        db.execute_batch(cut).unwrap();
        db.execute_batch(FOLD).unwrap();
        assert_eq!(state(&db), folded, "cut at byte {}", cut.len());
        assert_eq!(records(&db).len(), 7);
        assert!(records(&db).iter().all(|r| r.ends_with(" folded")));
    }
    assert_eq!(cuts(UNDO).len(), 12);
    for cut in cuts(UNDO) {
        let db = seeded();
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        ask(&db);
        for _ in 0..2 {
            db.execute_batch(cut).unwrap();
            db.execute_batch(UNDO).unwrap();
            assert_eq!(state(&db), was, "cut at byte {}", cut.len());
            assert!(records(&db).iter().all(|r| r.ends_with(" undone")));
        }
    }
}
