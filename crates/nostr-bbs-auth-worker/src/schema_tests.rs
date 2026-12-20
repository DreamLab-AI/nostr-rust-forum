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

use crate::schema::{bootstrap_statements, COLUMN_ADDITIONS};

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

/// One bootstrap pass: the batch, then each column addition only when its probe fails, as
/// `bootstrap` does. Any error panics: nothing here is allowed to fail.
fn ensure(db: &Connection) {
    for sql in bootstrap_statements() {
        db.execute_batch(sql)
            .unwrap_or_else(|e| panic!("bootstrap statement failed: {e}\n{sql}"));
    }
    for (probe, ddl) in COLUMN_ADDITIONS {
        if db.prepare(probe).is_err() {
            db.execute_batch(ddl)
                .unwrap_or_else(|e| panic!("column addition failed: {e}\n{ddl}"));
        }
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
