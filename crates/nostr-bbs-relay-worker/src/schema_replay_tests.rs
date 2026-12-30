//! The relay worker's migration files against SQLite, and the contract between them and
//! `ensure_schema`.
//!
//! # The contract these tests pin
//!
//! The numbered files in `migrations/` are **apply-once**, not re-runnable: `0013` and `0019`
//! are bare `ALTER TABLE ... ADD COLUMN`, and a second run (or a run on a database the worker
//! has already updated) fails with `duplicate column name`. The idempotent path is the
//! worker's own `ensure_schema`, which creates with `IF NOT EXISTS` and ignores the
//! duplicate-column error of its `ADD COLUMN` statements. An operator therefore lets the
//! deployed worker apply the schema and does not also run the files by hand for those columns
//! (`docs/runbooks/applying-pending-relay-schema-changes.md`).
//!
//! `ensure_schema` itself is an async function over a D1 binding and cannot run natively, so
//! [`replay`] lists the statements it issues, in its order, from the same constants it uses
//! (the three inline arrays were lifted into `ENSURE_*_STMTS` for this). The order and the
//! flag conditions are copied by hand: if `ensure_schema` gains a statement, add it to
//! [`replay`]. Not replayed: the two one-off data passes (`backfill_tombstones_once`,
//! `rekey_plain_addresses_once`), which write rows, not schema.

use std::path::Path;

use rusqlite::Connection;

use super::{
    add_column_outcome, flag_gated_schema, pubkey_aliases_need_upgrade, SchemaFlags,
    BROKER_CASES_CREATE_SQL, BROKER_DECISIONS_CREATE_SQL, CHANNEL_CREATORS_CREATE_SQL,
    DELETED_ADDRESSES_CREATE_SQL, DELETED_EVENTS_CREATE_SQL, ENSURE_ALTER_STMTS,
    ENSURE_CREATE_STMTS, ENSURE_EVENTS_ALTER_STMTS, ENSURE_INDEX_STMTS, EVENTS_CREATE_SQL,
    EVENT_TAGS_TIME_COLUMN_SQL, GOVERNANCE_RECEIPTS_CREATE_SQL, PAGING_INDEX_STMTS,
    PROBE_BLIND_STMTS, PUBKEY_ALIASES_UPGRADE_STMTS, SCHEMA_STAMP_WRITE_SQL,
};
use crate::relay_do::{
    AGENT_CASE_PREFIX_ALTER_SQL, AGENT_PANEL_ADDRESS_ALTER_SQL, KANBAN_MOVE_APPROVALS_CREATE_SQL,
    KANBAN_MOVE_APPROVALS_INDEX_SQL,
};
use nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL;

#[path = "../../../tests/support/migration_check.rs"]
mod check;
use check::Migration;

mod mixed_case_pubkeys;
mod restore_drill;

/// How `ensure_schema` treats the outcome of a statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    /// A failure is logged and the pass is retried (`ok = false`).
    Create,
    /// An `ADD COLUMN`: the duplicate-column error is the expected outcome on a second run;
    /// any other failure counts against the pass ([`add_column_outcome`]).
    AddColumn,
    /// The `event_tags.created_at` `ADD COLUMN`: as [`Role::AddColumn`], and a missing
    /// `event_tags` (never created by `ensure_schema`) is tolerated too.
    AddColumnTableMayBeAbsent,
    /// Any failure is discarded (indexes, the tag-writer triggers, the data purge).
    Ignored,
}

/// The statements of one `ensure_schema` pass for `flags`, in its order. `has_old_aliases` is
/// whether `pubkey_aliases` has the earlier `new_pubkey`-keyed shape (the pass reads it live).
fn replay(flags: SchemaFlags, aliases_need_upgrade: bool) -> Vec<(Role, &'static str)> {
    let mut v: Vec<(Role, &'static str)> = vec![
        (Role::Create, EVENTS_CREATE_SQL),
        (Role::Create, CHANNEL_CREATORS_CREATE_SQL),
        (Role::Create, DELETED_EVENTS_CREATE_SQL),
        (Role::Create, DELETED_ADDRESSES_CREATE_SQL),
    ];
    v.extend(
        ENSURE_EVENTS_ALTER_STMTS
            .iter()
            .map(|s| (Role::AddColumn, *s)),
    );
    v.push((Role::Create, WHITELIST_CREATE_SQL));
    v.extend(
        flag_gated_schema(flags)
            .into_iter()
            .map(|(_, s)| (Role::Create, s)),
    );
    if flags.push {
        v.extend(
            crate::push::PUSH_ALTER_SQL
                .iter()
                .map(|s| (Role::AddColumn, *s)),
        );
    }
    if flags.recipient_keys || flags.zone_groups {
        v.push((
            Role::AddColumn,
            crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL,
        ));
    }
    v.extend(
        crate::zone_rotation::schema_statements()
            .into_iter()
            .map(|s| (Role::Create, s)),
    );
    v.push((Role::Create, KANBAN_MOVE_APPROVALS_CREATE_SQL));
    v.push((Role::Create, KANBAN_MOVE_APPROVALS_INDEX_SQL));
    v.push((Role::Create, BROKER_CASES_CREATE_SQL));
    v.push((Role::Create, BROKER_DECISIONS_CREATE_SQL));
    v.push((Role::Create, GOVERNANCE_RECEIPTS_CREATE_SQL));
    v.extend(ENSURE_ALTER_STMTS.iter().map(|s| (Role::AddColumn, *s)));
    v.extend(ENSURE_CREATE_STMTS.iter().map(|s| (Role::Create, *s)));
    v.push((Role::AddColumn, AGENT_PANEL_ADDRESS_ALTER_SQL));
    v.push((Role::AddColumn, AGENT_CASE_PREFIX_ALTER_SQL));
    v.push((Role::AddColumnTableMayBeAbsent, EVENT_TAGS_TIME_COLUMN_SQL));
    v.extend(PROBE_BLIND_STMTS.iter().map(|s| (Role::Ignored, *s)));
    v.extend(PAGING_INDEX_STMTS.iter().map(|s| (Role::Ignored, *s)));
    v.extend(
        crate::topic_counts::SCHEMA_STMTS
            .iter()
            .map(|s| (Role::Ignored, *s)),
    );
    if aliases_need_upgrade {
        v.extend(
            PUBKEY_ALIASES_UPGRADE_STMTS
                .iter()
                .map(|s| (Role::Create, *s)),
        );
    }
    v.extend(ENSURE_INDEX_STMTS.iter().map(|s| (Role::Ignored, *s)));
    v
}

/// Run one `ensure_schema` pass against `db`. Returns the statements whose failure the worker
/// discards and which did fail (with the error), so a test can show what a pass skipped.
/// Panics on a failure the worker would count against the pass.
fn ensure(db: &Connection, flags: SchemaFlags) -> Vec<String> {
    let pass = pass(db, flags, None);
    assert!(pass.ok, "a pass with no injected failure completes");
    pass.skipped
}

/// What one replayed pass did.
struct Pass {
    /// What `ensure_schema` would return: the gate records the stamp only when `true`.
    ok: bool,
    /// Statements whose failure the worker discards and which did fail.
    skipped: Vec<String>,
}

/// The error injected in place of running a statement: a transient D1 failure, not the
/// duplicate-column answer.
const INJECTED: &str = "D1_ERROR: database is locked: SQLITE_BUSY";

/// One `ensure_schema` pass, with `fail` (if any) answering [`INJECTED`] instead of running.
/// Each outcome is judged by the worker's own rules: a `Create` failure and an `ADD COLUMN`
/// that the classifier and probe ([`column_outcome`]) cannot confirm clear `ok`. A failure that was not injected and
/// counts against the pass panics, as before: nothing in a clean replay may fail that way.
fn pass(db: &Connection, flags: SchemaFlags, fail: Option<&str>) -> Pass {
    let needs_upgrade = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pubkey_aliases'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
        .is_some_and(|sql| pubkey_aliases_need_upgrade(&sql));
    let mut ok = true;
    let mut skipped = Vec::new();
    for (role, sql) in replay(flags, needs_upgrade) {
        let injected = fail == Some(sql);
        let result = if injected {
            Err(INJECTED.to_string())
        } else {
            db.execute_batch(sql).map_err(|e| e.to_string())
        };
        let counts = match (&result, role) {
            (Ok(()), _) => false,
            (Err(e), Role::AddColumn) => column_outcome(db, sql, e, false).fails_pass(),
            (Err(e), Role::AddColumnTableMayBeAbsent) => {
                column_outcome(db, sql, e, true).fails_pass()
            }
            (Err(e), Role::Ignored) => {
                skipped.push(format!("{e}: {}", squeeze(sql)));
                false
            }
            (Err(_), Role::Create) => true,
        };
        if counts {
            assert!(
                injected,
                "ensure_schema statement failed ({role:?}): {:?}\n{sql}",
                result
            );
            ok = false;
        }
    }
    Pass { ok, skipped }
}

/// `add_columns` for one failed `ALTER`: the classifier, then, if the error did not prove the
/// column present, the probe the worker derives from the statement, run against `db`.
fn column_outcome(
    db: &Connection,
    alter: &str,
    error: &str,
    table_may_be_absent: bool,
) -> super::AddColumnOutcome {
    let outcome = add_column_outcome(Err(error), table_may_be_absent);
    if outcome != super::AddColumnOutcome::Unconfirmed {
        return outcome;
    }
    match super::column_probe_sql(alter) {
        Some(probe) => {
            let answer = db.prepare(&probe).map(|_| ()).map_err(|e| e.to_string());
            super::confirm_column(
                answer.as_ref().map(|_| ()).map_err(String::as_str),
                table_may_be_absent,
            )
        }
        None => super::AddColumnOutcome::Failed,
    }
}

/// `schema_gate` after a pass: the stamp is written only when the pass returned `true`.
fn gate(db: &Connection, flags: SchemaFlags, fail: Option<&str>) -> bool {
    let p = pass(db, flags, fail);
    if p.ok {
        db.execute(SCHEMA_STAMP_WRITE_SQL, ["schema_fingerprint", "stamp"])
            .expect("the stamp is written");
    }
    p.ok
}

fn stamp(db: &Connection) -> Option<String> {
    db.query_row(
        "SELECT value FROM settings WHERE key = 'schema_fingerprint'",
        [],
        |r| r.get(0),
    )
    .ok()
}

fn squeeze(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn migrations() -> Vec<Migration> {
    check::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"))
}

fn all_on() -> SchemaFlags {
    SchemaFlags {
        push: true,
        recipient_keys: true,
        zone_groups: true,
    }
}

fn fresh() -> Connection {
    Connection::open_in_memory().expect("in-memory sqlite")
}

/// A database as a deployment has it: every migration file, then a boot.
pub(crate) fn deployed() -> Connection {
    let db = fresh();
    apply_all(&db, &migrations());
    ensure(&db, all_on());
    db
}

/// Files that cannot run until another, later-numbered file has: `(file, needs, why)`. This is a
/// recorded defect in the numbering, not a design: `0004` and `0006` touch `events`, which only
/// `0009` creates (the live path never hit it because `events` already existed, from SETUP.md,
/// and `ensure_schema` creates it). Plain numeric order on an empty database stops at `0004`
/// ([`plain_numeric_order_stops_at_0004_on_an_empty_database`]); [`apply_all`] applies the
/// prerequisite first. Renaming applied migrations is not safe, so the order is left as it is.
const NEEDS_LATER_FILE: &[(&str, &str, &str)] = &[
    (
        "0004_event_tags.sql",
        "0009_events.sql",
        "its trigger and index are on events",
    ),
    (
        "0006_augmentation_conditions.sql",
        "0009_events.sql",
        "it indexes events",
    ),
];

/// Apply every file to `db` in numeric order, with each [`NEEDS_LATER_FILE`] prerequisite
/// applied just before the first file that needs it, naming the file that fails.
fn apply_all(db: &Connection, ms: &[Migration]) {
    let mut done: Vec<&str> = Vec::new();
    for m in ms {
        if done.contains(&m.name.as_str()) {
            continue;
        }
        for (file, needs, _) in NEEDS_LATER_FILE {
            if *file == m.name && !done.contains(needs) {
                let pre = ms
                    .iter()
                    .find(|p| p.name == *needs)
                    .expect("prerequisite file exists");
                check::apply_file(db, pre)
                    .unwrap_or_else(|e| panic!("{needs} does not apply: {e}"));
                done.push(needs);
            }
        }
        check::apply_file(db, m).unwrap_or_else(|e| panic!("{} does not apply: {e}", m.name));
        done.push(&m.name);
    }
}

/// The files that are apply-once: a second run on a database that already has them fails with
/// `duplicate column name`. Every file not listed must re-run cleanly. The list is exact: a new
/// bare `ADD COLUMN` file, or a listed file made re-runnable, fails the test until this is edited.
const APPLY_ONCE: &[(&str, &str)] = &[
    (
        "0006_augmentation_conditions.sql",
        "bare ADD COLUMN on broker_cases and governance_receipts (the file says so itself); ensure_schema issues the same ALTERs and ignores the duplicates",
    ),
    (
        "0007_ontology_governance.sql",
        "bare ADD COLUMN broker_cases.stale_after, then its index; after the ALTER fails the index statement does not run",
    ),
    (
        "0013_recipient_keys_proof.sql",
        "bare ADD COLUMN recipient_keys.proof; ensure_schema issues the same ALTER and ignores the duplicate",
    ),
    (
        "0019_agent_panel_binding.sql",
        "bare ADD COLUMN agent_registry.panel_address; ensure_schema issues the same ALTER and ignores the duplicate",
    ),
    (
        "0020_agent_case_prefix.sql",
        "bare ADD COLUMN agent_registry.case_prefix; ensure_schema issues the same ALTER and ignores the duplicate",
    ),
    (
        "0021_decision_signed_event.sql",
        "bare ADD COLUMN broker_decisions.signed_event; ensure_schema issues the same ALTER and ignores the duplicate",
    ),
];

/// Numbers used by two files, each naming both. They predate the duplicate check; a third file
/// with either number, or a new pair, fails.
const PREDATES_DUPLICATE_CHECK: &[(u32, [&str; 2])] = &[(
    15,
    [
        "0015_event_tags_time_backfill.sql",
        "0015_kanban_move_approvals.sql",
    ],
)];

/// Files from `0012` on that contain a destructive statement, with the reason each is acceptable.
const DESTRUCTIVE_ALLOWED: &[(&str, &str)] = &[
    (
        "0015_event_tags_time_backfill.sql",
        "one-off UPDATE/DELETE of event_tags rows only: copies events.created_at onto old tag rows and removes duplicate (event_id, name, value) rows; documented in the file; idempotent",
    ),
    (
        "0016_pubkey_aliases_many_to_one.sql",
        "rebuilds pubkey_aliases through pubkey_aliases_v2 (DROP, RENAME) keeping every row; the same rebuild as PUBKEY_ALIASES_UPGRADE_STMTS in ensure_schema; documented in the file",
    ),
    (
        "0022_topic_reply_counts.sql",
        "empties topic_reply_counts, the table it creates: figures derived from events that the relay counts again when asked; documented in the file; idempotent",
    ),
];

const FIRST_GUARDED: u32 = 12;

#[test]
fn every_numbered_file_applies_to_an_empty_database() {
    let db = fresh();
    apply_all(&db, &migrations());
}

#[test]
fn plain_numeric_order_stops_at_0004_on_an_empty_database() {
    // The recorded numbering defect (see NEEDS_LATER_FILE). If this starts to pass, the files were
    // fixed: delete NEEDS_LATER_FILE and this test.
    let db = fresh();
    let mut failed = None;
    for m in &migrations() {
        if let Err(e) = check::apply_file(&db, m) {
            failed = Some((m.name.clone(), e.to_string()));
            break;
        }
    }
    let (name, err) = failed.expect("numeric order is expected to fail on an empty database");
    assert_eq!(name, "0004_event_tags.sql");
    assert!(err.contains("no such table: main.events"), "{err}");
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
        "files that fail a second run with `duplicate column name` must be exactly APPLY_ONCE"
    );
}

#[test]
fn ensure_schema_is_idempotent_and_changes_nothing_on_a_second_pass() {
    for flags in [SchemaFlags::default(), all_on()] {
        let db = fresh();
        let first_skipped = ensure(&db, flags);
        let after_first = check::schema(&db);
        let second_skipped = ensure(&db, flags);
        let after_second = check::schema(&db);
        let d = check::diff("first pass", &after_first, "second pass", &after_second);
        assert!(
            d.is_empty(),
            "{flags:?}: a second pass changed the schema: {d:#?}"
        );
        assert_eq!(
            first_skipped, second_skipped,
            "{flags:?}: same statements skipped both times"
        );
    }
}

/// Tables `ensure_schema` creates and no numbered file does. A table added to `ensure_schema`
/// without a file belongs here deliberately (the worker is its only provisioner).
const ENSURE_ONLY_TABLES: &[&str] = &[
    "admin_log",
    "channel_zones",
    "deleted_addresses",
    "deleted_events",
    "hidden_events",
    "moderation_actions",
    "reports",
    "settings",
];

/// Columns `ensure_schema` adds and no numbered file does: `(table, column)`.
const ENSURE_ONLY_COLUMNS: &[(&str, &str)] = &[("broker_decisions", "superseded_by")];

fn tables_and_indexes_only(s: &check::Schema) -> check::Schema {
    check::Schema {
        triggers: Vec::new(),
        ..s.clone()
    }
}

#[test]
fn ensure_schema_after_the_files_adds_only_what_no_file_creates() {
    let ms = migrations();
    let a = fresh();
    apply_all(&a, &ms);
    let files_only = check::schema(&a);
    ensure(&a, all_on());
    let after = check::schema(&a);

    // Everything a file created is still there, with its columns.
    for (t, cols) in &files_only.tables {
        let now = after
            .tables
            .get(t)
            .unwrap_or_else(|| panic!("table {t} lost"));
        for c in cols {
            assert!(now.contains(c), "{t}.{} changed or lost: {now:?}", c.0);
        }
    }
    for i in &files_only.indexes {
        assert!(after.indexes.contains(i), "index {i} lost");
    }

    // What it adds is exactly the recorded list.
    let added_tables: Vec<&str> = after
        .tables
        .keys()
        .filter(|t| !files_only.tables.contains_key(*t))
        .map(String::as_str)
        .collect();
    assert_eq!(
        added_tables, ENSURE_ONLY_TABLES,
        "tables only ensure_schema creates"
    );
    let mut added_columns: Vec<(String, String)> = Vec::new();
    for (t, cols) in &files_only.tables {
        for c in &after.tables[t] {
            if !cols.contains(c) {
                added_columns.push((t.clone(), c.0.clone()));
            }
        }
    }
    let expected: Vec<(String, String)> = ENSURE_ONLY_COLUMNS
        .iter()
        .map(|(t, c)| ((*t).to_string(), (*c).to_string()))
        .collect();
    assert_eq!(added_columns, expected, "columns only ensure_schema adds");
}

#[test]
fn upgrade_in_either_order_ends_on_the_same_schema() {
    let ms = migrations();

    // Files, then the worker (a file-provisioned database meets the new worker).
    let b = fresh();
    apply_all(&b, &ms);
    ensure(&b, all_on());
    let files_then_worker = check::schema(&b);

    // The worker first, on an empty database; then every file by hand, each on its own, only the
    // duplicate-column refusal tolerated; then the worker once more (the next deploy).
    let c = fresh();
    ensure(&c, all_on());
    let mut refused = Vec::new();
    for m in &ms {
        match check::apply_file(&c, m) {
            Ok(()) => {}
            Err(e) if check::is_duplicate_column(&e) => refused.push(m.name.clone()),
            // Files that need `events`/`event_tags` ordering are fine here: the worker made them.
            Err(e) => panic!("{} after ensure_schema: {e}", m.name),
        }
    }
    let by_hand = check::schema(&c);
    ensure(&c, all_on());
    let worker_again = check::schema(&c);

    let expected_refused: Vec<String> = APPLY_ONCE.iter().map(|(n, _)| (*n).to_string()).collect();
    assert_eq!(
        refused, expected_refused,
        "files refused after ensure_schema"
    );

    // Tables, columns and indexes: no difference at any point.
    let d = check::diff(
        "files then worker",
        &tables_and_indexes_only(&files_then_worker),
        "worker, files by hand, worker",
        &tables_and_indexes_only(&worker_again),
    );
    assert!(
        d.is_empty(),
        "the two orders disagree on tables, columns or indexes: {d:#?}"
    );
    // Straight after the by-hand files, the only thing missing is what the first worker pass
    // skipped because `event_tags` did not exist yet (an index); no file adds a table or column
    // the worker would not.
    let d = check::diff(
        "worker, files by hand, worker",
        &tables_and_indexes_only(&worker_again),
        "worker, files by hand",
        &tables_and_indexes_only(&by_hand),
    );
    assert!(
        d.iter().all(
            |l| l.starts_with("index ") && l.ends_with("only in worker, files by hand, worker")
        ),
        "files by hand changed tables or columns, or added what the worker does not: {d:#?}"
    );

    // Triggers are where the paths differ, and it is a hazard: `0004` (and `0006`, when it is not
    // stopped by its ALTERs) re-create the legacy tag writers that `ensure_schema` drops. Until a
    // later deploy changes the schema stamp and the worker runs again, an event insert fires both
    // `trg_event_tags_ai` and `trg_event_tags_ai_v3`.
    assert!(!files_then_worker
        .triggers
        .contains(&"trg_event_tags_ai".to_string()));
    assert!(
        by_hand.triggers.contains(&"trg_event_tags_ai".to_string())
            && by_hand
                .triggers
                .contains(&"trg_event_tags_ai_v3".to_string()),
        "files by hand re-create the legacy writer next to the current one: {:?}",
        by_hand.triggers
    );
    assert_eq!(
        worker_again.triggers, files_then_worker.triggers,
        "the next pass removes it again"
    );
}

/// Why a missing tag index is put back by its own statement and never by the
/// file it comes from. On a new database, before the first request, the file is
/// safe: there is nothing to reset and the first pass drops the old trigger.
#[test]
fn the_index_repair_leaves_tag_times_and_triggers_alone_and_0004_does_not() {
    let file = |number: u32| {
        let all = migrations();
        all.into_iter().find(|m| m.number == number).unwrap()
    };
    let post = |db: &Connection, id: &str| {
        db.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
             VALUES (?1, 'p', 1700000000, 42, '[[\"e\",\"c\"],[\"t\",\"x\"]]', '', '')",
            [id],
        )
        .unwrap();
    };
    let count = |db: &Connection, sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    let untimed = "SELECT COUNT(*) FROM event_tags WHERE created_at = 0";
    let of_new = "SELECT COUNT(*) FROM event_tags WHERE event_id = 'new'";
    let old_writer = "SELECT COUNT(*) FROM sqlite_master WHERE name = 'trg_event_tags_ai'";
    let in_use = || {
        let db = deployed();
        post(&db, "old");
        db.execute_batch("DROP INDEX idx_event_tags_lookup; DROP INDEX idx_event_tags_event;")
            .unwrap();
        db
    };

    let repaired = in_use();
    for (_, sql) in crate::NAMED_INDEXES {
        // The third is there: the schema pass keeps it.
        repaired.execute_batch(sql).unwrap();
    }
    post(&repaired, "new");
    assert_eq!(count(&repaired, untimed), 0);
    assert_eq!(count(&repaired, old_writer), 0);
    assert_eq!(count(&repaired, of_new), 2);

    let by_file = in_use();
    check::apply_file(&by_file, &file(4)).unwrap();
    assert_eq!(count(&by_file, untimed), 2, "every tag's time is lost");
    assert_eq!(count(&by_file, old_writer), 1);
    post(&by_file, "new");
    assert_eq!(count(&by_file, of_new), 4, "each tag is written twice");

    // SETUP.md: 0009, then 0004, then the first request.
    let set_up = fresh();
    for number in [9, 4] {
        check::apply_file(&set_up, &file(number)).unwrap();
    }
    ensure(&set_up, all_on());
    post(&set_up, "new");
    assert_eq!(count(&set_up, untimed), 0);
    assert_eq!(count(&set_up, old_writer), 0);
    assert_eq!(count(&set_up, of_new), 2);
    let names = "SELECT COUNT(*) FROM sqlite_master WHERE name IN \
                 ('idx_event_tags_lookup', 'idx_event_tags_event', 'idx_event_tags_time')";
    assert_eq!(count(&set_up, names), 3);
}

#[test]
fn ensure_schema_alone_on_an_empty_database_reports_what_it_skips() {
    // `ensure_schema` assumes `event_tags` exists (created by migration 0004, never by
    // ensure_schema): its tag-writer and index statements are ignored on a database built
    // without the files. This pins that list so a change to it is deliberate.
    let db = fresh();
    let skipped = ensure(&db, all_on());
    let tables = check::schema(&db).tables;
    assert!(
        !tables.contains_key("event_tags"),
        "ensure_schema does not create event_tags"
    );
    assert!(!skipped.is_empty());
    assert!(
        skipped.iter().all(|s| s.contains("no such table")),
        "only missing-table failures are expected: {skipped:#?}"
    );
}

#[test]
fn no_migration_number_is_used_twice_except_the_recorded_pair() {
    let ms = migrations();
    let found = check::duplicate_numbers(&ms);
    let expected: Vec<(u32, Vec<String>)> = PREDATES_DUPLICATE_CHECK
        .iter()
        .map(|(n, names)| (*n, names.iter().map(|s| (*s).to_string()).collect()))
        .collect();
    assert_eq!(
        found, expected,
        "a migration number was reused. The two 0015 files predate this check and are the only allowed pair"
    );
}

#[test]
fn migrations_from_0012_on_have_no_unlisted_destructive_statement() {
    let ms = migrations();
    let v = check::destructive_violations(&ms, FIRST_GUARDED, DESTRUCTIVE_ALLOWED);
    assert!(v.is_empty(), "{v:#?}");
}

#[test]
fn destructive_scan_reads_sql_not_comments_strings_or_constraints() {
    let found = |sql: &str| {
        check::destructive_statements(&Migration {
            number: 99,
            name: "0099_x.sql".into(),
            sql: sql.into(),
        })
    };
    // Comments, string literals, ON DELETE / ON UPDATE and an upsert are not destructive statements.
    assert!(found(
        "-- DOWN: DROP TABLE t;\n/* DELETE FROM t; */\n\
         CREATE TABLE t (a TEXT DEFAULT 'DROP TABLE x; DELETE', b REFERENCES u(id) ON DELETE CASCADE ON UPDATE CASCADE);\n\
         INSERT INTO t (a) VALUES ('x') ON CONFLICT(a) DO UPDATE SET b = 1;"
    )
    .is_empty());
    // Each destructive form is caught, including inside a trigger body.
    for sql in [
        "DROP INDEX i;",
        "DELETE FROM t;",
        "UPDATE t SET a = 1;",
        "ALTER TABLE t DROP COLUMN a;",
        "ALTER TABLE t RENAME TO u;",
        "CREATE TRIGGER g AFTER INSERT ON t BEGIN DELETE FROM u WHERE id = NEW.id; INSERT INTO v VALUES (1); END;",
    ] {
        assert_eq!(found(sql).len(), 1, "{sql}");
    }
    // A trigger's inner semicolons do not split the statement.
    assert_eq!(
        check::split_statements(
            "CREATE TRIGGER g AFTER INSERT ON t BEGIN INSERT INTO a VALUES (1); INSERT INTO b VALUES (2); END; SELECT 1;"
        )
        .len(),
        2
    );
}

/// The finding behind the rule: a transient failure of an `ADD COLUMN` used to be ignored like
/// the duplicate-column answer, so the pass recorded its stamp without the column and never ran
/// again (`recipient_keys.proof` since `0012` stopped creating it). Every `ADD COLUMN` of the
/// pass, in turn, fails with a non-duplicate error on an empty database: where the column is then
/// missing, the stamp stays unwritten and the next pass adds the column and writes it; where an
/// earlier `CREATE` of the same pass already made it (`events.d_tag`, for example), the probe
/// finds it and the pass completes.
#[test]
fn a_non_duplicate_add_column_failure_leaves_the_stamp_unwritten_until_a_pass_adds_it() {
    let flags = all_on();
    let reference = fresh();
    ensure(&reference, flags);
    let complete = check::schema(&reference);

    let alters = add_column_statements(flags);
    assert!(alters.contains(&crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL));
    let mut missing_after_failure = Vec::new();
    for alter in alters {
        let db = fresh();
        let completed = gate(&db, flags, Some(alter));
        let probe = super::column_probe_sql(alter).unwrap();
        let present = db.prepare(&probe).is_ok();
        let table_absent = alter == EVENT_TAGS_TIME_COLUMN_SQL && !present;
        assert_eq!(
            completed,
            present || table_absent,
            "{alter}: the pass completes exactly when the column is there (or its table is tolerated absent)"
        );
        if completed {
            assert!(stamp(&db).is_some(), "{alter}: stamped");
            continue;
        }
        missing_after_failure.push(alter);
        assert_eq!(stamp(&db), None, "{alter}: no stamp without the column");
        assert!(gate(&db, flags, None), "{alter}: the next pass completes");
        assert!(stamp(&db).is_some(), "{alter}: and records its stamp");
        let d = check::diff(
            "one clean pass",
            &complete,
            "failed then clean",
            &check::schema(&db),
        );
        assert!(
            d.is_empty(),
            "{alter}: the retry ends on the complete schema: {d:#?}"
        );
        // And stays idempotent: the duplicate-column answers do not fail a later pass.
        assert!(gate(&db, flags, None), "{alter}: a third pass completes");
    }
    assert!(
        missing_after_failure.contains(&crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL),
        "the column the finding was about is among those a failure leaves missing"
    );
}

/// An `ALTER` error whose wording is not `duplicate column name` (here [`INJECTED`], a
/// transient D1 answer; on real D1 the duplicate wording itself is unverified) on a database that
/// already has the column: the probe that follows finds the column, so the pass completes and its
/// stamp is written. Before, only the duplicate wording proved presence, so a wording mismatch
/// would have rerun the whole pass forever.
#[test]
fn an_alter_error_of_unknown_wording_passes_when_the_probe_finds_the_column() {
    let flags = all_on();
    for alter in add_column_statements(flags) {
        let db = fresh();
        assert!(gate(&db, flags, None));
        db.execute("DELETE FROM settings WHERE key = 'schema_fingerprint'", [])
            .unwrap();
        assert!(
            gate(&db, flags, Some(alter)),
            "{alter}: the column is there, whatever the error said"
        );
        assert!(stamp(&db).is_some(), "{alter}: and the stamp is written");
    }
}

/// The same unknown wording where the column is missing: the probe finds nothing, so the pass
/// fails and writes no stamp; a probe that itself fails counts as missing (fail closed).
#[test]
fn an_alter_error_of_unknown_wording_fails_when_the_probe_finds_no_column() {
    let flags = all_on();
    let db = fresh();
    let proof = crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL;
    assert!(!gate(&db, flags, Some(proof)));
    assert_eq!(stamp(&db), None);
    assert!(db
        .prepare("SELECT proof FROM recipient_keys LIMIT 0")
        .is_err());

    use super::AddColumnOutcome::*;
    let unknown = "D1_ERROR: Network connection lost.";
    let no_table = "D1_ERROR: no such table: event_tags: SQLITE_ERROR";
    assert_eq!(super::confirm_column(Ok(()), false), PresentByProbe);
    assert_eq!(super::confirm_column(Err(unknown), false), Failed);
    assert_eq!(super::confirm_column(Err(unknown), true), Failed);
    assert_eq!(
        super::confirm_column(Err("D1_ERROR: no such column: proof: SQLITE_ERROR"), false),
        Failed
    );
    assert_eq!(super::confirm_column(Err(no_table), true), TableAbsent);
    assert_eq!(super::confirm_column(Err(no_table), false), Failed);
}

/// Every `ADD COLUMN` the pass issues for `flags`.
fn add_column_statements(flags: SchemaFlags) -> Vec<&'static str> {
    replay(flags, false)
        .into_iter()
        .filter(|(r, _)| matches!(r, Role::AddColumn | Role::AddColumnTableMayBeAbsent))
        .map(|(_, s)| s)
        .collect()
}

/// Every `ADD COLUMN` the pass issues has a probe the worker derives from it, naming the same
/// table and column.
#[test]
fn every_add_column_has_a_probe() {
    for alter in add_column_statements(all_on()) {
        let probe = super::column_probe_sql(alter).unwrap_or_else(|| panic!("no probe: {alter}"));
        let words: Vec<&str> = alter.split_whitespace().collect();
        assert_eq!(
            probe,
            format!("SELECT {} FROM {} LIMIT 0", words[5], words[2]),
            "{alter}"
        );
    }
    assert_eq!(super::column_probe_sql("CREATE TABLE t (a)"), None);
    assert_eq!(super::column_probe_sql("ALTER TABLE t ADD COLUMN"), None);
    assert_eq!(
        super::column_probe_sql("ALTER TABLE t; DROP TABLE x ADD COLUMN c"),
        None
    );
}

/// A pass that keeps failing (here the `recipient_keys.proof` `ALTER` answers a non-duplicate
/// error and the column is absent, on every attempt) is retried at most
/// [`super::SCHEMA_PASS_MAX_ATTEMPTS`] times in one isolate, each after a growing wait, however
/// many requests arrive: one request every 100 ms for an hour here. Before, every request reran
/// the whole pass.
#[test]
fn a_persistent_failure_is_retried_a_bounded_number_of_times_with_backoff() {
    let flags = all_on();
    let db = fresh();
    let proof = crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL;
    let mut state = super::SchemaGateState::new();
    let mut passes: Vec<f64> = Vec::new();
    let mut now = 0.0;
    while now < 3_600_000.0 {
        if state.due(now) {
            passes.push(now);
            let ok = gate(&db, flags, Some(proof));
            state.record(ok, now);
        }
        now += 100.0;
    }
    assert_eq!(
        passes.len() as u32,
        super::SCHEMA_PASS_MAX_ATTEMPTS,
        "passes at {passes:?}"
    );
    for (k, pair) in passes.windows(2).enumerate() {
        let waited = pair[1] - pair[0];
        assert!(
            waited >= super::schema_retry_delay_ms(k as u32 + 1),
            "attempt {} came {waited} ms after the one before",
            k + 2
        );
    }
    assert!(!state.is_ready());
    assert_eq!(stamp(&db), None);
}

/// A transient failure is retried after the wait, and the retry that succeeds latches the gate:
/// no pass after it.
#[test]
fn a_transient_failure_is_retried_after_the_wait_and_then_latches() {
    let flags = all_on();
    let db = fresh();
    let proof = crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL;
    let mut state = super::SchemaGateState::new();
    assert!(state.due(0.0));
    state.record(gate(&db, flags, Some(proof)), 0.0);
    assert!(!state.due(1.0), "not on the next request");
    let wait = super::schema_retry_delay_ms(1);
    assert!(!state.due(wait - 1.0));
    assert!(state.due(wait));
    state.record(gate(&db, flags, None), wait);
    assert!(state.is_ready() && stamp(&db).is_some());
    assert!(
        !state.due(wait * 100.0),
        "a ready isolate never runs it again"
    );
}

/// The classifier: `duplicate column name` means present without a probe; a missing table is
/// tolerated only where the caller says so; everything else is unconfirmed until the probe
/// answers, and fails the pass if it is never confirmed.
#[test]
fn add_column_outcomes_are_classified_by_the_error() {
    use super::AddColumnOutcome::*;
    let dup = "D1_ERROR: duplicate column name: proof: SQLITE_ERROR";
    let absent = "D1_ERROR: no such table: event_tags: SQLITE_ERROR";
    assert_eq!(add_column_outcome(Ok(()), false), Added);
    assert_eq!(add_column_outcome(Err(dup), false), AlreadyPresent);
    assert_eq!(add_column_outcome(Err(dup), true), AlreadyPresent);
    assert_eq!(add_column_outcome(Err(absent), true), TableAbsent);
    assert_eq!(add_column_outcome(Err(absent), false), Unconfirmed);
    assert_eq!(add_column_outcome(Err(INJECTED), false), Unconfirmed);
    assert_eq!(add_column_outcome(Err(INJECTED), true), Unconfirmed);
    assert_eq!(add_column_outcome(Err(""), false), Unconfirmed);
    assert!(Failed.fails_pass() && Unconfirmed.fails_pass());
    assert!(
        !AlreadyPresent.fails_pass()
            && !PresentByProbe.fails_pass()
            && !Added.fails_pass()
            && !TableAbsent.fails_pass()
    );
}

/// Every `ADD COLUMN` constant `ensure_schema` issues goes through `add_columns`, which applies
/// the classifier; none is run with its error discarded.
#[test]
fn ensure_schema_runs_every_add_column_through_the_classifier() {
    let src = include_str!("lib.rs");
    let start = src.find("async fn ensure_schema(").expect("ensure_schema");
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("end of ensure_schema")];
    for name in [
        "ENSURE_EVENTS_ALTER_STMTS",
        "PUSH_ALTER_SQL",
        "RECIPIENT_KEYS_ADD_PROOF_SQL",
        "ENSURE_ALTER_STMTS",
        "AGENT_PANEL_ADDRESS_ALTER_SQL",
        "EVENT_TAGS_TIME_COLUMN_SQL",
    ] {
        let mut seen = false;
        for (at, _) in body.match_indices(name) {
            let before = &body[at.saturating_sub(160)..at];
            assert!(
                before.contains("add_columns("),
                "{name} is issued outside add_columns"
            );
            seen = true;
        }
        assert!(seen, "{name} is issued by ensure_schema");
    }
    assert!(
        !body.contains("ALTER TABLE"),
        "no inline ALTER in ensure_schema"
    );
}

/// One log line per failed attempt: it names the attempt, what happens next and the failing
/// statement in full, and counts the rest. The gate logs exactly this line.
#[test]
fn a_failed_attempt_logs_one_line_naming_the_statement() {
    let proof = format!(
        "{}: D1_ERROR: overloaded",
        crate::recipient_keys::RECIPIENT_KEYS_ADD_PROOF_SQL
    );
    let line = super::schema_failure_line(
        std::slice::from_ref(&proof),
        1,
        Some(super::schema_retry_delay_ms(1)),
    );
    assert!(!line.contains('\n'), "{line}");
    assert!(line.contains("attempt 1 of 5"), "{line}");
    assert!(
        line.contains("next attempt in this isolate in 30 s"),
        "{line}"
    );
    assert!(line.ends_with(&format!("failed: {proof}")), "{line}");

    let last =
        super::schema_failure_line(&[proof.clone(), "events create failed: x".into()], 5, None);
    assert!(
        last.contains("no further attempt in this isolate"),
        "{last}"
    );
    assert!(
        last.contains("(and 1 more: events create failed: x)"),
        "{last}"
    );

    let src = include_str!("lib.rs");
    let gate = &src[src.find("async fn schema_gate(").unwrap()..];
    let gate = &gate[..gate.find("\n}\n").unwrap()];
    assert_eq!(
        gate.matches("console_error!").count(),
        1,
        "the stamp write; the failure line is logged where the pass is recorded"
    );
    let fetch = &src[src.find("async fn fetch(").unwrap()..];
    let fetch = &fetch[..fetch.find("\n}\n").unwrap()];
    assert_eq!(
        fetch
            .matches("schema_failure_line(&f.failed, f.attempt, f.wait_ms)")
            .count(),
        1,
        "the one failure line per failed attempt"
    );
    let ensure = &src[src.find("async fn ensure_schema(").unwrap()..];
    let ensure = &ensure[..ensure.find("\n}\n").unwrap()];
    assert!(
        !ensure.contains("ok = false"),
        "every counted failure is collected, not logged alone"
    );

    assert_eq!(
        (1..=6)
            .map(super::schema_retry_delay_ms)
            .collect::<Vec<_>>(),
        [30_000.0, 60_000.0, 120_000.0, 240_000.0, 480_000.0, 600_000.0]
    );
}

/// A pass that stays pending for `polls` polls, counting how many passes started, then answers
/// `failed` (empty: success).
struct SlowPass {
    polls: u32,
    failed: Vec<String>,
}

impl std::future::Future for SlowPass {
    type Output = Vec<String>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Vec<String>> {
        if self.polls == 0 {
            return std::task::Poll::Ready(std::mem::take(&mut self.failed));
        }
        self.polls -= 1;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// Poll every request's future in turn, as one isolate interleaves requests at their awaits,
/// until all have finished.
fn interleave<F: std::future::Future>(mut futures: Vec<std::pin::Pin<Box<F>>>) -> Vec<F::Output> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut out: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    while out.iter().any(Option::is_none) {
        for (i, f) in futures.iter_mut().enumerate() {
            if out[i].is_none() {
                if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                    out[i] = Some(v);
                }
            }
        }
    }
    out.into_iter().map(Option::unwrap).collect()
}

/// Requests an isolate takes while a pass is awaiting must not start passes of their own: they
/// skip the gate and are served with the schema the database has. Before, every request that
/// arrived during a slow failing pass started another, so the five-attempt cap and the backoff
/// did not hold under concurrency.
#[test]
fn requests_during_a_slow_pass_do_not_start_another() {
    thread_local! {
        static GATE: std::cell::Cell<super::SchemaGateState> =
            const { std::cell::Cell::new(super::SchemaGateState::new()) };
    }
    let started = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let request = |now: f64| {
        let started = started.clone();
        Box::pin(super::run_schema_gate_if_due(&GATE, now, move || {
            started.set(started.get() + 1);
            SlowPass {
                polls: 50,
                failed: vec!["ALTER TABLE x ADD COLUMN y".into()],
            }
        }))
    };
    // Twenty requests arrive within the first second of a failing pass.
    let outcomes = interleave((0..20).map(|i| request(f64::from(i) * 50.0)).collect());
    assert_eq!(started.get(), 1, "one pass for the twenty requests");
    assert_eq!(outcomes.iter().filter(|o| o.is_some()).count(), 1);
    assert_eq!(GATE.with(|c| c.get().failures()), 1);

    // After the wait, the next due request runs the second attempt, and its concurrent
    // neighbours again skip.
    let wait = super::schema_retry_delay_ms(1);
    let outcomes = interleave((0..10).map(|i| request(wait + f64::from(i))).collect());
    assert_eq!(started.get(), 2);
    assert_eq!(outcomes.iter().filter(|o| o.is_some()).count(), 1);
    assert_eq!(GATE.with(|c| c.get().failures()), 2);
}

/// A successful slow pass latches the gate for the requests that waited beside it.
#[test]
fn a_slow_successful_pass_latches_for_its_concurrent_neighbours() {
    thread_local! {
        static GATE: std::cell::Cell<super::SchemaGateState> =
            const { std::cell::Cell::new(super::SchemaGateState::new()) };
    }
    let started = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let request = |now: f64| {
        let started = started.clone();
        Box::pin(super::run_schema_gate_if_due(&GATE, now, move || {
            started.set(started.get() + 1);
            SlowPass {
                polls: 10,
                failed: Vec::new(),
            }
        }))
    };
    let outcomes = interleave((0..8).map(|i| request(f64::from(i))).collect());
    assert!(outcomes.iter().all(Option::is_none));
    assert_eq!(started.get(), 1);
    assert!(GATE.with(|c| c.get().is_ready()));
    let later = interleave(vec![request(1e9)]);
    assert!(later[0].is_none());
    assert_eq!(started.get(), 1, "a ready isolate never runs it again");
}

/// A request dropped while its pass is awaiting gives the claim back without counting an
/// attempt, so the next request runs the pass instead of the isolate never trying again.
#[test]
fn a_request_dropped_mid_pass_releases_the_claim() {
    thread_local! {
        static GATE: std::cell::Cell<super::SchemaGateState> =
            const { std::cell::Cell::new(super::SchemaGateState::new()) };
    }
    let started = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let request = |now: f64| {
        let started = started.clone();
        Box::pin(super::run_schema_gate_if_due(&GATE, now, move || {
            started.set(started.get() + 1);
            SlowPass {
                polls: 5,
                failed: Vec::new(),
            }
        }))
    };
    let mut first = request(0.0);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(first.as_mut(), &mut cx).is_pending());
    assert!(!GATE.with(|c| c.get().due(1.0)), "in flight");
    drop(first);
    assert_eq!(GATE.with(|c| c.get().failures()), 0);
    assert!(GATE.with(|c| c.get().due(2.0)), "claim released");
    let out = interleave(vec![request(3.0)]);
    assert!(out[0].is_none());
    assert_eq!(started.get(), 2);
    assert!(GATE.with(|c| c.get().is_ready()));
}

// ---------------------------------------------------------------------------
// Requests that need a table or column after the pass has given up
// ---------------------------------------------------------------------------

use crate::relay_do::projection_schema::{self as ps, ProjectionTable};

/// A database a pass left without `skip`'s effect: every other statement runs, and a failure
/// that follows from the skipped one (an index on a table never created) is passed over, as
/// `ensure_schema` collects failures and carries on.
fn without(skip: &str) -> Connection {
    let db = fresh();
    // `event_tags` comes from file `0004`, never from the pass, and the pass's trigger writes
    // it; every live database has it. Nothing else from the numbered files is applied, so a
    // column only the pass adds is really absent when its statement is skipped.
    db.execute_batch(
        "CREATE TABLE event_tags (event_id TEXT NOT NULL, name TEXT NOT NULL, \
         value TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0)",
    )
    .unwrap();
    for (_, sql) in replay(all_on(), false) {
        if sql != skip {
            let _ = db.execute_batch(sql);
        }
    }
    db
}

/// A database the pass left without the one `ADD COLUMN` that `alter` names. `None` when that
/// column exists anyway (a numbered file or the table's `CREATE` already has it).
fn missing(alter: &str) -> Option<Connection> {
    assert!(add_column_statements(all_on()).contains(&alter));
    let db = without(alter);
    let probe = super::column_probe_sql(alter).expect("every ADD COLUMN has a probe");
    let absent = db.prepare(&probe).is_err();
    absent.then_some(db)
}

fn alter_for(table: &str, column: &str) -> &'static str {
    add_column_statements(all_on())
        .into_iter()
        .find(|s| {
            let s = squeeze(s);
            s.contains(&format!("ALTER TABLE {table} ADD COLUMN {column} "))
                || s.ends_with(&format!("ALTER TABLE {table} ADD COLUMN {column}"))
        })
        .expect("the pass adds this column")
}

fn probe_ok(db: &Connection, t: &ProjectionTable) -> bool {
    db.prepare(&ps::probe_sql(t)).is_ok()
}

/// What the EVENT handler does before storage: the reason it refuses `kind` with, if any.
fn refusal(db: &Connection, kind: u64) -> Option<String> {
    ps::projection_tables(kind)
        .iter()
        .find(|t| !probe_ok(db, t))
        .map(|t| ps::schema_incomplete(t.table))
}

/// Every statement a governance projection or gate runs, by name.
fn governance_statements() -> Vec<(&'static str, &'static str)> {
    use crate::relay_do::receipts as r;
    vec![
        ("CASE_UPSERT_SQL", crate::relay_do::CASE_UPSERT_SQL),
        (
            "CASE_HOLDER_SQL",
            crate::relay_do::case_holding::CASE_HOLDER_SQL,
        ),
        (
            "CASE_REQUEST_SQL",
            crate::relay_do::decision_binding::CASE_REQUEST_SQL,
        ),
        ("PROJECTION_DECISION_SQL", r::PROJECTION_DECISION_SQL),
        ("PROJECTION_CASE_SQL", r::PROJECTION_CASE_SQL),
        ("PROJECTION_RECEIPT_SQL", r::PROJECTION_RECEIPT_SQL),
        ("SUPERSESSION_DECISION_SQL", r::SUPERSESSION_DECISION_SQL),
        ("SUPERSESSION_MARK_SQL", r::SUPERSESSION_MARK_SQL),
        ("SUPERSESSION_CASE_SQL", r::SUPERSESSION_CASE_SQL),
        ("APPEAL_REOPEN_SQL", r::APPEAL_REOPEN_SQL),
    ]
}

/// The probe lists exactly the columns the pass gives each table, so a column added later
/// without updating the probe fails here.
#[test]
fn projection_probes_name_every_column_the_pass_creates() {
    let db = fresh();
    ensure(&db, all_on());
    for t in ps::ALL {
        let mut st = db
            .prepare(&format!(
                "SELECT name FROM pragma_table_info('{}')",
                t.table
            ))
            .unwrap();
        let mut have: Vec<String> = st
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        // A table probed with two column sets (by kind and namespace mode)
        // is listed once per set; the fullest set names every column.
        let fullest = ps::ALL
            .iter()
            .filter(|o| o.table == t.table)
            .map(|o| o.columns.len())
            .max()
            .unwrap();
        let mut want: Vec<String> = t.columns.iter().map(|c| c.to_string()).collect();
        have.sort();
        want.sort();
        if t.columns.len() == fullest {
            assert_eq!(have, want, "{}", t.table);
        } else {
            assert!(want.iter().all(|c| have.contains(c)), "{}", t.table);
        }
        assert!(probe_ok(&db, t), "{}", t.table);
    }
    for kind in [0, 1, 5, 7, 40, 1984, 30910, 31402, 31403] {
        assert_eq!(refusal(&db, kind), None, "kind {kind} on a complete schema");
    }
}

/// The review's case. With `broker_cases.stale_after` missing, the case upsert cannot run, but
/// the event insert can: before, a 31402 was stored and acknowledged with no case (a partial
/// write). Now the probe refuses governance kinds before storage, naming the table, and leaves
/// every other kind alone.
#[test]
fn a_database_missing_stale_after_refuses_governance_events_before_storage() {
    let db = missing(alter_for("broker_cases", "stale_after")).expect("stale_after is absent");
    // The partial write the handler could make: the event row lands...
    if let Err(e) = db.prepare(crate::relay_do::ADDRESSABLE_INSERT_SQL) {
        panic!("the event insert prepares: {e}");
    }
    // ...and its projection cannot.
    assert!(db.prepare(crate::relay_do::CASE_UPSERT_SQL).is_err());
    let reason = "error: relay schema incomplete (broker_cases); retry later".to_string();
    assert_eq!(refusal(&db, 31402), Some(reason.clone()));
    assert_eq!(refusal(&db, 31403), Some(reason));
    for kind in [0, 1, 5, 40, 1984, 30910] {
        assert_eq!(
            refusal(&db, kind),
            None,
            "kind {kind} does not need broker_cases"
        );
    }
}

/// Every column the pass adds, taken away in turn: whenever a governance projection or gate
/// statement cannot be prepared, the governance probe refuses before storage (so no stored
/// event can be left without its projection), and the probe never refuses when nothing it
/// guards is affected.
#[test]
fn every_missing_column_that_breaks_a_projection_is_refused_before_storage() {
    let mut exercised = 0;
    for alter in add_column_statements(all_on()) {
        let Some(db) = missing(alter) else {
            continue;
        };
        exercised += 1;
        let broken: Vec<&str> = governance_statements()
            .into_iter()
            .filter(|(_, sql)| db.prepare(sql).is_err())
            .map(|(name, _)| name)
            .collect();
        // A 31403 needs every column a 31402 needs under `warn`, and more
        // (`signed_event`), so whatever refuses a 31402 refuses a 31403.
        let refused = refusal(&db, 31403).is_some();
        if refusal(&db, 31402).is_some() {
            assert!(refused, "{}", squeeze(alter));
        }
        if !broken.is_empty() {
            assert!(
                refused,
                "{broken:?} broken by {} yet not refused",
                squeeze(alter)
            );
        }
        let guarded = ps::ALL
            .iter()
            .any(|t| squeeze(alter).contains(&format!("ALTER TABLE {} ", t.table)));
        assert_eq!(
            ps::ALL.iter().any(|t| !probe_ok(&db, t)),
            guarded,
            "{}",
            squeeze(alter)
        );
    }
    assert!(
        exercised >= 10,
        "only {exercised} columns could be taken away"
    );
}

/// A whole table missing (its `CREATE` failed): the kind that projects into it is refused, and
/// only that kind.
#[test]
fn a_missing_projection_table_refuses_only_its_kinds() {
    for (create, kinds, others) in [
        (
            "CREATE TABLE IF NOT EXISTS reports",
            vec![1984u64],
            vec![0u64, 1, 31402],
        ),
        (
            "CREATE TABLE IF NOT EXISTS moderation_actions",
            vec![30910, 30911, 30915, 30916],
            vec![1, 1984],
        ),
        ("CREATE TABLE IF NOT EXISTS profiles", vec![0], vec![1, 40]),
        (
            "CREATE TABLE IF NOT EXISTS governance_receipts",
            vec![31402, 31403],
            vec![0, 1, 1984],
        ),
    ] {
        let stmt = replay(all_on(), false)
            .into_iter()
            .map(|(_, s)| s)
            .find(|s| s.trim_start().starts_with(create))
            .unwrap_or_else(|| panic!("the pass runs {create}"));
        let db = without(stmt);
        for k in kinds {
            assert!(refusal(&db, k).is_some(), "{create}: kind {k}");
        }
        for k in others {
            assert_eq!(refusal(&db, k), None, "{create}: kind {k}");
        }
    }
}

/// The flag-gated tables (`push_subscriptions`, `push_prefs`, `recipient_keys`,
/// `zone_epoch_keys`) back no projection of a stored event: with every flag off, or with a
/// flag on and its table missing, no kind is refused. Push fan-out reads them after the `OK`
/// and is notification, not projection (see the runbook).
#[test]
fn a_missing_flag_gated_table_refuses_no_event() {
    let off = SchemaFlags {
        push: false,
        recipient_keys: false,
        zone_groups: false,
    };
    let db = fresh();
    ensure(&db, off);
    for t in [
        "push_subscriptions",
        "push_prefs",
        "recipient_keys",
        "zone_epoch_keys",
    ] {
        assert!(
            db.prepare(&format!("SELECT 1 FROM {t}")).is_err(),
            "{t} is flag-gated"
        );
        assert!(ps::ALL.iter().all(|p| p.table != t));
    }
    for kind in [0, 1, 4, 7, 40, 42, 1059, 1984, 30910, 31402, 31403] {
        assert_eq!(refusal(&db, kind), None, "kind {kind} with every flag off");
    }

    let push = replay(all_on(), false)
        .into_iter()
        .map(|(_, s)| s)
        .find(|s| {
            s.trim_start()
                .starts_with("CREATE TABLE IF NOT EXISTS push_subscriptions")
        })
        .expect("the pass creates push_subscriptions with PUSH_ENABLED");
    let db = without(push);
    for kind in [1, 42, 1059, 31402, 31403] {
        assert_eq!(
            refusal(&db, kind),
            None,
            "kind {kind} with push_subscriptions missing"
        );
    }
}

/// Under `GOVERNANCE_CASE_NAMESPACE=warn` (the default) the pre-storage probe must not
/// refuse every 31402 and 31403 merely because one of the two newest columns failed to be added.
/// `case_prefix` is read only by the namespace gate, which under `warn` only logs; `signed_event`
/// is written only by the 31403 projections.
#[test]
fn under_warn_a_missing_new_column_refuses_only_the_kinds_that_need_it() {
    // A complete schema, then the one column taken away (the pass failed to add it).
    let without_column = |table: &str, column: &str| {
        let db = fresh();
        ensure(&db, all_on());
        // The pass's tag writers name `event_tags`, which only a migration file
        // creates; SQLite re-checks every trigger on DROP COLUMN, so drop them first
        // (they are on `events`, which no probe reads).
        for trigger in ["trg_event_tags_ai_v3", "trg_event_tags_probe_blind"] {
            db.execute_batch(&format!("DROP TRIGGER IF EXISTS {trigger}"))
                .unwrap();
        }
        db.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))
            .unwrap();
        db
    };
    let db = without_column("agent_registry", "case_prefix");
    assert_eq!(
        refusal(&db, 31402),
        None,
        "case_prefix missing refused a 31402 under warn"
    );
    assert_eq!(
        refusal(&db, 31403),
        None,
        "case_prefix missing refused a 31403 under warn"
    );
    let db = without_column("broker_decisions", "signed_event");
    assert_eq!(
        refusal(&db, 31402),
        None,
        "signed_event missing refused a 31402"
    );
    assert_eq!(
        refusal(&db, 31403),
        Some("error: relay schema incomplete (broker_decisions); retry later".to_string()),
        "a 31403's projection writes signed_event"
    );
    // Under `enforce` the namespace gate refuses on `case_prefix`, so a 31402 needs it there.
    let db = without_column("agent_registry", "case_prefix");
    let enforced = |kind| {
        ps::projection_tables_for(kind, true)
            .iter()
            .find(|t| !probe_ok(&db, t))
            .map(|t| ps::schema_incomplete(t.table))
    };
    assert_eq!(
        enforced(31402),
        Some("error: relay schema incomplete (agent_registry); retry later".to_string())
    );
    assert_eq!(enforced(31403), None);
}
