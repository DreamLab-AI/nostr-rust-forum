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
    flag_gated_schema, pubkey_aliases_need_upgrade, SchemaFlags, BROKER_CASES_CREATE_SQL,
    BROKER_DECISIONS_CREATE_SQL, CHANNEL_CREATORS_CREATE_SQL, DELETED_ADDRESSES_CREATE_SQL,
    DELETED_EVENTS_CREATE_SQL, ENSURE_ALTER_STMTS, ENSURE_CREATE_STMTS, ENSURE_EVENTS_ALTER_STMTS,
    ENSURE_INDEX_STMTS, EVENTS_CREATE_SQL, EVENT_TAGS_TIME_COLUMN_SQL,
    GOVERNANCE_RECEIPTS_CREATE_SQL, PAGING_INDEX_STMTS, PROBE_BLIND_STMTS,
    PUBKEY_ALIASES_UPGRADE_STMTS,
};
use crate::relay_do::{
    AGENT_PANEL_ADDRESS_ALTER_SQL, KANBAN_MOVE_APPROVALS_CREATE_SQL,
    KANBAN_MOVE_APPROVALS_INDEX_SQL,
};
use nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL;

#[path = "../../../tests/support/migration_check.rs"]
mod check;
use check::Migration;

/// How `ensure_schema` treats the outcome of a statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    /// A failure is logged and the pass is retried (`ok = false`).
    Create,
    /// An `ADD COLUMN`: the duplicate-column error is the expected outcome on a second run.
    AddColumn,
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
    v.push((Role::Ignored, EVENT_TAGS_TIME_COLUMN_SQL));
    v.extend(PROBE_BLIND_STMTS.iter().map(|s| (Role::Ignored, *s)));
    v.extend(PAGING_INDEX_STMTS.iter().map(|s| (Role::Ignored, *s)));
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
    let needs_upgrade = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pubkey_aliases'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
        .is_some_and(|sql| pubkey_aliases_need_upgrade(&sql));
    let mut skipped = Vec::new();
    for (role, sql) in replay(flags, needs_upgrade) {
        match (db.execute_batch(sql), role) {
            (Ok(()), _) => {}
            (Err(e), Role::AddColumn) if check::is_duplicate_column(&e) => {}
            (Err(e), Role::Ignored) => skipped.push(format!("{e}: {}", squeeze(sql))),
            (Err(e), _) => panic!("ensure_schema statement failed ({role:?}): {e}\n{sql}"),
        }
    }
    skipped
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
