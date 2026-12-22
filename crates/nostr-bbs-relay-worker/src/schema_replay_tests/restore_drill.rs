//! The restore drill ADR-2027 asks for, against SQLite: export, import into an
//! empty database, compare every table, `event_tags` first of all.
//!
//! [`export`] writes a dump in the statement order the disaster-recovery runbook
//! records for `wrangler d1 export` (tables and rows first, indexes and triggers
//! last). That order is what decides whether a restore is sound, so the control
//! imports the same rows where the triggers already exist and shows them doubled.
//! This does not replace a rehearsal against D1 itself; the runbook records one.

use std::collections::BTreeMap;

use rusqlite::Connection;

use super::{all_on, deployed, ensure, fresh};

fn add_event(db: &Connection, n: usize, kind: u64, tags: &str) {
    db.execute(
        "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?3)",
        rusqlite::params![
            format!("{n:064x}"),
            "a1".repeat(32),
            1_700_000_000 + n as i64,
            kind as i64,
            tags,
            "it's a \"quoted\" line\nand a second; with a semicolon",
            "00".repeat(64)
        ],
    )
    .unwrap();
}

/// Wraps, threaded posts, a deleted event and rows in other tables.
fn seed(db: &Connection) {
    let member = "b2".repeat(32);
    for n in 0..40 {
        add_event(db, n, 1059, &format!(r#"[["p","{member}"]]"#));
    }
    for n in 40..60 {
        add_event(
            db,
            n,
            42,
            r#"[["e","cc","","root"],["t","news"],["zk","members","1","dd"],["bare"]]"#,
        );
    }
    add_event(db, 60, 1, "[]");
    // Deleted through the trigger, so the export must not bring its tags back.
    db.execute("DELETE FROM events WHERE id = ?1", [format!("{:064x}", 3)])
        .unwrap();
    db.execute(
        "INSERT INTO whitelist (pubkey, cohorts, added_at) VALUES (?1, '[\"members\"]', 1)",
        [&member],
    )
    .unwrap();
    db.execute(
        "INSERT INTO recipient_keys (key, owner_pubkey, zone, role, created_at, revoked) \
         VALUES (?1, ?2, NULL, 'inbox', 1, 0)",
        ["e5".repeat(32), member],
    )
    .unwrap();
}

fn objects(db: &Connection, tables: bool) -> Vec<(String, String)> {
    let cmp = if tables { "=" } else { "<>" };
    let mut st = db
        .prepare(&format!(
            "SELECT name, sql FROM sqlite_master WHERE type {cmp} 'table' \
             AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ))
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The `INSERT` statements for every row of every table.
fn export_rows(db: &Connection) -> String {
    let mut out = String::new();
    for (table, _) in objects(db, true) {
        let columns: Vec<String> = db
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let quoted: Vec<String> = columns.iter().map(|c| format!("quote(\"{c}\")")).collect();
        let names: Vec<String> = columns.iter().map(|c| format!("\"{c}\"")).collect();
        let mut st = db
            .prepare(&format!(
                "SELECT {} FROM \"{table}\" ORDER BY rowid",
                quoted.join(" || ',' || ")
            ))
            .unwrap();
        for row in st.query_map([], |r| r.get::<_, String>(0)).unwrap() {
            out.push_str(&format!(
                "INSERT INTO \"{table}\" ({}) VALUES ({});\n",
                names.join(","),
                row.unwrap()
            ));
        }
    }
    out
}

/// A whole dump: tables, rows, then indexes and triggers.
fn export(db: &Connection) -> String {
    let ddl = |tables| -> String {
        objects(db, tables)
            .into_iter()
            .map(|(_, sql)| format!("{sql};\n"))
            .collect()
    };
    format!("{}{}{}", ddl(true), export_rows(db), ddl(false))
}

fn counts(db: &Connection) -> BTreeMap<String, i64> {
    objects(db, true)
        .into_iter()
        .map(|(t, _)| {
            let n = db
                .query_row(&format!("SELECT count(*) FROM \"{t}\""), [], |r| r.get(0))
                .unwrap();
            (t, n)
        })
        .collect()
}

fn tag_rows(db: &Connection) -> Vec<(String, String, String)> {
    let mut st = db
        .prepare("SELECT event_id, name, value FROM event_tags ORDER BY 1, 2, 3")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_restore_into_an_empty_database_keeps_every_count_and_tag_row() {
    let source = deployed();
    seed(&source);
    let before = counts(&source);
    // 39 wraps with one tag each and 20 posts with four; the deleted wrap has none.
    assert_eq!(before["events"], 60);
    assert_eq!(before["event_tags"], 39 + 20 * 4);

    let restored = fresh();
    restored.execute_batch(&export(&source)).expect("import");

    assert_eq!(
        counts(&restored)["event_tags"],
        before["event_tags"],
        "event_tags before and after the restore"
    );
    assert_eq!(counts(&restored), before, "every table");
    assert_eq!(tag_rows(&restored), tag_rows(&source));
    assert_eq!(
        objects(&restored, false),
        objects(&source, false),
        "indexes and triggers"
    );

    // The worker boots on the restored database: nothing is rewritten, and the
    // next event is tagged once.
    ensure(&restored, all_on());
    assert_eq!(counts(&restored), before, "after a boot");
    add_event(&restored, 100, 1059, r#"[["p","aa"]]"#);
    assert_eq!(counts(&restored)["event_tags"], before["event_tags"] + 1);
}

/// The control: the count comparison is what catches a restore into a database
/// whose tag trigger already exists.
#[test]
fn importing_where_the_trigger_already_exists_doubles_event_tags() {
    let source = deployed();
    seed(&source);
    let target = deployed();
    // A booted target has its own bookkeeping rows; the dump brings them.
    for (table, n) in counts(&target) {
        if n > 0 {
            target
                .execute(&format!("DELETE FROM \"{table}\""), [])
                .unwrap();
        }
    }
    target.execute_batch(&export_rows(&source)).expect("import");
    assert_eq!(counts(&target)["events"], counts(&source)["events"]);
    assert_eq!(
        counts(&target)["event_tags"],
        2 * counts(&source)["event_tags"]
    );
}

/// The query the runbook uses to list the epochs a zone already has.
#[test]
fn the_epoch_query_lists_each_zone_key_that_stored_events_name() {
    const SEEN: &str = include_str!("../../../../scripts/sql/zone-epoch-keys-seen.sql");
    let db = deployed();
    seed(&db);
    add_event(
        &db,
        200,
        42,
        r#"[["zk","members","2","EE"],["zk","family","1","ff"]]"#,
    );
    add_event(&db, 201, 42, r#"[["zk","members","1","junk"]]"#);
    let mut st = db.prepare(SEEN).unwrap();
    let rows: Vec<(String, i64, String, i64, i64)> = st
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows,
        [
            ("family".into(), 1, "ff".into(), 1, 1),
            ("members".into(), 1, "dd".into(), 20, 1),
            ("members".into(), 1, "junk".into(), 1, 1),
            ("members".into(), 2, "ee".into(), 1, 1),
        ]
    );
}
