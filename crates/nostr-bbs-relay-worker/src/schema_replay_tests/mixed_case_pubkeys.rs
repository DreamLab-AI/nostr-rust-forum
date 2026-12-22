//! What a pubkey stored in mixed case does to the relay's lookups, and the
//! operator's fold of such rows (`scripts/sql/`, ADR-2014 D5 step 3).
//!
//! The fold is not a migration: the last test holds that no worker source and no
//! `migrations/` file carries it.

use rusqlite::{Connection, OptionalExtension};

use super::deployed;
use crate::relay_do::WHITELIST_LOOKUP_SQL;

const PREVIEW: &str = include_str!("../../../../scripts/sql/mixed-case-pubkeys-preview.sql");
const FOLD: &str = include_str!("../../../../scripts/sql/normalise-mixed-case-pubkeys-relay.sql");

const COUNTS: &str = include_str!("../../../../scripts/sql/mixed-case-pubkeys-counts-relay.sql");

/// The runbook's review of every row the preview lists.
fn review_all(db: &Connection) {
    db.execute(
        "INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, reason, created_at) \
         SELECT 'operator', 'pubkey_case_reviewed', lower(pubkey), pubkey, 'checked', 1 \
         FROM whitelist WHERE pubkey <> lower(pubkey)",
        [],
    )
    .unwrap();
}

/// The runbook's counts, as `table=n`.
fn counts(db: &Connection) -> Vec<String> {
    let mut st = db.prepare(COUNTS).unwrap();
    st.query_map([], |r| {
        Ok(format!(
            "{}={}",
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn key(byte: &str) -> String {
    byte.repeat(32)
}

fn found(db: &Connection, pubkey: &str) -> bool {
    db.query_row(WHITELIST_LOOKUP_SQL, rusqlite::params![pubkey, 100], |_| {
        Ok(())
    })
    .optional()
    .unwrap()
    .is_some()
}

fn preview(db: &Connection) -> usize {
    let mut st = db.prepare(PREVIEW).unwrap();
    let n = st.query_map([], |_| Ok(())).unwrap().count();
    n
}

/// The columns the fold decides, as one line per row.
fn whitelist(db: &Connection) -> Vec<String> {
    let mut st = db
        .prepare(
            "SELECT pubkey || ' ' || cohorts || ' at=' || added_at || ' admin=' || is_admin \
             || ' silenced=' || silenced || ' until=' || ifnull(suspended_until, '-') \
             || ' expires=' || ifnull(expires_at, '-') || ' notes=' || ifnull(user_notes, '-') \
             FROM whitelist ORDER BY pubkey",
        )
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn add(db: &Connection, pubkey: &str, cohorts: &str, at: i64, rest: &str) {
    db.execute(
        "INSERT INTO whitelist (pubkey, cohorts, added_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![pubkey, cohorts, at],
    )
    .unwrap();
    if !rest.is_empty() {
        db.execute(
            &format!("UPDATE whitelist SET {rest} WHERE pubkey = ?1"),
            [pubkey],
        )
        .unwrap();
    }
}

#[test]
fn a_mixed_case_row_is_invisible_to_admission_until_it_is_folded() {
    let db = deployed();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    assert!(!found(&db, &key("ab")), "members present lower-case keys");
    assert_eq!(preview(&db), 1);
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert!(found(&db, &key("ab")));
    assert_eq!(preview(&db), 0);
}

#[test]
fn the_fold_merges_cohorts_and_keeps_every_restriction_and_raises_no_admin() {
    let db = deployed();
    // Collision: the lower-case row is the one in effect.
    add(
        &db,
        &key("ab"),
        r#"["members","zone2"]"#,
        50,
        "expires_at = 900",
    );
    add(
        &db,
        &key("AB"),
        r#"["zone3","members"]"#,
        10,
        "is_admin = 1, silenced = 1, suspended_until = 700, user_notes = 'warned'",
    );
    add(&db, &key("aB"), "not json", 20, "suspended_until = 300");
    // Mixed case only.
    add(&db, &key("CD"), r#"["home"]"#, 5, "is_admin = 1");
    // Untouched.
    add(&db, &key("ef"), r#"["home"]"#, 7, "is_admin = 1");
    assert_eq!(preview(&db), 3);
    review_all(&db);

    let folded = [
        format!(
            r#"{} ["members","zone2","zone3"] at=10 admin=0 silenced=1 until=700 expires=900 notes=warned"#,
            key("ab")
        ),
        format!(
            r#"{} ["home"] at=5 admin=0 silenced=0 until=- expires=- notes=-"#,
            key("cd")
        ),
        format!(
            r#"{} ["home"] at=7 admin=1 silenced=0 until=- expires=- notes=-"#,
            key("ef")
        ),
    ];
    // The second pass is the operator running it again.
    for _ in 0..2 {
        db.execute_batch(FOLD).unwrap();
        assert_eq!(whitelist(&db), folded);
        let logged: Vec<(String, String, i64)> = db
            .prepare(
                "SELECT target_pubkey, target_id, json_extract(previous_value, '$.is_admin') \
                 FROM admin_log WHERE action = 'pubkey_case_merge' ORDER BY target_id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            logged,
            [
                (key("ab"), key("AB"), 1),
                (key("cd"), key("CD"), 1),
                (key("ab"), key("aB"), 0),
            ]
        );
    }
}

#[test]
fn a_run_cut_short_after_any_statement_is_finished_by_running_it_again() {
    let statements = super::check::split_statements(FOLD);
    let whole = {
        let db = deployed();
        seed_collision(&db);
        db.execute_batch(FOLD).unwrap();
        whitelist(&db)
    };
    assert_eq!(statements.len(), 5);
    // `split_statements` blanks literals, so cut the text at the statements' own ends instead.
    let ends: Vec<usize> = FOLD
        .match_indices(";\n")
        .map(|(i, _)| i + 1)
        .filter(|i| !FOLD[..*i].lines().last().unwrap().starts_with("--"))
        .collect();
    assert_eq!(ends.len(), statements.len());
    for end in ends {
        let db = deployed();
        seed_collision(&db);
        db.execute_batch(&FOLD[..end]).unwrap();
        db.execute_batch(FOLD).unwrap();
        assert_eq!(whitelist(&db), whole, "cut at byte {end}");
    }
}

fn seed_collision(db: &Connection) {
    add(db, &key("ab"), r#"["members"]"#, 50, "");
    add(
        db,
        &key("AB"),
        r#"["zone3"]"#,
        10,
        "silenced = 1, mod_actions_against = 2",
    );
    add(db, &key("CD"), r#"["home"]"#, 5, "user_notes = 'n'");
    review_all(db);
}

/// A removed member whose upper-case row was left behind must not come back
/// because an operator went straight to the fold.
#[test]
fn a_member_row_nobody_reviewed_is_left_alone() {
    let db = deployed();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    add(&db, &key("cd"), r#"["members"]"#, 9, "");
    add(&db, &key("CD"), r#"["zone3"]"#, 1, "silenced = 1");
    // An audit row of another kind that names the key is no review.
    db.execute(
        "INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, created_at) \
         SELECT 'admin', 'user_delete', lower(pubkey), pubkey, 1 FROM whitelist",
        [],
    )
    .unwrap();
    let before = whitelist(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(whitelist(&db), before);
    assert!(!found(&db, &key("ab")));
    assert_eq!(counts(&db)[0], "whitelist=2");

    // Reviewing one spelling of a key says nothing about another.
    add(&db, &key("Cd"), r#"["zone4"]"#, 2, "");
    db.execute(
        "INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, created_at) \
         VALUES ('operator', 'pubkey_case_reviewed', ?1, ?2, 1)",
        [key("cd"), key("Cd")],
    )
    .unwrap();
    db.execute_batch(FOLD).unwrap();
    let rows = whitelist(&db);
    assert_eq!(rows.len(), 3);
    assert!(
        rows[2].starts_with(&format!(r#"{} ["members","zone4"] at=2"#, key("cd"))),
        "{rows:?}"
    );
    assert!(rows[2].contains("silenced=0"), "{rows:?}");
}

/// The ban gate looks a member up in lower case in this very table.
#[test]
fn a_ban_on_an_upper_case_key_is_enforced_after_the_fold() {
    use crate::relay_do::mod_cache::{resolve_block, ActionRow, Block, MOD_STATE_SQL};
    let db = deployed();
    db.execute(
        "INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at) \
         VALUES ('mirror:1', 'ban', ?1, 'admin', '1', 5)",
        [key("AB")],
    )
    .unwrap();
    let state = || {
        let mut st = db.prepare(MOD_STATE_SQL).unwrap();
        let rows: Vec<ActionRow> = st
            .query_map([key("ab")], |r| {
                Ok(ActionRow {
                    action: r.get(0)?,
                    expires_at: r.get(1)?,
                    created_at: r.get(2)?,
                })
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        resolve_block(&rows, 10)
    };
    assert_eq!(state(), Block::None);
    assert_eq!(counts(&db)[1], "moderation_actions=1");
    db.execute_batch(FOLD).unwrap();
    assert_eq!(state(), Block::Banned);
    assert_eq!(
        counts(&db),
        ["whitelist=0", "moderation_actions=0", "events=0"]
    );
}

#[test]
fn nothing_but_an_operator_runs_the_fold() {
    for m in super::migrations() {
        assert!(!m.sql.contains("pubkey_case_merge"), "{}", m.name);
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut dirs = vec![src];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path.ends_with("schema_replay_tests/mixed_case_pubkeys.rs") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                assert!(!text.contains("normalise-mixed-case"), "{}", path.display());
            }
        }
    }
}
