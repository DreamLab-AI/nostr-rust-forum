//! What a pubkey stored in mixed case does to the relay's lookups, and the
//! operator's fold of such rows (`scripts/sql/`, ADR-2014 D5 step 3).
//!
//! The fold is not a migration: the last test holds that no worker source and no
//! `migrations/` file carries it.

use rusqlite::{Connection, OptionalExtension};

use super::deployed;
use crate::relay_do::mod_cache::{resolve_block, ActionRow, Block, MOD_STATE_SQL};
use crate::relay_do::WHITELIST_LOOKUP_SQL;

const PLAN: &str = include_str!("../../../../scripts/sql/mixed-case-pubkeys-plan-relay.sql");
const FOLD: &str = include_str!("../../../../scripts/sql/normalise-mixed-case-pubkeys-relay.sql");

const UNDO: &str = include_str!("../../../../scripts/sql/undo-mixed-case-pubkeys-relay.sql");
const COUNTS: &str = include_str!("../../../../scripts/sql/mixed-case-pubkeys-counts-relay.sql");

/// One line of the dry run.
struct Planned {
    effect: String,
    target: String,
    stored: String,
    review: String,
}

/// The dry run.
fn plan(db: &Connection) -> Vec<Planned> {
    let mut st = db.prepare(PLAN).unwrap();
    assert!(st.readonly());
    st.query_map([], |r| {
        Ok(Planned {
            effect: r.get("effect")?,
            target: r.get("target")?,
            stored: r.get("stored")?,
            review: r.get("review_sql")?,
        })
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// What the dry run says of each row, as `target effect`.
fn effects(db: &Connection) -> Vec<String> {
    plan(db)
        .iter()
        .map(|p| format!("{} {}", p.target, p.effect))
        .collect()
}

/// The runbook's reviewed list: the dry run's own statement for each row
/// `wanted` picks, with a reason written in.
fn review(db: &Connection, wanted: impl Fn(&Planned) -> bool) {
    for p in plan(db).iter().filter(|p| wanted(p)) {
        db.execute_batch(&p.review.replace("<why>", "checked, it''s meant"))
            .unwrap();
    }
}

fn review_all(db: &Connection) {
    review(db, |_| true);
}

/// The runbook's cycle for keys with several rows: dry run, review, fold, until
/// nothing `wanted` picks is left.
fn fold_all(db: &Connection, wanted: impl Fn(&Planned) -> bool) {
    while plan(db).iter().any(&wanted) {
        let before = folded(db).len();
        review(db, &wanted);
        db.execute_batch(FOLD).unwrap();
        assert!(folded(db).len() > before, "{:?}", effects(db));
    }
}

/// The text of `sql` up to the end of each of its statements.
fn cuts(sql: &str) -> Vec<&str> {
    let ends: Vec<&str> = sql
        .match_indices(";\n")
        .map(|(i, _)| &sql[..=i])
        .filter(|cut| !cut.lines().last().unwrap().starts_with("--"))
        .collect();
    assert_eq!(ends.len(), super::check::split_statements(sql).len());
    ends
}

/// Every column of both tables the fold changes.
fn everything(db: &Connection) -> Vec<String> {
    const WHITELIST: &str =
        "json_array(pubkey, cohorts, added_at, added_by, is_admin, trust_level, \
        days_active, posts_read, posts_created, mod_actions_against, last_active_at, \
        trust_level_updated_at, suspended_until, silenced, user_notes, expires_at)";
    let mut st = db
        .prepare(&format!(
            "SELECT {WHITELIST} AS j FROM whitelist UNION ALL SELECT json_array(id, action, \
             target_pubkey, performed_by, reason, expires_at, event_id, created_at) \
             FROM moderation_actions ORDER BY j"
        ))
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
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
    assert_eq!(plan(&db).len(), 1);
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert!(found(&db, &key("ab")));
    assert_eq!(plan(&db).len(), 0);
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
    assert_eq!(plan(&db).len(), 3);
    fold_all(&db, |_| true);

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
                "SELECT target_pubkey, target_id, json_extract(previous_value, '$.row.is_admin') \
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
                (key("ab"), format!("whitelist:{}", key("AB")), 1),
                (key("cd"), format!("whitelist:{}", key("CD")), 1),
                (key("ab"), format!("whitelist:{}", key("aB")), 0),
            ]
        );
    }
}

#[test]
fn a_run_cut_short_after_any_statement_is_finished_by_running_it_again() {
    let whole = {
        let db = deployed();
        seed_collision(&db);
        db.execute_batch(FOLD).unwrap();
        (whitelist(&db), folded(&db), counts(&db))
    };
    assert_eq!(whole.1.len(), 3);
    assert_eq!(whole.2[..2], ["whitelist=0", "moderation_actions=0"]);
    assert_eq!(cuts(FOLD).len(), 7);
    for cut in cuts(FOLD) {
        let db = deployed();
        seed_collision(&db);
        db.execute_batch(cut).unwrap();
        db.execute_batch(FOLD).unwrap();
        let state = (whitelist(&db), folded(&db), counts(&db));
        assert_eq!(state, whole, "cut at byte {}", cut.len());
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
    act(db, "m1", "ban", &key("CD"), 5);
    review_all(db);
}

/// The record the fold keeps of each finished change: the row's old name.
fn folded(db: &Connection) -> Vec<String> {
    let mut st = db
        .prepare(
            "SELECT target_id FROM admin_log WHERE action = 'pubkey_case_merge' \
             AND new_value = 'folded' ORDER BY id",
        )
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn act(db: &Connection, id: &str, action: &str, target: &str, at: i64) {
    db.execute(
        "INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, event_id, created_at) \
         VALUES (?1, ?2, ?3, 'admin', ?1, ?4)",
        rusqlite::params![id, action, target, at],
    )
    .unwrap();
}

/// What the relay's gate finds for the lower-case key.
fn blocked(db: &Connection, pubkey: &str) -> Block {
    let mut st = db.prepare(MOD_STATE_SQL).unwrap();
    let rows: Vec<ActionRow> = st
        .query_map([pubkey], |r| {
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
    review(&db, |p| p.target.ends_with(&key("Cd")));
    db.execute_batch(FOLD).unwrap();
    let rows = whitelist(&db);
    assert_eq!(rows.len(), 3);
    assert!(
        rows[2].starts_with(&format!(r#"{} ["members","zone4"] at=2"#, key("cd"))),
        "{rows:?}"
    );
    assert!(rows[2].contains("silenced=0"), "{rows:?}");
}

/// Of several spellings, the new lower-case row comes from the oldest one that
/// was reviewed: an older one nobody reviewed neither blocks it nor lends it
/// anything.
#[test]
fn an_older_unreviewed_spelling_does_not_lose_the_reviewed_member() {
    let db = deployed();
    add(
        &db,
        &key("AB"),
        r#"["zone9"]"#,
        1,
        "user_notes = 'not reviewed', trust_level = 3",
    );
    add(&db, &key("aB"), r#"["members"]"#, 5, "trust_level = 1");
    add(
        &db,
        &key("Ab"),
        r#"["home"]"#,
        7,
        "user_notes = 'newest', trust_level = 2",
    );
    fold_all(&db, |p| !p.target.ends_with(&key("AB")));
    assert_eq!(
        whitelist(&db),
        [
            format!(
                r#"{} ["zone9"] at=1 admin=0 silenced=0 until=- expires=- notes=not reviewed"#,
                key("AB")
            ),
            format!(
                r#"{} ["members","home"] at=5 admin=0 silenced=0 until=- expires=- notes=newest"#,
                key("ab")
            ),
        ]
    );
    let trust: i64 = db
        .query_row(
            "SELECT trust_level FROM whitelist WHERE pubkey = ?1",
            [key("ab")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(trust, 1, "the oldest reviewed row's");
}

const BANS: &str = "BANS: was not banned, not muted; becomes banned, not muted";

/// The ban gate looks a member up in lower case in this very table.
#[test]
fn a_ban_on_an_upper_case_key_is_enforced_after_its_review_and_the_fold() {
    let db = deployed();
    act(&db, "mirror:1", "ban", &key("AB"), 5);
    assert_eq!(blocked(&db, &key("ab")), Block::None);
    assert_eq!(counts(&db)[1], "moderation_actions=1");
    assert_eq!(
        effects(&db),
        [format!("moderation_actions:mirror:1 {BANS}")]
    );
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::None, "nobody reviewed it");
    assert_eq!(counts(&db)[1], "moderation_actions=1");

    let before = plan(&db)[0].stored.clone();
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::Banned);
    assert_eq!(
        counts(&db),
        ["whitelist=0", "moderation_actions=0", "events=0"]
    );
    let (kept, why): (String, String) = db
        .query_row(
            "SELECT json_extract(previous_value, '$.row'), reason FROM admin_log \
             WHERE action = 'pubkey_case_merge' AND target_id = 'moderation_actions:mirror:1' \
               AND target_pubkey = ?1",
            [key("ab")],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(kept, before, "the old spelling is kept");
    assert!(kept.contains(&key("AB")));
    assert_eq!(why, format!("{BANS} (review 1: checked, it's meant)"));
}

#[test]
fn an_unban_newer_in_upper_case_never_lifts_a_ban_silently() {
    let db = deployed();
    act(&db, "ban", "ban", &key("ab"), 5);
    act(&db, "unban", "unban", &key("AB"), 8);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::Banned);
    assert_eq!(effects(&db), ["moderation_actions:unban LIFTS A BAN: was banned, not muted; becomes not banned, not muted"]);

    // The statement as printed, with no reason written in, confirms nothing.
    db.execute_batch(&plan(&db)[0].review).unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::Banned);

    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::None);
    assert_eq!(folded(&db), ["moderation_actions:unban"]);
}

/// An unban that lifted nothing when it was reviewed must not lift a ban that
/// has been stored since, even one dated before it.
#[test]
fn a_review_does_not_cover_an_effect_it_did_not_name() {
    let db = deployed();
    act(&db, "unban", "unban", &key("AB"), 8);
    assert_eq!(
        effects(&db),
        ["moderation_actions:unban nothing: stays not banned, not muted"]
    );
    review_all(&db);
    act(&db, "ban", "ban", &key("ab"), 7);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(blocked(&db, &key("ab")), Block::Banned);
    assert_eq!(folded(&db), Vec::<String>::new());

    // A cohort taken from the member after the review does not come back.
    let db = deployed();
    add(&db, &key("ab"), r#"["members","zone3"]"#, 1, "");
    add(&db, &key("AB"), r#"["zone3"]"#, 1, "");
    assert!(effects(&db)[0].ends_with(" merges; gains []"));
    review_all(&db);
    regrant(&db, &key("ab"), r#"["members"]"#);
    let before = whitelist(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(whitelist(&db), before);
    // Nor does the member, removed since.
    db.execute("DELETE FROM whitelist WHERE pubkey = ?1", [key("ab")])
        .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert!(!found(&db, &key("ab")));
}

/// The member's row with other cohorts.
fn regrant(db: &Connection, key: &str, cohorts: &str) {
    let gone = db.execute("DELETE FROM whitelist WHERE pubkey = ?1", [key]);
    assert_eq!(gone.unwrap(), 1);
    add(db, key, cohorts, 1, "");
}

/// Every pair of actions already on the member, then one in upper case: when
/// folding it changes what the gate answers, the dry run says so.
#[test]
fn the_dry_run_names_every_change_of_a_ban_or_mute() {
    const ACTIONS: [&str; 4] = ["ban", "unban", "mute", "unmute"];
    let mut changes = 0;
    let db = deployed();
    for (a, b, c) in (0..5 * 5 * 4).map(|n| (n % 5, n / 5 % 5, n / 25)) {
        for (ta, tb) in [(3, 3), (3, 4), (3, 6), (4, 5), (5, 5), (5, 7), (6, 7)] {
            db.execute_batch("SAVEPOINT member").unwrap();
            for (id, n, at) in [("a", a, ta), ("b", b, tb)] {
                if let Some(action) = ACTIONS.get(n) {
                    act(&db, id, action, &key("ab"), at);
                }
            }
            act(&db, "c", ACTIONS[c], &key("AB"), 5);
            let effect = plan(&db)[0].effect.clone();
            let before = blocked(&db, &key("ab"));
            review_all(&db);
            db.execute_batch(FOLD).unwrap();
            assert_eq!(folded(&db).len(), 1);
            if blocked(&db, &key("ab")) != before {
                changes += 1;
                let named = ["BANS", "LIFTS A BAN", "MUTES", "LIFTS A MUTE"][c];
                assert!(
                    effect.starts_with(&format!("{named}: ")),
                    "{a}@{ta} {b}@{tb} then {c}@5: {effect}"
                );
            }
            db.execute_batch("ROLLBACK TO member").unwrap();
        }
    }
    assert!(changes > 50, "{changes}");
}

/// A review is of the row that was read.
#[test]
fn a_row_changed_after_its_review_is_not_folded() {
    let changes = [
        "UPDATE whitelist SET added_at = 9",
        "UPDATE whitelist SET user_notes = 'x'",
        "UPDATE whitelist SET expires_at = 5",
        "UPDATE moderation_actions SET action = 'unban'",
        "UPDATE moderation_actions SET expires_at = 5",
        "UPDATE moderation_actions SET created_at = 6",
    ];
    for (i, change) in changes.iter().enumerate() {
        let db = deployed();
        add(&db, &key("AB"), r#"["members"]"#, 1, "");
        act(&db, "m1", "ban", &key("CD"), 5);
        review_all(&db);
        db.execute(change, []).unwrap();
        db.execute_batch(FOLD).unwrap();
        let left = ["whitelist=1", "moderation_actions=1"][i / 3];
        assert!(counts(&db).contains(&left.to_string()), "{change}");
        assert_eq!(folded(&db).len(), 1, "{change}: the other is folded");
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        assert!(!counts(&db).contains(&left.to_string()), "{change}");
    }
}

/// A row put back after its fold, even the very same one, needs a new review.
#[test]
fn a_review_is_used_once() {
    let db = deployed();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    act(&db, "m1", "ban", &key("AB"), 5);
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    db.execute("DELETE FROM whitelist", []).unwrap();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    db.execute(
        "UPDATE moderation_actions SET target_pubkey = ?1",
        [key("AB")],
    )
    .unwrap();
    db.execute_batch(FOLD).unwrap();
    assert!(!found(&db, &key("ab")));
    assert_eq!(blocked(&db, &key("ab")), Block::None);
}

/// A run stopped after its record was written, and the row changed before the
/// next one: the record is closed and the row waits for a new review.
#[test]
fn a_row_changed_between_two_halves_of_a_run_is_not_folded() {
    let db = deployed();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    review_all(&db);
    db.execute_batch(cuts(FOLD)[1]).unwrap();
    regrant(&db, &key("AB"), r#"["zone9"]"#);
    db.execute_batch(FOLD).unwrap();
    assert!(!found(&db, &key("ab")));
    assert_eq!(folded(&db), Vec::<String>::new());
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert!(found(&db, &key("ab")));
    assert_eq!(folded(&db).len(), 1);
}

/// A run stopped after any statement, then somebody changes what a review rested
/// on: running it again must not put the reviewed change into effect.
#[test]
fn a_stopped_run_does_not_finish_a_change_that_is_no_longer_the_reviewed_one() {
    let deleted = |spelling: &str| format!("DELETE FROM whitelist WHERE pubkey = '{spelling}'");
    for cut in cuts(FOLD) {
        // The member is removed, by hand and as the admin route does it.
        for gone in [
            deleted(&key("ab")),
            format!(
                "DELETE FROM whitelist WHERE lower(pubkey) = '{}'",
                key("ab")
            ),
        ] {
            let db = deployed();
            add(&db, &key("ab"), r#"["members"]"#, 5, "");
            add(&db, &key("AB"), r#"["zone3"]"#, 1, "");
            review_all(&db);
            db.execute_batch(cut).unwrap();
            db.execute(&gone, []).unwrap();
            db.execute_batch(FOLD).unwrap();
            assert!(!found(&db, &key("ab")), "{gone} after {}", cut.len());
            db.execute_batch(FOLD).unwrap();
            assert!(!found(&db, &key("ab")), "{gone} after {}", cut.len());

            // The same for one who only had an upper-case row.
            let db = deployed();
            add(&db, &key("AB"), r#"["members"]"#, 1, "");
            review_all(&db);
            db.execute_batch(cut).unwrap();
            let was_folded = found(&db, &key("ab"));
            let removed = db.execute(&gone, []).unwrap();
            db.execute_batch(FOLD).unwrap();
            if was_folded || removed > 0 {
                assert!(!found(&db, &key("ab")), "{gone} after {}", cut.len());
            }
        }
        // Another cohort is taken away.
        let db = deployed();
        add(&db, &key("ab"), r#"["members","zone3"]"#, 1, "");
        add(&db, &key("AB"), r#"["zone3"]"#, 1, "");
        review_all(&db);
        db.execute_batch(cut).unwrap();
        regrant(&db, &key("ab"), r#"["members"]"#);
        db.execute_batch(FOLD).unwrap();
        let member = whitelist(&db).pop().unwrap();
        assert!(member.contains(r#" ["members"] "#), "{member}");

        // A ban is stored under an unban that had nothing to lift.
        let db = deployed();
        act(&db, "unban", "unban", &key("AB"), 8);
        review_all(&db);
        db.execute_batch(cut).unwrap();
        let already = folded(&db).len() + usize::from(counts(&db)[1].ends_with("=0"));
        act(&db, "ban", "ban", &key("ab"), 7);
        db.execute_batch(FOLD).unwrap();
        if already == 0 {
            assert_eq!(blocked(&db, &key("ab")), Block::Banned);
            assert_eq!(folded(&db), Vec::<String>::new());
        }
    }
}

/// One of the two rows changed while a run was stopped, though the effect is
/// the same: the record is closed, so a new review can take its place.
#[test]
fn a_stopped_change_whose_rows_changed_makes_way_for_a_new_review() {
    for changed in ["ab", "AB"] {
        let db = deployed();
        add(&db, &key("ab"), r#"["members"]"#, 5, "");
        add(&db, &key("AB"), r#"["zone3"]"#, 1, "");
        review_all(&db);
        db.execute_batch(cuts(FOLD)[1]).unwrap();
        db.execute(
            "UPDATE whitelist SET trust_level = 3 WHERE pubkey = ?1",
            [key(changed)],
        )
        .unwrap();
        db.execute_batch(FOLD).unwrap();
        assert_eq!(folded(&db), Vec::<String>::new());
        assert!(found(&db, &key("AB")));
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        assert_eq!(folded(&db).len(), 1, "{changed}");
        assert_eq!(counts(&db)[0], "whitelist=0");
    }
}

/// Two mutes that are each harmless alone make a permanent one together. Every
/// row is judged on what is stored when it is folded, so the second waits.
#[test]
fn rows_of_one_key_are_folded_one_at_a_time_and_judged_again() {
    let db = deployed();
    act(&db, "m1", "mute", &key("AB"), 5);
    act(&db, "u1", "unmute", &key("ab"), 6);
    act(&db, "m2", "mute", &key("AB"), 9);
    db.execute(
        "UPDATE moderation_actions SET expires_at = 1000 WHERE id = 'm2'",
        [],
    )
    .unwrap();
    let mute = |until: &str| {
        format!(
            "moderation_actions:m2 MUTES: was not banned, not muted; becomes not banned, {until}"
        )
    };
    assert_eq!(
        effects(&db),
        [
            "moderation_actions:m1 nothing: stays not banned, not muted".to_string(),
            mute("muted until 1000"),
        ]
    );
    review_all(&db);
    for _ in 0..3 {
        db.execute_batch(FOLD).unwrap();
        assert_eq!(blocked(&db, &key("ab")), Block::None);
        assert_eq!(folded(&db), ["moderation_actions:m1"]);
    }
    assert_eq!(effects(&db), [mute("muted for good")]);

    // Whatever the rows of one key, each fold does what its review says.
    let db = deployed();
    for (id, spelling, at) in [("a", "AB", 1), ("b", "aB", 2), ("c", "Ab", 3)] {
        add(&db, &key(spelling), &format!(r#"["{id}"]"#), at, "");
    }
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(folded(&db).len(), 1, "the others said BECOMES A MEMBER");
    assert_eq!(counts(&db)[0], "whitelist=2");
}

/// Ask for the undo of every finished fold, as the runbook does for one.
fn ask_undo(db: &Connection) {
    db.execute(
        "INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, reason, created_at) \
         SELECT 'operator', 'pubkey_case_undo', target_pubkey, id, 'a mistake', 1 \
         FROM admin_log WHERE action = 'pubkey_case_merge' AND new_value = 'folded'",
        [],
    )
    .unwrap();
}

fn undo_answers(db: &Connection) -> Vec<String> {
    db.prepare("SELECT ifnull(new_value, 'open') FROM admin_log WHERE action = 'pubkey_case_undo' ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A merged member, a member made from an upper-case row, a ban and an unban.
fn seed_for_undo(db: &Connection) {
    add(
        db,
        &key("ab"),
        r#"["members","home"]"#,
        50,
        "suspended_until = 300, mod_actions_against = 1, last_active_at = 60, trust_level = 2",
    );
    add(
        db,
        &key("AB"),
        r#"["zone3","home"]"#,
        10,
        "suspended_until = 700, silenced = 1, mod_actions_against = 4, user_notes = 'it''s \"noted\" \u{e9}', is_admin = 1",
    );
    add(
        db,
        &key("CD"),
        r#"["home"]"#,
        5,
        "is_admin = 1, user_notes = 'n'",
    );
    act(db, "m1", "ban", &key("CD"), 5);
    act(db, "b", "ban", &key("ab"), 5);
    act(db, "m2", "unban", &key("AB"), 7);
}

#[test]
fn an_undo_puts_back_every_row_as_it_was() {
    let db = deployed();
    seed_for_undo(&db);
    let was = everything(&db);
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    assert_eq!(folded(&db).len(), 4);
    assert_ne!(everything(&db), was);
    let is = everything(&db);
    db.execute_batch(UNDO).unwrap();
    assert_eq!(everything(&db), is, "nobody asked");

    ask_undo(&db);
    for _ in 0..2 {
        db.execute_batch(UNDO).unwrap();
        assert_eq!(everything(&db), was);
        assert_eq!(undo_answers(&db), ["undone"; 4]);
        assert_eq!(folded(&db), Vec::<String>::new());
    }
    // The old reviews are used up.
    db.execute_batch(FOLD).unwrap();
    assert_eq!(everything(&db), was);
    // Stopped anywhere, it is finished by running it again.
    for cut in cuts(UNDO) {
        let db = deployed();
        seed_for_undo(&db);
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        ask_undo(&db);
        db.execute_batch(cut).unwrap();
        db.execute_batch(UNDO).unwrap();
        assert_eq!(everything(&db), was, "cut at byte {}", cut.len());
        assert_eq!(undo_answers(&db), ["undone"; 4]);
    }
}

/// What the member did, or an admin decided, after the fold stays.
#[test]
fn an_undo_keeps_what_changed_since_the_fold() {
    let db = deployed();
    seed_for_undo(&db);
    db.execute("DELETE FROM moderation_actions", []).unwrap();
    review(&db, |p| p.target.ends_with(&key("AB")));
    db.execute_batch(FOLD).unwrap();
    db.execute("DELETE FROM whitelist WHERE pubkey = ?1", [key("CD")])
        .unwrap();
    db.execute_batch(&format!(
        "UPDATE whitelist SET last_active_at = 99, posts_created = 7, silenced = 0, \
           suspended_until = NULL, user_notes = 'newer', \
           cohorts = json_insert(cohorts, '$[#]', 'zone9') WHERE pubkey = '{}'",
        key("ab")
    ))
    .unwrap();
    ask_undo(&db);
    db.execute_batch(UNDO).unwrap();
    assert_eq!(undo_answers(&db), ["undone"]);
    assert_eq!(
        whitelist(&db)[1],
        format!(
            r#"{} ["members","home","zone9"] at=50 admin=0 silenced=0 until=- expires=- notes=newer"#,
            key("ab")
        )
    );
    let (active, posts, against): (i64, i64, i64) = db
        .query_row(
            "SELECT last_active_at, posts_created, mod_actions_against FROM whitelist WHERE pubkey = ?1",
            [key("ab")],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((active, posts, against), (99, 7, 1));

    // The same for a member who only had an upper-case row: the key goes back.
    let db = deployed();
    add(&db, &key("CD"), r#"["home"]"#, 5, "is_admin = 1");
    review_all(&db);
    db.execute_batch(FOLD).unwrap();
    regrant(&db, &key("cd"), r#"["zone9"]"#);
    ask_undo(&db);
    db.execute_batch(UNDO).unwrap();
    assert_eq!(undo_answers(&db), ["undone"]);
    assert_eq!(
        whitelist(&db),
        [format!(
            r#"{} ["zone9"] at=1 admin=1 silenced=0 until=- expires=- notes=-"#,
            key("CD")
        )]
    );
}

#[test]
fn an_undo_that_cannot_be_right_is_refused() {
    let refused = |change: &str| {
        let db = deployed();
        add(&db, &key("AB"), r#"["home"]"#, 5, "");
        review_all(&db);
        db.execute_batch(FOLD).unwrap();
        ask_undo(&db);
        db.execute_batch(change).unwrap();
        let before = everything(&db);
        db.execute_batch(UNDO).unwrap();
        assert_eq!(everything(&db), before, "{change}");
        undo_answers(&db).remove(0)
    };
    assert_eq!(
        refused("DELETE FROM whitelist"),
        "refused: the row was removed since"
    );
    assert_eq!(
        refused("UPDATE whitelist SET is_admin = 1"),
        "refused: made an admin since; take that back first"
    );
    assert_eq!(
        refused("INSERT INTO whitelist (pubkey, cohorts, added_at) SELECT upper(pubkey), '[]', 1 FROM whitelist"),
        "refused: that spelling is stored again"
    );
    assert_eq!(
        refused("UPDATE admin_log SET target_id = 99 WHERE action = 'pubkey_case_undo'"),
        "refused: no such record"
    );
    assert_eq!(
        refused("UPDATE admin_log SET new_value = NULL WHERE action = 'pubkey_case_merge'"),
        "refused: that record is not a finished fold"
    );

    // Two folds into one member come off in the reverse order.
    let db = deployed();
    add(&db, &key("ab"), r#"["members"]"#, 9, "");
    add(&db, &key("AB"), r#"["zone3"]"#, 5, "");
    add(&db, &key("aB"), r#"["zone4"]"#, 1, "");
    let was = everything(&db);
    fold_all(&db, |_| true);
    ask_undo(&db);
    db.execute_batch(UNDO).unwrap();
    assert_eq!(
        undo_answers(&db),
        ["refused: undo the newer fold of this key first", "undone"]
    );
    ask_undo(&db);
    db.execute_batch(UNDO).unwrap();
    assert_eq!(everything(&db), was);
}

/// An older review does not count beside a newer one nobody confirmed.
#[test]
fn only_the_newest_review_of_a_row_counts() {
    let db = deployed();
    act(&db, "m1", "ban", &key("AB"), 5);
    review_all(&db);
    db.execute_batch(&plan(&db)[0].review).unwrap();
    db.execute_batch(FOLD).unwrap();
    assert_eq!(folded(&db), Vec::<String>::new());
}

/// A column the dry run does not show is one a review does not cover.
#[test]
fn the_dry_run_shows_every_column_and_judges_as_the_fold_does() {
    let db = deployed();
    add(&db, &key("AB"), r#"["members"]"#, 1, "");
    act(&db, "m1", "ban", &key("AB"), 5);
    for (p, table) in plan(&db).iter().zip(["moderation_actions", "whitelist"]) {
        assert!(p.target.starts_with(table));
        let shown: std::collections::BTreeSet<String> =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&p.stored)
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
        let mut st = db
            .prepare("SELECT name FROM pragma_table_info(?1)")
            .unwrap();
        let columns = st
            .query_map([table], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(shown, columns, "{table}");
    }
    let judge = &PLAN[PLAN.find("WITH plan").unwrap()..PLAN.find("SELECT effect, target").unwrap()];
    assert_eq!(FOLD.matches(judge).count(), 2);
}

#[test]
fn nothing_but_an_operator_runs_the_fold() {
    for m in super::migrations() {
        assert!(!m.sql.contains("pubkey_case_"), "{}", m.name);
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
                assert!(!text.contains("mixed-case-pubkeys-"), "{}", path.display());
            }
        }
    }
}
