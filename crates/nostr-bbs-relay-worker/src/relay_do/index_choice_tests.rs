//! The encrypted-post lookups and the admin message count use the index they
//! were written for, and answer exactly what their earlier wording answered.
//!
//! `EXPLAIN QUERY PLAN` calls a walk over every `zk` tag a `SEARCH`, because it
//! does use an index: only the index's name and the columns it seeks on tell it
//! from a probe of one event's tags. So these tests name both, bound the work
//! done on a seeded database, and run with and without `ANALYZE`, since a
//! deployed database may hold no planner statistics, or old ones.
//!
//! The earlier SQL is kept here, frozen. It is what the answers are compared
//! with, and it shows that the plan check notices the plan it exists for.

use std::collections::BTreeSet;

use nostr_bbs_core::event::NostrEvent;
use rusqlite::{params, params_from_iter, types::Value, Connection, StatementStatus};

use super::broadcast::count_answer;
use super::filter::{build_admin_kind_count, SqlParam};
use super::nip_handlers::{
    classify_member_target, member_deletion_refusal, reference_read_decision,
    sealed_copies_or_refusal, with_later_copies, DeletionTargetRow, ReadDecision, RefScope,
    SealedCopy, ViewerContext, DELETE_LOOKUP_REFUSAL, DELETE_SEALED_REFUSAL, MAX_REFERENCE_TARGETS,
    SEALED_TARGET_SQL,
};
use super::reference_lookup::{
    target_shape, Limit, SEALED_TARGETS_SQL, TARGETS_BY_ADDRESS_SQL, TARGETS_BY_AUTHOR_SQL,
    TARGET_BY_ADDRESS_SQL, TARGET_BY_AUTHOR_SQL,
};
use super::storage::{cut_rows, nip40_expired, MAX_ROWS_PER_FRAME};
use super::topic_page::{RESOLVE_LIMIT, RESOLVE_ROOT_SQL};
use crate::schema_replay_tests::deployed;
use crate::zone_config::ZoneConfig;
use crate::{DELETION_TARGETS_CLASSIFY_SQL, SEALED_ENVELOPES_FOR_SQL};

const OLD_SEALED_TARGET_SQL: &str =
    "SELECT s.id AS id, s.pubkey AS pubkey, s.created_at AS created_at, \
     s.kind AS kind, s.tags AS tags, s.content AS content, s.sig AS sig \
     FROM event_tags t JOIN events s ON s.id = t.event_id AND s.kind = 42 \
     WHERE t.name = 'sealed' AND t.value = ?1 \
       AND EXISTS (SELECT 1 FROM json_each(s.tags) st \
                   WHERE json_extract(st.value, '$[0]') = 'sealed' \
                     AND json_extract(st.value, '$[1]') = ?1 \
                     AND json_type(st.value, '$[2]') = 'text' \
                     AND json_extract(st.value, '$[2]') <> '' \
                     AND json_extract(st.value, '$[2]') NOT GLOB '*[^0-9]*') \
       AND EXISTS (SELECT 1 FROM event_tags z WHERE z.event_id = s.id AND z.name = 'zk') \
       AND (s.pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1) \
            OR s.pubkey IN (SELECT a.old_pubkey FROM pubkey_aliases a \
                            WHERE a.new_pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1)) \
            OR s.pubkey IN (SELECT value FROM json_each(?2)))";

const OLD_SEALED_TARGETS_SQL: &str = "SELECT original, id, kind, tags FROM (\
     SELECT t.value AS original, s.id AS id, s.kind AS kind, s.tags AS tags, \
       ROW_NUMBER() OVER (PARTITION BY t.value ORDER BY s.id) AS nth \
     FROM json_each(?1) w CROSS JOIN event_tags t CROSS JOIN events s \
     WHERE t.name = 'sealed' AND t.value = w.value AND s.id = t.event_id AND s.kind = 42 \
       AND EXISTS (SELECT 1 FROM json_each(s.tags) st \
                   WHERE json_extract(st.value, '$[0]') = 'sealed' \
                     AND json_extract(st.value, '$[1]') = t.value \
                     AND json_type(st.value, '$[2]') = 'text' \
                     AND json_extract(st.value, '$[2]') <> '' \
                     AND json_extract(st.value, '$[2]') NOT GLOB '*[^0-9]*') \
       AND EXISTS (SELECT 1 FROM event_tags z WHERE z.event_id = s.id AND z.name = 'zk') \
       AND (s.pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1) \
            OR s.pubkey IN (SELECT a.old_pubkey FROM pubkey_aliases a \
                            WHERE a.new_pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1)) \
            OR s.pubkey IN (SELECT value FROM json_each(?2)))\
     ) WHERE nth <= ?3";

const OLD_DELETION_TARGETS_CLASSIFY_SQL: &str = "SELECT j.value AS target, \
       e.pubkey AS pubkey, \
       e.kind AS kind, \
       CASE WHEN e.kind = 1059 THEN e.tags END AS tags, \
       CASE WHEN e.id IS NULL THEN EXISTS ( \
           SELECT 1 FROM event_tags t JOIN events s ON s.id = t.event_id \
           WHERE t.name = 'sealed' AND t.value = j.value AND s.kind = 42 \
       ) ELSE 0 END AS sealed, \
       CASE WHEN e.id IS NULL AND d.id IS NOT NULL THEN 1 ELSE 0 END AS tombstoned \
    FROM json_each(?1) j \
    LEFT JOIN events e ON e.id = j.value \
    LEFT JOIN deleted_events d ON d.id = j.value AND d.pubkey = ?2 \
    WHERE e.id IS NULL OR e.pubkey <> ?2";

const OLD_RESOLVE_ROOT_SQL: &str =
    "SELECT r.id AS id, r.created_at AS created_at, r.pubkey AS pubkey, \
            CASE WHEN length(r.tags) <= ?3 THEN r.tags END AS tags \
     FROM events r WHERE r.id = ?1 AND r.kind = 42 \
     UNION ALL \
     SELECT r.id AS id, r.created_at AS created_at, r.pubkey AS pubkey, \
            CASE WHEN length(r.tags) <= ?3 THEN r.tags END AS tags \
     FROM event_tags s CROSS JOIN events r ON r.id = s.event_id \
     WHERE s.name = 'sealed' AND s.value = ?1 AND r.kind = 42 \
     LIMIT ?2";

const OLD_SEALED_ENVELOPES_FOR_SQL: &str = "SELECT DISTINCT s.id AS id, s.pubkey AS pubkey \
    FROM json_each(?1) j \
    JOIN event_tags t ON t.name = 'sealed' AND t.value = j.value \
    JOIN events s ON s.id = t.event_id AND s.kind = 42 \
    WHERE EXISTS ( \
        SELECT 1 FROM json_each(s.tags) st \
        WHERE json_extract(st.value, '$[0]') = 'sealed' \
          AND json_extract(st.value, '$[1]') = j.value \
          AND json_type(st.value, '$[2]') = 'text' \
          AND json_extract(st.value, '$[2]') <> '' \
          AND json_extract(st.value, '$[2]') NOT GLOB '*[^0-9]*' \
    ) \
    AND EXISTS (SELECT 1 FROM event_tags z WHERE z.event_id = s.id AND z.name = 'zk')";

/// The earlier admin count and its companion, `(grouped, exceptions)`, with
/// `?1`/`?2` for `since`/`until` in the order the builder binds them.
fn old_admin_count(kind: u64, since: bool, until: bool) -> (String, String) {
    let mut range = String::new();
    if since {
        range.push_str(" AND events.created_at >= ?1");
    }
    if until {
        range.push_str(&format!(
            " AND events.created_at <= ?{}",
            1 + usize::from(since)
        ));
    }
    let expiring = "SELECT event_id FROM event_tags WHERE name = 'expiration'";
    (
        format!(
            "SELECT 'all' AS ch, \
             (SELECT COUNT(*) FROM events WHERE events.kind = {kind}{range}) \
             - (SELECT COUNT(*) FROM events \
                WHERE events.kind = {kind}{range} AND events.id IN ({expiring})) AS n"
        ),
        format!(
            "SELECT events.id AS id, events.pubkey AS pubkey, events.created_at AS created_at, \
             events.kind AS kind, events.tags AS tags, events.content AS content, \
             events.sig AS sig FROM events \
             WHERE events.kind = {kind}{range} AND events.id IN ({expiring})"
        ),
    )
}

/// The relay's clock in these tests.
const NOW: u64 = 1_800_000_000;

type Row = Vec<Value>;

/// Every row of `sql`, sorted: no caller depends on the order.
fn rows(c: &Connection, sql: &str, binds: &[Value]) -> Vec<Row> {
    let mut st = c.prepare_cached(sql).unwrap();
    let n = st.column_count();
    let mut out: Vec<Row> = st
        .query_map(params_from_iter(binds), |r| {
            (0..n).map(|i| r.get(i)).collect()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    out.sort_by_key(|r| format!("{r:?}"));
    out
}

fn text(s: impl Into<String>) -> Value {
    Value::Text(s.into())
}

fn json(ids: &[String]) -> Value {
    text(serde_json::to_string(ids).unwrap())
}

fn values(params: &[SqlParam]) -> Vec<Value> {
    params
        .iter()
        .map(|p| match p {
            SqlParam::Text(s) => text(s.as_str()),
            SqlParam::Int(n) => Value::Integer(*n),
        })
        .collect()
}

fn put(c: &Connection, id: &str, pubkey: &str, at: i64, kind: i64, tags: &serde_json::Value) {
    c.prepare_cached(
        "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'x', 'sig')",
    )
    .unwrap()
    .execute(params![id, pubkey, at, kind, tags.to_string()])
    .unwrap();
}

/// Everyone who can have signed an envelope, and how the relay sees them.
const SIGNERS: [&str; 10] = [
    "admin",
    "admin-suspended",
    "admin-expired",
    "old-admin",  // alias of a current admin
    "old-member", // alias of a member
    "listed",     // in TRUSTED_SEALERS only
    "demoted",
    "member",
    "member-suspended",
    "stranger", // no whitelist row
];

fn seed_people(c: &Connection) {
    for (pubkey, admin, suspended, expires) in [
        ("admin", 1, None, None),
        ("admin-suspended", 1, Some(i64::MAX), None),
        ("admin-expired", 1, None, Some(1)),
        ("demoted", 0, None, None),
        ("member", 0, None, None),
        ("member-suspended", 0, Some(i64::MAX), Some(1)),
    ] {
        c.execute(
            "INSERT INTO whitelist (pubkey, added_at, is_admin, suspended_until, expires_at) \
             VALUES (?1, 1, ?2, ?3, ?4)",
            params![pubkey, admin, suspended, expires],
        )
        .unwrap();
    }
    for (old, new) in [("old-admin", "admin"), ("old-member", "member")] {
        c.execute(
            "INSERT INTO pubkey_aliases (old_pubkey, new_pubkey, created_by, created_at) \
             VALUES (?1, ?2, 'admin', 1)",
            [old, new],
        )
        .unwrap();
    }
}

// ---------------------------------------------------------------------------
// Which index, and how much work
// ---------------------------------------------------------------------------

const ENVELOPES: usize = 3_000;

fn original(i: usize) -> String {
    format!("{i:064x}")
}

/// What the planner knows of the database.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Statistics {
    /// `ANALYZE` never ran.
    None,
    /// It ran on the database as it is.
    Current,
    /// It ran once, when half the posts were to expire.
    ManyExpiring,
    /// It ran once, before the first sealed post, when most tag names had been
    /// used a single time.
    NamesUsedOnce,
    /// It ran once, on a relay that held only its first posts, so many.
    First(usize),
}

/// Under these every statement in use keeps to its indexes.
const STATISTICS: [Statistics; 4] = [
    Statistics::None,
    Statistics::Current,
    Statistics::ManyExpiring,
    Statistics::NamesUsedOnce,
];

/// Have `ANALYZE` see `posts` (their kinds and tags), then delete them: the
/// statistics of an earlier time, met by the relay as it has become.
fn analyse_earlier(c: &Connection, posts: Vec<(i64, serde_json::Value)>) {
    c.execute_batch("BEGIN").unwrap();
    for (i, (kind, tags)) in posts.iter().enumerate() {
        put(c, &format!("early{i}"), "member", i as i64, *kind, tags);
    }
    c.execute_batch("COMMIT; ANALYZE; DELETE FROM events")
        .unwrap();
}

fn earlier_posts(statistics: Statistics) -> Vec<(i64, serde_json::Value)> {
    let expiring = serde_json::json!([["e", "channel0"], ["expiration", "9999999999"]]);
    let sealed = |i: usize| {
        let tags = serde_json::json!([
            ["e", format!("channel{}", i % 5)],
            ["zk", format!("zone{}", i % 3)],
            ["sealed", format!("early{i}"), "1"]
        ]);
        (42, tags)
    };
    match statistics {
        Statistics::None | Statistics::Current | Statistics::First(_) => vec![],
        Statistics::ManyExpiring => {
            let mut posts: Vec<_> = (0..1_000).map(sealed).collect();
            posts.extend(vec![(42, expiring); 1_000]);
            posts
        }
        Statistics::NamesUsedOnce => {
            let mut posts = vec![(42, expiring); 40];
            posts.extend((0..1_000).map(|i| {
                let names = (0..20).map(|n| vec![format!("name{n}-{i}"), "v".into()]);
                let tags: Vec<Vec<String>> = names.collect();
                (1, serde_json::json!(tags))
            }));
            posts
        }
    }
}

/// An encrypted forum: `ENVELOPES` sealed posts (one tag each of `e`, `zk` and
/// `sealed`; some topics, the rest replies), a few open posts, two of them
/// expiring, and reactions.
fn seeded(statistics: Statistics) -> Connection {
    let c = deployed();
    seed_people(&c);
    match statistics {
        Statistics::None | Statistics::Current => {}
        Statistics::First(posts) => {
            for i in 0..posts {
                let tags = serde_json::json!([
                    ["e", "channel0", "", "root"],
                    ["zk", "zone0", "1", "pk"],
                    ["sealed", format!("first{i}"), "1"]
                ]);
                put(&c, &format!("first{i}"), "admin", i as i64, 42, &tags);
            }
            c.execute_batch("ANALYZE").unwrap();
        }
        _ => analyse_earlier(&c, earlier_posts(statistics)),
    }
    c.execute_batch("BEGIN").unwrap();
    for i in 0..ENVELOPES {
        let channel = format!("channel{}", i % 20);
        let mut tags = vec![
            serde_json::json!(["e", channel, "", "root"]),
            serde_json::json!(["zk", format!("zone{}", i % 3), "1", "pk"]),
            serde_json::json!(["sealed", original(i), "1"]),
        ];
        tags.push(if i % 20 == 0 {
            serde_json::json!(["t", "topic"])
        } else {
            serde_json::json!(["e", original(i - i % 20), "", "reply"])
        });
        // Ids in an order of their own, as hashes are.
        let id = format!("{:064x}", (i * 7_919) % 1_000_003 + 1_000_000);
        put(
            &c,
            &id,
            "admin",
            i as i64,
            42,
            &serde_json::Value::Array(tags),
        );
    }
    for i in 0..100 {
        let mut tags = vec![serde_json::json!(["e", "channel0", "", "root"])];
        if i < 2 {
            tags.push(serde_json::json!(["expiration", "9999999999"]));
        }
        let tags = serde_json::Value::Array(tags);
        put(&c, &format!("open{i}"), "member", i, 42, &tags);
        let tags = serde_json::json!([["e", original(i as usize)]]);
        put(&c, &format!("reaction{i}"), "member", i, 7, &tags);
    }
    c.execute_batch("COMMIT").unwrap();
    if statistics == Statistics::Current {
        c.execute_batch("ANALYZE").unwrap();
    }
    c
}

fn plan(c: &Connection, sql: &str, binds: &[Value]) -> Vec<String> {
    c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .unwrap()
        .query_map(params_from_iter(binds), |r| r.get(3))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The virtual machine steps SQLite takes to answer: proportional to the rows
/// it visits, and the same on every machine.
fn steps(c: &Connection, sql: &str, binds: &[Value]) -> i32 {
    let mut st = c.prepare(sql).unwrap();
    let mut found = st.query(params_from_iter(binds)).unwrap();
    while found.next().unwrap().is_some() {}
    drop(found);
    st.get_status(StatementStatus::VmStep)
}

/// What a lookup of sealed originals must do, in this order: find the
/// envelopes by `sealed` value, open each by id, look for `zk` among that
/// event's own tags.
fn sealed_plan_fault(plan: &[String]) -> Option<String> {
    let at = |table: &str| plan.iter().position(|l| l.starts_with(table));
    let (Some(t), Some(s), Some(z)) = (at("SEARCH t "), at("SEARCH s "), at("SEARCH z ")) else {
        return Some(format!("a table is not searched: {plan:#?}"));
    };
    let ok = plan[t].contains("(name=? AND value=?)")
        && plan[s].contains("sqlite_autoindex_events_1 (id=?)")
        && plan[z].contains("idx_event_tags_event (event_id=?)")
        && t < s;
    (!ok).then(|| format!("not the intended indexes: {plan:#?}"))
}

/// What the admin count must do: open an event only by its id. Counting the
/// kind on an index alone (`COVERING`) opens none.
fn count_plan_fault(plan: &[String]) -> Option<String> {
    let mut opened = plan
        .iter()
        .filter(|l| l.starts_with("SEARCH events ") || l.starts_with("SCAN events"))
        .filter(|l| !l.contains("USING COVERING INDEX"))
        .peekable();
    let ok = opened.peek().is_some()
        && opened.all(|l| l.contains("sqlite_autoindex_events_1 (id=?)"))
        && plan
            .iter()
            .any(|l| l.starts_with("SEARCH event_tags ") && l.contains("(name=?"));
    (!ok).then(|| format!("not the intended indexes: {plan:#?}"))
}

/// `(name, the statement in use, its earlier wording, binds, most steps)`.
fn lookups() -> Vec<(&'static str, String, String, Vec<Value>, i32)> {
    // Late in every index order, so a walk to the match is a long one.
    let four: Vec<String> = [ENVELOPES - 1, ENVELOPES - 2, ENVELOPES / 2, 5]
        .map(original)
        .to_vec();
    vec![
        (
            "one original",
            SEALED_TARGET_SQL.into(),
            OLD_SEALED_TARGET_SQL.into(),
            vec![text(&four[0]), text("[]")],
            1_000,
        ),
        (
            "several originals",
            SEALED_TARGETS_SQL.into(),
            OLD_SEALED_TARGETS_SQL.into(),
            vec![json(&four), text("[]"), Value::Integer(9)],
            2_000,
        ),
        (
            "a moderator's deletion",
            SEALED_ENVELOPES_FOR_SQL.into(),
            OLD_SEALED_ENVELOPES_FOR_SQL.into(),
            vec![json(&four)],
            1_000,
        ),
    ]
}

#[test]
fn the_encrypted_post_lookups_probe_only_the_posts_they_find() {
    for statistics in STATISTICS {
        let c = seeded(statistics);
        for (name, sql, old, binds, most) in lookups() {
            let fault = sealed_plan_fault(&plan(&c, &sql, &binds));
            assert_eq!(fault, None, "{name}, statistics {statistics:?}");
            let (now, before) = (steps(&c, &sql, &binds), steps(&c, &old, &binds));
            println!("{name}, statistics {statistics:?}: {before} steps before, {now} now");
            assert!(
                now <= most,
                "{name}, statistics {statistics:?}: {now} steps"
            );
            let found = rows(&c, &sql, &binds);
            assert!(!found.is_empty(), "{name}: the seed has a match");
            assert_eq!(
                found,
                rows(&c, &old, &binds),
                "{name}, statistics {statistics:?}"
            );
        }
    }
}

#[test]
fn the_admin_count_opens_only_expiring_posts() {
    for statistics in STATISTICS {
        let c = seeded(statistics);
        for (since, until) in [(None, None), (Some(1), Some(ENVELOPES as u64))] {
            let q = build_admin_kind_count(42, since, until, NOW);
            let old = old_admin_count(42, since.is_some(), until.is_some());
            let range = values(&q.grouped.params);
            for (name, query, old) in [
                ("count", &q.grouped, &old.0),
                ("expiring", &q.exceptions, &old.1),
            ] {
                let (sql, binds) = (&query.sql, values(&query.params));
                let fault = count_plan_fault(&plan(&c, sql, &binds));
                assert_eq!(fault, None, "{name}, statistics {statistics:?}");
                let (now, before) = (steps(&c, sql, &binds), steps(&c, old, &range));
                println!("{name}, statistics {statistics:?}: {before} steps before, {now} now");
                assert_eq!(rows(&c, sql, &binds), rows(&c, old, &range), "{name}");
            }
            let now = steps(&c, &q.exceptions.sql, &values(&q.exceptions.params));
            assert!(
                now <= 500,
                "expiring, statistics {statistics:?}: {now} steps"
            );
        }
    }
}

/// The checks above notice the plans they are for: without statistics the
/// earlier wording fails every one. (If a newer SQLite plans it well unaided,
/// this is the test that says so; the others still hold.)
#[test]
fn the_earlier_wording_fails_the_plan_checks() {
    let c = seeded(Statistics::None);
    for (name, sql, old, binds, most) in lookups() {
        assert!(
            sealed_plan_fault(&plan(&c, &old, &binds)).is_some(),
            "{name}"
        );
        let (now, before) = (steps(&c, &sql, &binds), steps(&c, &old, &binds));
        assert!(before > most && before > 10 * now, "{name}: {before} {now}");
    }
    let (count, expiring) = old_admin_count(42, false, false);
    for sql in [count, expiring] {
        assert!(count_plan_fault(&plan(&c, &sql, &[])).is_some());
    }
}

/// Every statement that finds encrypted posts by the id of their original:
/// `(name, sql, binds, most steps)`.
fn pinned() -> Vec<(&'static str, &'static str, Vec<Value>, i32)> {
    let four: Vec<String> = [ENVELOPES - 1, ENVELOPES - 2, ENVELOPES / 2, 5]
        .map(original)
        .to_vec();
    let one = || text(&four[0]);
    vec![
        (
            "one original",
            SEALED_TARGET_SQL,
            vec![one(), text("[]")],
            700,
        ),
        (
            "several originals",
            SEALED_TARGETS_SQL,
            vec![json(&four), text("[]"), Value::Integer(9)],
            700,
        ),
        (
            "a moderator's deletion",
            SEALED_ENVELOPES_FOR_SQL,
            vec![json(&four)],
            700,
        ),
        (
            "a member's deletion",
            DELETION_TARGETS_CLASSIFY_SQL,
            vec![json(&four), text("member")],
            700,
        ),
        (
            "a topic's root",
            RESOLVE_ROOT_SQL,
            vec![one(), Value::Integer(RESOLVE_LIMIT), Value::Integer(65_536)],
            700,
        ),
    ]
}

/// `sqlite_stat1` and `sqlite_stat4` as `ANALYZE` left them.
type Taken = [Vec<Row>; 2];

/// The statistics of small relays: of each a few posts, the numbers `ANALYZE`
/// writes. Some hold tag rows whose event is gone, or the same row twice, as
/// the index table of an older relay may.
fn early_statistics(rounds: impl IntoIterator<Item = u64>) -> Vec<Taken> {
    let c = deployed();
    let names = ["e", "zk", "sealed", "t", "p", "expiration"];
    let mut taken = Vec::new();
    for round in rounds {
        let mut rng = Rng(round * 1_000_003);
        c.execute_batch(
            "DELETE FROM events; DELETE FROM event_tags; DELETE FROM whitelist; \
             DELETE FROM pubkey_aliases; DELETE FROM deleted_events",
        )
        .unwrap();
        if rng.chance(70) {
            seed_people(&c);
        }
        let posts = *rng.pick(&[1, 2, 3, 4, 6, 9, 15, 25, 40, 80]);
        let values = *rng.pick(&[1, 2, 5, 50, 1_000]);
        for i in 0..posts {
            let (kind, tags) = if round % 7 == 3 {
                // Every post with the same single tag.
                (*rng.pick(&[42, 7, 1]), serde_json::json!([["t", "same"]]))
            } else if round % 2 == 0 {
                // Sealed posts as they are written.
                let tags = serde_json::json!([
                    ["e", format!("channel{}", i % values)],
                    ["zk", "zone0", "1"],
                    ["sealed", original(i), "1"]
                ]);
                (42, tags)
            } else {
                let mut tags: Vec<[String; 2]> = Vec::new();
                for _ in 0..*rng.pick(&[0, 1, 2, 3, 5, 12]) {
                    let name = if rng.chance(80) {
                        (*rng.pick(&names)).to_string()
                    } else {
                        format!("name{}", rng.below(values))
                    };
                    tags.push([name, format!("v{}", rng.below(values))]);
                }
                (*rng.pick(&[42, 42, 7, 1]), serde_json::json!(tags))
            };
            put(&c, &format!("early{i}"), "admin", i as i64, kind, &tags);
            if rng.chance(20) {
                c.execute(
                    "INSERT INTO deleted_events VALUES (?1, 'admin', 1)",
                    [original(i)],
                )
                .unwrap();
            }
        }
        for _ in 0..*rng.pick(&[0, 0, 0, 1, 2, 3]) {
            c.execute_batch(
                "INSERT INTO event_tags (event_id, name, value, created_at) \
                 SELECT event_id, name, value, created_at FROM event_tags",
            )
            .unwrap();
        }
        c.execute_batch("ANALYZE").unwrap();
        taken.push(["1", "4"].map(|n| rows(&c, &format!("SELECT * FROM sqlite_stat{n}"), &[])));
    }
    taken
}

/// Have the planner of `c` believe `taken`; without the samples of
/// `sqlite_stat4` it plans as a SQLite built without them does.
fn believe(c: &Connection, taken: &Taken, samples: bool) {
    c.execute_batch("DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4")
        .unwrap();
    for (into, from) in ["1", "4"].iter().zip(taken) {
        if *into == "4" && !samples {
            continue;
        }
        for row in from {
            let marks = vec!["?"; row.len()].join(", ");
            c.prepare_cached(&format!("INSERT INTO sqlite_stat{into} VALUES ({marks})"))
                .unwrap()
                .execute(params_from_iter(row))
                .unwrap();
        }
    }
    // Reads the tables just written; analyses nothing.
    c.execute_batch("ANALYZE sqlite_schema").unwrap();
}

/// A grown relay whose planner can be made to `believe` other statistics.
fn grown() -> Connection {
    let c = seeded(Statistics::None);
    c.execute_batch(
        "INSERT INTO deleted_events SELECT 'gone' || id, 'member', 1 FROM events; ANALYZE",
    )
    .unwrap();
    c
}

/// Whatever the statistics were taken on, each lookup reads the posts it finds
/// and no others.
#[test]
fn no_statistics_make_an_encrypted_post_lookup_walk() {
    lookups_hold_under(TELLING);
}

#[test]
#[ignore = "the long run of the test above"]
fn no_statistics_make_an_encrypted_post_lookup_walk_at_length() {
    lookups_hold_under(0..600);
}

/// Rounds of [`early_statistics`] that between them need every part that fixes
/// a plan (`every_part_that_fixes_a_plan_is_needed`).
const TELLING: [u64; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 136, 359];

fn lookups_hold_under(rounds: impl IntoIterator<Item = u64>) {
    let c = grown();
    let taken = early_statistics(rounds);
    let sets = taken.len();
    let mut misled = 0;
    let mut most_steps = 0;
    for taken in taken {
        for samples in [true, false] {
            believe(&c, &taken, samples);
            for (name, sql, binds, most) in pinned() {
                let now = steps(&c, sql, &binds);
                assert!(
                    now <= most,
                    "{name}, samples {samples}: {now} steps\n{:#?}\n{:#?}",
                    plan(&c, sql, &binds),
                    taken[0]
                );
                most_steps = most_steps.max(now);
            }
            let old = plan(&c, OLD_SEALED_TARGET_SQL, &[text(""), text("[]")]);
            misled += usize::from(sealed_plan_fault(&old).is_some());
        }
    }
    println!(
        "{sets} sets: at most {most_steps} steps; the earlier wording is misled {misled} times"
    );
    assert!(misled > sets, "these statistics mislead little: {misled}");
}

/// The plain case: `ANALYZE` ran when the relay held its first few encrypted
/// posts, which are still there, and the rest came later.
#[test]
fn statistics_of_the_first_posts_do_not_make_a_lookup_walk() {
    for posts in 1..=8 {
        let c = seeded(Statistics::First(posts));
        for (name, sql, binds, most) in pinned() {
            let now = steps(&c, sql, &binds);
            println!("{name}, statistics of {posts}: {now} steps");
            assert!(now <= most, "{name}, statistics of {posts}: {now} steps");
        }
        if posts <= 5 {
            let old = plan(&c, OLD_SEALED_TARGET_SQL, &[text(""), text("[]")]);
            assert!(sealed_plan_fault(&old).is_some(), "{posts}: {old:#?}");
        }
    }
}

/// The names of the indexes `sql` asks for that a migration creates, not the
/// table itself.
fn indexes_named(sql: &str) -> BTreeSet<&str> {
    sql.split("INDEXED BY ")
        .skip(1)
        .map(|rest| rest.split_whitespace().next().unwrap())
        .filter(|name| !name.starts_with("sqlite_autoindex_"))
        .collect()
}

/// Without an index it names a lookup fails; none answers as if there were
/// nothing to find. What each failure becomes:
///
/// - one original: `TargetLookupError::Unavailable`, so the reply, edit,
///   reaction, comment or report is refused, an admin's too, and a stored
///   reaction is shown to its author and admins only;
/// - several originals: nothing is remembered, and each is looked up alone;
/// - a member's deletion: `member_deletion_gate` refuses;
/// - a moderator's deletion: refused before anything is stored (below);
/// - a topic's root: `Refusal::Unavailable`;
/// - what is named by address: as one original.
#[test]
fn a_lookup_fails_when_an_index_it_names_is_missing() {
    let lookups: Vec<(&str, &str)> = pinned()
        .into_iter()
        .map(|(name, sql, _, _)| (name, sql))
        .chain([
            ("an address", TARGET_BY_ADDRESS_SQL),
            ("an author's list", TARGET_BY_AUTHOR_SQL),
            ("a page of addresses", TARGETS_BY_ADDRESS_SQL),
            ("a page of authors' lists", TARGETS_BY_AUTHOR_SQL),
        ])
        .collect();
    let all: BTreeSet<&str> = lookups
        .iter()
        .flat_map(|(_, sql)| indexes_named(sql))
        .collect();
    assert_eq!(all, crate::NAMED_INDEXES.map(|(name, _)| name).into());

    for (dropped, repair) in crate::NAMED_INDEXES {
        let c = seeded(Statistics::None);
        assert_eq!(missing(&c), None);
        c.execute_batch(&format!("DROP INDEX {dropped}")).unwrap();
        let line = missing(&c).unwrap();
        assert!(
            line.contains(&format!("missing index {dropped}:")) && line.ends_with(repair),
            "{line}"
        );
        for (name, sql) in &lookups {
            let failure = c.prepare(sql).err().map(|e| e.to_string());
            assert_eq!(
                failure.is_some_and(|e| e.contains(&format!("no such index: {dropped}"))),
                indexes_named(sql).contains(dropped),
                "{name}, without {dropped}"
            );
        }
        // The moderator reads a refusal, not a deletion that only looks done.
        if indexes_named(SEALED_ENVELOPES_FOR_SQL).contains(dropped) {
            let found = c.prepare(SEALED_ENVELOPES_FOR_SQL).map(|_| Vec::new());
            assert_eq!(
                sealed_copies_or_refusal(found.map_err(|e| e.to_string())),
                Err(DELETE_LOOKUP_REFUSAL)
            );
        }
        c.execute_batch(repair).unwrap();
        assert_eq!(missing(&c), None);
    }
}

/// What the relay's log and the runbook tell an operator to run is what the
/// migration has, and the runbook's check is the relay's own.
#[test]
fn the_repair_given_to_operators_is_the_migrations_own() {
    let of = |migration: &'static str| {
        let lines = migration.lines();
        lines.filter(|l| l.starts_with("CREATE INDEX"))
    };
    let created: Vec<&str> = of(include_str!("../../migrations/0004_event_tags.sql"))
        .chain(
            of(include_str!("../../migrations/0009_events.sql"))
                .filter(|l| l.contains(" idx_events_replaceable ")),
        )
        .collect();
    assert_eq!(created, crate::NAMED_INDEXES.map(|(_, sql)| sql));

    let runbook =
        include_str!("../../../../docs/runbooks/applying-pending-relay-schema-changes.md");
    for text in [&[crate::NAMED_INDEXES_SQL][..], &created].concat() {
        assert_eq!(runbook.matches(text).count(), 1, "{text}");
    }
}

/// A copy stored between the look before the deletion and the deletion itself
/// goes too; a second look that fails leaves the first one's.
#[test]
fn a_copy_stored_while_a_deletion_is_under_way_is_found() {
    let copy = |id: &str| SealedCopy {
        id: id.into(),
        pubkey: "admin".into(),
    };
    let first = [copy("a")];
    let later = Ok(vec![copy("a"), copy("b")]);
    assert_eq!(with_later_copies(&first, later), [copy("a"), copy("b")]);
    assert_eq!(with_later_copies(&first, Err("busy".into())), first);
    assert_eq!(with_later_copies(&first, Ok(vec![])), first);
}

/// The operator's line for the indexes `c` has.
fn missing(c: &Connection) -> Option<String> {
    let found = rows(c, crate::NAMED_INDEXES_SQL, &[]);
    let names: Vec<String> = found
        .into_iter()
        .map(|r| match &r[0] {
            Value::Text(name) => name.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    crate::missing_index_line(&names)
}

/// The handler looks for the encrypted copies, and refuses, before it spends an
/// approval or stores the kind-5; the deletion then uses what was found, and
/// what a second look adds (run in `scripts/tests/relay-handlers-local-relay.sh`).
#[test]
fn a_moderators_deletion_is_refused_before_anything_is_stored() {
    let src: String = include_str!("nip_handlers.rs").split_whitespace().collect();
    let at = |text: &str| src.find(text).unwrap_or_else(|| panic!("{text}"));
    let looked_up = at("sealed_copies_or_refusal(self.sealed_copies(&event).await");
    let refused =
        at("Err(reason)=>{Self::send_ok(ws,&event.id,false,reason);return;}}}else{Vec::new()};");
    let claimed = at(".claim_kanban_approval(entry,");
    let stored = at("None=>self.save_event(&event,treatment).await,");
    let deleted = at("self.process_deletion(&event,can_delete_any,&sealed_copies).await;");
    assert!(looked_up < refused && refused < claimed);
    assert!(claimed < stored && stored < deleted);
    let again = at("letlater=self.sealed_copies(deletion_event).await");
    let used = at("delete_sealed_envelopes(&db,&with_later_copies(sealed_copies,later),now)");
    assert!(again < used);
}

/// What fixes the plans above is needed, each part of it: without any one,
/// some statistics bring a walk back.
///
/// This is a test of SQLite, not of the relay. If it alone fails after an
/// upgrade of SQLite, no lookup is slower: that version no longer needs the
/// part named. Drop the part (and its case here) only once the SQLite that D1
/// runs does not need it either; until then drop the case alone, or the whole
/// test. `no_statistics_make_an_encrypted_post_lookup_walk` is the one to keep.
#[test]
fn every_part_that_fixes_a_plan_is_needed() {
    let c = grown();
    let taken = early_statistics(TELLING);
    for (name, sql, binds, most) in pinned() {
        for (part, without) in without_each_part(sql) {
            let walks = taken.iter().any(|t| {
                [false, true].into_iter().any(|samples| {
                    believe(&c, t, samples);
                    steps(&c, &without, &binds) > most
                })
            });
            assert!(walks, "{name}: this SQLite does not need {part}");
        }
    }
    // The admin count's `CROSS JOIN` (posts newer than any the statistics saw:
    // SQLite expects next to none).
    let q = build_admin_kind_count(42, Some(2_100), None, NOW);
    let c = seeded(Statistics::ManyExpiring);
    for q in [&q.grouped, &q.exceptions] {
        let (sql, binds) = (&q.sql, values(&q.params));
        assert_eq!(count_plan_fault(&plan(&c, sql, &binds)), None, "{sql}");
        assert_eq!(sql.matches("CROSS JOIN").count(), 1, "{sql}");
        let without = sql.replace("CROSS JOIN", "JOIN");
        assert!(
            count_plan_fault(&plan(&c, &without, &binds)).is_some(),
            "the admin count: this SQLite does not need CROSS JOIN: {sql}"
        );
    }
}

/// `sql` with one thing that fixes its plan taken out, for each: every
/// `INDEXED BY`, every `CROSS`, and the table `w` that has no statistics.
fn without_each_part(sql: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (at, _) in sql.match_indices("INDEXED BY ") {
        let end = at + "INDEXED BY ".len();
        let index = sql[end..].split_whitespace().next().unwrap();
        let without = format!("{}{}", &sql[..at], &sql[end + index.len()..]);
        out.push((format!("INDEXED BY {index} at {at}"), without));
    }
    for (at, _) in sql.match_indices("CROSS JOIN ") {
        let without = format!("{}{}", &sql[..at], &sql[at + "CROSS ".len()..]);
        out.push((format!("CROSS JOIN at {at}"), without));
    }
    for value in ["?1", "j.value"] {
        let w = format!("(SELECT {value} AS value) w");
        if let Some((before, after)) = sql.split_once(&w) {
            let after = after.trim_start().strip_prefix("CROSS JOIN ").unwrap();
            let without = format!("{before}{}", after.replacen("w.value", value, 1));
            out.push((w, without));
        }
    }
    assert!(!out.is_empty());
    out
}

// ---------------------------------------------------------------------------
// The same answers
// ---------------------------------------------------------------------------

/// SplitMix64: the same databases on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

/// The original ids in play: few, so that envelopes share them.
fn originals() -> Vec<String> {
    let mut ids: Vec<String> = (0..5).map(|i| format!("{i:x}").repeat(64)).collect();
    ids.push(String::new());
    ids.push("A".repeat(64));
    ids
}

/// `expiration` values, usual and odd: what `u64::from_str` makes of each is
/// the rule (`NOW` is 1800000000).
const EXPIRATIONS: [&str; 30] = [
    "1",
    "0",
    "1799999999",
    "1800000000",
    "1800000001",
    "9999999999",
    "0001",
    "0009999999999",
    "+1",
    "+9999999999",
    "+",
    "++1",
    "-1",
    "",
    " 1",
    "1 ",
    "1.5",
    "1e3",
    "0x1",
    "soon",
    "2020-01-01T00:00:00Z",
    "1\u{0}",
    "+1\u{0}",
    "\u{0}1",
    "+\u{0}1",
    "\u{0}+1",
    "1\u{0}1",
    "+1\u{0}1",
    "18446744073709551615",
    "99999999999999999999999999",
];

fn random_tags(rng: &mut Rng) -> serde_json::Value {
    let ids = originals();
    let mut tags = Vec::new();
    if rng.chance(90) {
        let channel = *rng.pick(&["locked", "public", "unbound"]);
        tags.push(serde_json::json!(["e", channel, "", "root"]));
    }
    for _ in 0..*rng.pick(&[0, 1, 1, 1, 1, 2, 3]) {
        let id = rng.pick(&ids);
        tags.push(match rng.below(12) {
            0 => serde_json::json!(["sealed", id]),
            1 => serde_json::json!(["sealed", id, ""]),
            2 => serde_json::json!(["sealed", id, "v1"]),
            3 => serde_json::json!(["sealed", id, 1]),
            4 => serde_json::json!(["sealed"]),
            _ => serde_json::json!(["sealed", id, "1"]),
        });
    }
    for _ in 0..*rng.pick(&[0, 1, 1, 1, 2, 3]) {
        tags.push(match rng.below(8) {
            0 => serde_json::json!(["zk"]),
            1 => serde_json::json!(["ZK", "zone2", "1"]),
            _ => serde_json::json!(["zk", *rng.pick(&["zone1", "zone2"]), "1", "pk"]),
        });
    }
    for _ in 0..*rng.pick(&[0, 0, 0, 1, 2]) {
        let when = *rng.pick(&EXPIRATIONS);
        tags.push(serde_json::json!(["expiration", when]));
    }
    for i in (1..tags.len()).rev() {
        tags.swap(i, rng.below(i + 1));
    }
    serde_json::Value::Array(tags)
}

/// A small database of arbitrary events, some deleted again, and tag rows
/// that no longer match their event (the index table is a copy: a repeat, a
/// row whose event is gone, an event whose `zk` or `sealed` row is missing).
fn random_db(rng: &mut Rng, size: usize) -> Connection {
    let c = deployed();
    seed_people(&c);
    c.execute_batch("BEGIN").unwrap();
    for i in 0..size {
        let kind = *rng.pick(&[42, 42, 42, 42, 42, 42, 40, 1, 7]);
        let signer = *rng.pick(&SIGNERS);
        let tags = random_tags(rng);
        put(
            &c,
            &format!("ev{i}"),
            signer,
            rng.below(8) as i64,
            kind,
            &tags,
        );
    }
    for i in 0..size {
        let id = format!("ev{i}");
        if rng.chance(10) {
            c.execute("DELETE FROM events WHERE id = ?1", [&id])
                .unwrap();
        }
        if rng.chance(10) {
            let name = *rng.pick(&["zk", "sealed", "expiration"]);
            c.execute(
                "DELETE FROM event_tags WHERE event_id = ?1 AND name = ?2",
                [&id, name],
            )
            .unwrap();
        }
        if rng.chance(15) {
            let name = *rng.pick(&["zk", "sealed", "expiration"]);
            let value = rng.pick(&originals()).clone();
            for _ in 0..1 + rng.below(2) {
                c.execute(
                    "INSERT INTO event_tags (event_id, name, value) VALUES (?1, ?2, ?3)",
                    [&id, name, &value],
                )
                .unwrap();
            }
        }
    }
    c.execute_batch("COMMIT").unwrap();
    c
}

/// What the read gate concludes for a reaction on `original`, for each kind of
/// reader, from the envelopes a lookup found (as `reference_target_channels`
/// and `resolve_reference_scope` do).
fn who_may_read(envelopes: &[Row]) -> Vec<(&'static str, bool)> {
    let zones = ZoneConfig::from_json(
        r#"[{"id":"zone2","required_cohorts":["m"],"visibility":"locked","encrypted":true},
            {"id":"pub","required_cohorts":[],"visibility":"public"}]"#,
    );
    let events: Vec<NostrEvent> = envelopes
        .iter()
        .map(|r| match (&r[0], &r[4]) {
            (Value::Text(id), Value::Text(tags)) => NostrEvent {
                id: id.clone(),
                pubkey: String::new(),
                created_at: 0,
                kind: 42,
                tags: serde_json::from_str(tags).unwrap_or_default(),
                content: String::new(),
                sig: String::new(),
            },
            other => panic!("{other:?}"),
        })
        .collect();
    let scope = if events.is_empty() || events.len() > MAX_REFERENCE_TARGETS {
        RefScope::Unknown
    } else {
        match target_shape(&events) {
            Err(()) => RefScope::Unknown,
            Ok(shape) => {
                let bound: Vec<Limit> = shape
                    .channels
                    .iter()
                    .filter_map(|c| match c.as_str() {
                        "locked" => Some("zone2".into()),
                        "public" => Some("pub".into()),
                        _ => None,
                    })
                    .collect();
                if bound.is_empty() {
                    RefScope::Unscoped
                } else {
                    RefScope::Within(bound)
                }
            }
        }
    };
    let viewer = |key: Option<&str>, cohorts: &[&str], admin: bool| ViewerContext {
        session_pubkey: key.map(String::from),
        access_pubkey: key.map(String::from),
        is_admin: admin,
        viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
        viewer_is_admin: admin,
        recipient_keys: vec![],
    };
    [
        ("zone member", viewer(Some("member"), &["m"], false), false),
        ("other member", viewer(Some("other"), &["x"], false), false),
        // A suspended or expired member resolves to no cohorts.
        ("no cohorts", viewer(Some("lapsed"), &[], false), false),
        ("the author", viewer(Some("author"), &[], false), true),
        ("admin", viewer(Some("admin"), &[], true), false),
        ("nobody", viewer(None, &[], false), false),
    ]
    .into_iter()
    .map(|(who, ctx, author)| {
        let read = reference_read_decision(&scope, &zones, &ctx, author);
        (who, !matches!(read, ReadDecision::Withhold))
    })
    .collect()
}

/// How often the interesting cases came up, so that agreement means something.
#[derive(Debug, Default)]
struct Seen {
    comparisons: usize,
    matched: usize,
    matched_several: usize,
    refused_for_zk: usize,
    allowed: BTreeSet<&'static str>,
    refused: BTreeSet<&'static str>,
    signers: BTreeSet<String>,
    expiring: usize,
    expired: usize,
    /// Members' deletions refused because the target is an encrypted post's
    /// original, and those decided otherwise.
    deletion_sealed: usize,
    deletion_other: usize,
    /// Topic roots found under their own id, and under their original's.
    roots_by_id: usize,
    roots_by_original: usize,
}

/// What the member kind-5 gate says of one classified target.
fn member_verdict(row: &Row) -> Option<&'static str> {
    let string = |i: usize| match &row[i] {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    };
    let number = |i: usize| match row[i] {
        Value::Integer(n) => Some(n as f64),
        _ => None,
    };
    let row = DeletionTargetRow {
        target: string(0).unwrap(),
        pubkey: string(1),
        kind: number(2),
        tags: string(3),
        sealed: number(4).unwrap(),
        tombstoned: number(5).unwrap(),
    };
    member_deletion_refusal(&[classify_member_target(&row)], None)
}

/// The event a row of the companion holds; `None` when its tags are not the
/// JSON the relay writes, as `EventRow::into_nostr_event`.
fn event(row: &Row) -> Option<NostrEvent> {
    let Value::Text(tags) = &row[4] else {
        return None;
    };
    Some(NostrEvent {
        id: String::new(),
        pubkey: String::new(),
        created_at: 0,
        kind: 42,
        tags: serde_json::from_str(tags).ok()?,
        content: String::new(),
        sig: String::new(),
    })
}

fn first_int(c: &Connection, sql: &str, binds: &[Value]) -> u64 {
    match rows(c, sql, binds)[0].last() {
        Some(Value::Integer(n)) => *n as u64,
        other => panic!("{other:?}"),
    }
}

/// What an admin is told, `(count, cut)`, as `count_admin_kind` finds it.
fn admin_answer(c: &Connection, kind: u64, since: Option<u64>, until: Option<u64>) -> (u64, bool) {
    let q = build_admin_kind_count(kind, since, until, NOW);
    let found = rows(c, &q.exceptions.sql, &values(&q.exceptions.params));
    let (found, cut) = cut_rows(found);
    let live = found.iter().filter(|r| event(r).is_some()).count() as u64;
    let never = first_int(c, &q.grouped.sql, &values(&q.grouped.params));
    (never + live, cut)
}

/// What an admin was told by the earlier wording, which cut before the expired
/// were dropped.
fn old_admin_answer(c: &Connection, kind: u64, since: Option<u64>, until: Option<u64>) -> u64 {
    let (count, expiring) = old_admin_count(kind, since.is_some(), until.is_some());
    let binds: Vec<Value> = [since, until]
        .into_iter()
        .flatten()
        .map(|t| Value::Integer(t as i64))
        .collect();
    let sql = format!("{expiring} LIMIT {MAX_ROWS_PER_FRAME}");
    let live = rows(c, &sql, &binds)
        .iter()
        .filter_map(event)
        .filter(|e| !nip40_expired(e, NOW))
        .count() as u64;
    first_int(c, &count, &binds) + live
}

/// Every statement against its earlier wording, for the originals `ids`.
fn compare(c: &Connection, ids: &[String], rng: &mut Rng, seen: &mut Seen) {
    let same = |sql: &str, old: &str, binds: &[Value], seen: &mut Seen| -> Vec<Row> {
        let now = rows(c, sql, binds);
        assert_eq!(now, rows(c, old, binds), "{sql}\n{binds:?}");
        seen.comparisons += 1;
        now
    };

    for trusted in ["[]", r#"["listed"]"#, r#"["listed","demoted","stranger"]"#] {
        for id in ids {
            let binds = [text(id), text(trusted)];
            let found = same(SEALED_TARGET_SQL, OLD_SEALED_TARGET_SQL, &binds, seen);
            seen.matched += usize::from(!found.is_empty());
            seen.matched_several += usize::from(found.len() > 1);
            for row in &found {
                if let Value::Text(signer) = &row[1] {
                    seen.signers.insert(signer.clone());
                }
            }
            // Envelopes that only the `zk` check keeps out.
            let unguarded = OLD_SEALED_TARGET_SQL.replace("AND z.name = 'zk'", "");
            seen.refused_for_zk += rows(c, &unguarded, &binds).len() - found.len();

            let readers = who_may_read(&found);
            assert_eq!(
                readers,
                who_may_read(&rows(c, OLD_SEALED_TARGET_SQL, &binds))
            );
            for (who, may) in readers {
                if may {
                    seen.allowed.insert(who);
                } else {
                    seen.refused.insert(who);
                }
            }
        }
        for cap in [1, 2, MAX_REFERENCE_TARGETS as i64 + 1] {
            let some: Vec<String> = (0..rng.below(6)).map(|_| rng.pick(ids).clone()).collect();
            for wanted in [ids, &some[..]] {
                let binds = [json(wanted), text(trusted), Value::Integer(cap)];
                same(SEALED_TARGETS_SQL, OLD_SEALED_TARGETS_SQL, &binds, seen);
            }
        }
    }
    let some: Vec<String> = (0..rng.below(6)).map(|_| rng.pick(ids).clone()).collect();
    for wanted in [ids, &some[..]] {
        same(
            SEALED_ENVELOPES_FOR_SQL,
            OLD_SEALED_ENVELOPES_FOR_SQL,
            &[json(wanted)],
            seen,
        );
        // Whether a member's deletion is accepted, for each member and target.
        for signer in SIGNERS {
            let binds = [json(wanted), text(signer)];
            let old = OLD_DELETION_TARGETS_CLASSIFY_SQL;
            for row in same(DELETION_TARGETS_CLASSIFY_SQL, old, &binds, seen) {
                let verdict = member_verdict(&row);
                seen.deletion_sealed += usize::from(verdict == Some(DELETE_SEALED_REFUSAL));
                seen.deletion_other += usize::from(verdict != Some(DELETE_SEALED_REFUSAL));
            }
        }
    }
    // The stored events' own ids too: a root may be asked for by either.
    let stored = rows(c, "SELECT id FROM events ORDER BY id LIMIT 5", &[]);
    for id in ids.iter().map(text).chain(stored.into_iter().flatten()) {
        for longest in [40, 65_536] {
            // Uncut: which rows a cut keeps is not said by either wording.
            let binds = [id.clone(), Value::Integer(-1), Value::Integer(longest)];
            for row in same(RESOLVE_ROOT_SQL, OLD_RESOLVE_ROOT_SQL, &binds, seen) {
                let named = row[0] == id;
                seen.roots_by_id += usize::from(named);
                seen.roots_by_original += usize::from(!named);
            }
        }
    }
    for kind in [40, 42] {
        for (since, until) in [
            (None, None),
            (Some(rng.below(9) as u64), None),
            (None, Some(rng.below(9) as u64)),
            (Some(rng.below(5) as u64), Some(rng.below(9) as u64)),
        ] {
            let q = build_admin_kind_count(kind, since, until, NOW);
            let range = values(&q.grouped.params);
            let old = old_admin_count(kind, since.is_some(), until.is_some());
            same(&q.grouped.sql, &old.0, &range, seen);

            // The earlier companion returned the expired too, for Rust to drop.
            let now = rows(c, &q.exceptions.sql, &values(&q.exceptions.params));
            let (expired, live): (Vec<Row>, Vec<Row>) = rows(c, &old.1, &range)
                .into_iter()
                .partition(|r| event(r).is_some_and(|e| nip40_expired(&e, NOW)));
            let readable = |rows: &[Row]| -> Vec<Row> {
                let read = rows.iter().filter(|r| event(r).is_some());
                read.cloned().collect()
            };
            assert_eq!(
                readable(&now),
                readable(&live),
                "{kind} {since:?} {until:?}"
            );
            seen.comparisons += 1;
            seen.expired += expired.len();
            seen.expiring += now.len();
            assert_eq!(
                admin_answer(c, kind, since, until),
                (old_admin_answer(c, kind, since, until), false)
            );
        }
    }
}

/// The edge cases, written out: `(name, tags, whether it is an envelope of the
/// original)`. `{o}` stands for the post's own original id.
const EDGE_CASES: [(&str, &str, bool); 16] = [
    ("one envelope", r#"["zk","z"],["sealed","{o}","1"]"#, true),
    ("no zk tag", r#"["sealed","{o}","1"]"#, false),
    (
        "zk in capitals",
        r#"["ZK","z"],["sealed","{o}","1"]"#,
        false,
    ),
    ("zk without a value", r#"["zk"],["sealed","{o}","1"]"#, true),
    (
        "several zk tags",
        r#"["zk","a"],["zk","b"],["zk","a"],["sealed","{o}","1"]"#,
        true,
    ),
    (
        "several sealed tags",
        r#"["zk","z"],["sealed","{o}","1"],["sealed","{o}","2"],["sealed","x","1"]"#,
        true,
    ),
    (
        "several of both",
        r#"["sealed","x","1"],["zk","a"],["sealed","{o}","1"],["zk","b"]"#,
        true,
    ),
    (
        "several sealed, no zk",
        r#"["sealed","{o}","1"],["sealed","x","1"]"#,
        false,
    ),
    (
        "malformed version",
        r#"["zk","z"],["sealed","{o}","v1"]"#,
        false,
    ),
    ("no version", r#"["zk","z"],["sealed","{o}"]"#, false),
    (
        "expired",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","1"]"#,
        true,
    ),
    (
        "expires later",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","9999999999"]"#,
        true,
    ),
    (
        "two expirations",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","1"],["expiration","2"]"#,
        true,
    ),
    (
        "tag rows twice",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","1"]"#,
        true,
    ),
    (
        "deleted",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","1"]"#,
        false,
    ),
    (
        "another kind",
        r#"["zk","z"],["sealed","{o}","1"],["expiration","1"]"#,
        false,
    ),
];

/// The signers the relay trusts without an operator's list.
const TRUSTED: [&str; 4] = ["admin", "admin-suspended", "admin-expired", "old-admin"];

/// Every edge case by every signer, each asked for by name: no seed decides
/// what is covered. The answers are also stated, not only compared.
#[test]
fn every_edge_case_by_every_signer_is_answered_as_before() {
    let c = deployed();
    seed_people(&c);
    let mut rng = Rng(1);
    let mut seen = Seen::default();
    let mut both = |c: &Connection, ids: &[String]| {
        // Planner statistics go, and the ones already loaded with them.
        c.execute_batch("ANALYZE; DELETE FROM sqlite_stat1; ANALYZE sqlite_schema")
            .unwrap();
        compare(c, ids, &mut rng, &mut seen);
        c.execute_batch("ANALYZE").unwrap();
        compare(c, ids, &mut rng, &mut seen);
    };
    let sealed = |o: &str| {
        let tags = format!(r#"[["e","locked","","root"],["zk","z"],["sealed","{o}","1"]]"#);
        serde_json::from_str::<serde_json::Value>(&tags).unwrap()
    };

    // An empty relay, then one post.
    both(&c, &originals());
    put(&c, "only", "admin", 1, 42, &sealed("only-original"));
    both(&c, &["only-original".into(), "absent".into()]);

    let mut ids = Vec::new();
    for (case, tags, _) in EDGE_CASES {
        for signer in SIGNERS {
            let id = format!("{case} by {signer}");
            let o = format!("original: {id}");
            let tags = tags.replace("{o}", &o);
            let tags = format!(r#"[["e","locked","","root"],{tags}]"#);
            let tags = serde_json::from_str(&tags).unwrap();
            let kind = if case == "another kind" { 1 } else { 42 };
            put(&c, &id, signer, 5, kind, &tags);
            match case {
                "deleted" => c.execute("DELETE FROM events WHERE id = ?1", [&id]),
                "tag rows twice" => c.execute(
                    "INSERT INTO event_tags (event_id, name, value, created_at) \
                     SELECT event_id, name, value, created_at FROM event_tags WHERE event_id = ?1",
                    [&id],
                ),
                _ => Ok(0),
            }
            .unwrap();
            ids.push(o);
        }
    }
    // One original sealed once by everyone, and one sealed too often to place.
    for signer in SIGNERS {
        put(
            &c,
            &format!("shared by {signer}"),
            signer,
            5,
            42,
            &sealed("shared"),
        );
    }
    for i in 0..=MAX_REFERENCE_TARGETS {
        put(
            &c,
            &format!("crowd {i}"),
            "admin",
            5,
            42,
            &sealed("crowded"),
        );
    }
    ids.extend(["shared".into(), "crowded".into()]);
    both(&c, &ids);

    for (case, _, envelope) in EDGE_CASES {
        for signer in SIGNERS {
            let o = format!("original: {case} by {signer}");
            for (list, listed) in [("[]", false), (r#"["listed"]"#, signer == "listed")] {
                let mut found = rows(&c, SEALED_TARGET_SQL, &[text(&o), text(list)]);
                // A repeated tag row repeats the post, as it always did.
                found.dedup();
                let expected = envelope && (listed || TRUSTED.contains(&signer));
                assert_eq!(found.len(), usize::from(expected), "{o}, {list}");
                // Placed, it is for those who may read its zone; unplaced, for
                // its author and admins.
                let readers: Vec<&str> = who_may_read(&found)
                    .into_iter()
                    .filter_map(|(who, may)| may.then_some(who))
                    .collect();
                let expected = if expected {
                    ["zone member", "admin"]
                } else {
                    ["the author", "admin"]
                };
                assert_eq!(readers, expected, "{o}, {list}");
            }
            // The deletion lookup leaves the author to its caller.
            let binds = [json(std::slice::from_ref(&o))];
            let found = rows(&c, SEALED_ENVELOPES_FOR_SQL, &binds);
            assert_eq!(found.len(), usize::from(envelope), "{o}, deletion");
        }
    }
    let found = |o: &str| rows(&c, SEALED_TARGET_SQL, &[text(o), text("[]")]).len();
    assert_eq!(found("shared"), TRUSTED.len());
    assert_eq!(found("crowded"), MAX_REFERENCE_TARGETS + 1);

    // Three cases have expired, one expires later.
    let signers = SIGNERS.len() as u64;
    let q = build_admin_kind_count(42, None, None, NOW);
    let binds = values(&q.exceptions.params);
    assert_eq!(rows(&c, &q.exceptions.sql, &binds).len() as u64, signers);
    let stored = first_int(&c, "SELECT COUNT(*) FROM events WHERE kind = 42", &[]);
    assert_eq!(
        admin_answer(&c, 42, None, None),
        (stored - 3 * signers, false)
    );
}

/// `databases` generated ones of up to sixty events, compared with and without
/// planner statistics.
fn compare_random(databases: usize) {
    let started = std::time::Instant::now();
    let mut rng = Rng(20_261_223);
    let mut seen = Seen::default();
    for _ in 0..databases {
        let size = rng.below(61);
        let c = random_db(&mut rng, size);
        compare(&c, &originals(), &mut rng, &mut seen);
        c.execute_batch("ANALYZE").unwrap();
        compare(&c, &originals(), &mut rng, &mut seen);
    }
    println!(
        "{databases} databases in {:?}: {seen:#?}",
        started.elapsed()
    );
    // Agreement on nothing would prove nothing.
    for n in [
        seen.matched,
        seen.matched_several,
        seen.refused_for_zk,
        seen.expiring,
        seen.expired,
        seen.deletion_sealed,
        seen.deletion_other,
        seen.roots_by_id,
        seen.roots_by_original,
    ] {
        assert!(n > databases, "{seen:?}");
    }
    // Nobody resolves whom neither the whitelist, an alias nor a list trusts.
    let mut signers: Vec<&str> = TRUSTED.to_vec();
    signers.extend(["listed", "demoted", "stranger"]);
    signers.sort_unstable();
    assert!(seen.signers.iter().eq(signers), "{:?}", seen.signers);
    // Each kind of reader was let in and kept out, but an admin reads all.
    assert_eq!(seen.allowed.len(), 6, "{:?}", seen.allowed);
    assert_eq!(seen.refused.len(), 5, "{:?}", seen.refused);
}

#[test]
fn every_answer_is_the_one_the_earlier_wording_gave() {
    compare_random(100);
}

#[test]
#[ignore = "the long run of the test above: some minutes"]
fn every_answer_is_the_one_the_earlier_wording_gave_at_length() {
    compare_random(1_000);
}

/// Each way of writing an `expiration`, alone and before or after another: SQL
/// leaves out exactly the events `nip40_expired` calls expired.
#[test]
fn sql_reads_an_expiration_as_rust_does() {
    let c = deployed();
    let mut stored = Vec::new();
    let mut add = |tags: serde_json::Value| {
        let id = format!("ev{:04}", stored.len());
        put(&c, &id, "member", 1, 42, &tags);
        stored.push(id);
    };
    for a in EXPIRATIONS {
        add(serde_json::json!([["expiration", a]]));
        // Only the first tag that has a value counts.
        add(serde_json::json!([["expiration"], ["expiration", a]]));
        for b in ["1", "9999999999"] {
            add(serde_json::json!([["expiration", a], ["expiration", b]]));
        }
    }
    add(serde_json::json!([["expiration"]]));
    let q = build_admin_kind_count(42, None, None, NOW);
    let found: Vec<Value> = rows(&c, &q.exceptions.sql, &values(&q.exceptions.params))
        .into_iter()
        .map(|r| r[0].clone())
        .collect();
    let (_, all) = old_admin_count(42, false, false);
    let all = rows(&c, &all, &[]);
    assert_eq!(all.len(), stored.len());
    let live: Vec<Value> = all
        .iter()
        .filter(|r| !nip40_expired(&event(r).unwrap(), NOW))
        .map(|r| r[0].clone())
        .collect();
    assert!(live.len() > 20 && live.len() + 10 < all.len());
    assert_eq!(found, live);
}

/// Beyond the row cap: the expired take no place in it, the answer does not
/// depend on the planner, and one that is cut says so.
#[test]
fn expired_posts_never_crowd_out_the_ones_that_count() {
    let c = deployed();
    let fill = |from: usize, to: usize, when: &str| {
        c.execute_batch("BEGIN").unwrap();
        for i in from..to {
            let tags = serde_json::json!([["e", "channel", "", "root"], ["expiration", when]]);
            // The unexpired are newer the smaller their id: no index has them
            // in id order.
            let at = if when == "1" { i } else { 100_000 - i };
            put(&c, &original(i), "member", at as i64, 42, &tags);
        }
        c.execute_batch("COMMIT").unwrap();
    };
    put(&c, "never", "member", 1, 42, &serde_json::json!([]));
    // The expired come first by age, by id, by value and as stored.
    fill(0, 15_000, "1");
    fill(15_000, 24_000, "9999999999");
    assert_eq!(admin_answer(&c, 42, None, None), (9_001, false));
    assert!(old_admin_answer(&c, 42, None, None) < 9_001);

    let cap = u64::from(MAX_ROWS_PER_FRAME);
    fill(24_000, 25_000, "9999999999");
    assert_eq!(admin_answer(&c, 42, None, None), (cap + 1, false), "full");
    // One more than the cap: a lower bound, and it says so.
    fill(25_000, 25_001, "9999999999");
    let q = build_admin_kind_count(42, None, None, NOW);
    let kept = || cut_rows(rows(&c, &q.exceptions.sql, &values(&q.exceptions.params))).0;
    let first = kept();
    assert_eq!(admin_answer(&c, 42, None, None), (cap + 1, true), "cut");
    c.execute_batch("ANALYZE").unwrap();
    assert_eq!(admin_answer(&c, 42, None, None), (cap + 1, true), "cut");
    assert!(kept() == first, "the same rows are kept");
    let last = first.last().map(|r| r[0].clone());
    assert_eq!(last, Some(text(original(24_999))), "the first by id");
}

#[test]
fn only_a_cut_count_is_called_approximate() {
    assert_eq!(
        count_answer("s", 7, false),
        serde_json::json!(["COUNT", "s", { "count": 7 }])
    );
    assert_eq!(
        count_answer("s", 7, true),
        serde_json::json!(["COUNT", "s", { "count": 7, "approximate": true }])
    );
}
