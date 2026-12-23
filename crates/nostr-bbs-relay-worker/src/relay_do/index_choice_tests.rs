//! The encrypted-post lookups and the admin message count use the index they
//! were written for, and answer exactly what their earlier wording answered.
//!
//! `EXPLAIN QUERY PLAN` calls a walk over every `zk` tag a `SEARCH`, because it
//! does use an index: only the index's name and the columns it seeks on tell it
//! from a probe of one event's tags. So these tests name both, bound the work
//! done on a seeded database, and run with and without `ANALYZE`, since a
//! deployed database may hold no planner statistics.
//!
//! The earlier SQL is kept here, frozen. It is what the answers are compared
//! with, and it shows that the plan check notices the plan it exists for.

use std::collections::BTreeSet;

use nostr_bbs_core::event::NostrEvent;
use rusqlite::{params, params_from_iter, types::Value, Connection, StatementStatus};

use super::filter::{build_admin_kind_count, SqlParam};
use super::nip_handlers::{
    reference_read_decision, ReadDecision, RefScope, ViewerContext, MAX_REFERENCE_TARGETS,
    SEALED_TARGET_SQL,
};
use super::reference_lookup::{target_shape, SEALED_TARGETS_SQL};
use crate::schema_replay_tests::deployed;
use crate::zone_config::ZoneConfig;
use crate::SEALED_ENVELOPES_FOR_SQL;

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

/// An encrypted forum: `ENVELOPES` sealed posts (one tag each of `e`, `zk` and
/// `sealed`; some topics, the rest replies), a few open posts, two of them
/// expiring, and reactions.
fn seeded(analyse: bool) -> Connection {
    let c = deployed();
    seed_people(&c);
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
    if analyse {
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
    for analyse in [false, true] {
        let c = seeded(analyse);
        for (name, sql, old, binds, most) in lookups() {
            let fault = sealed_plan_fault(&plan(&c, &sql, &binds));
            assert_eq!(fault, None, "{name}, ANALYZE {analyse}");
            let (now, before) = (steps(&c, &sql, &binds), steps(&c, &old, &binds));
            println!("{name}, ANALYZE {analyse}: {before} steps before, {now} now");
            assert!(now <= most, "{name}, ANALYZE {analyse}: {now} steps");
            let found = rows(&c, &sql, &binds);
            assert!(!found.is_empty(), "{name}: the seed has a match");
            assert_eq!(found, rows(&c, &old, &binds), "{name}, ANALYZE {analyse}");
        }
    }
}

#[test]
fn the_admin_count_opens_only_expiring_posts() {
    for analyse in [false, true] {
        let c = seeded(analyse);
        for (since, until) in [(None, None), (Some(1), Some(ENVELOPES as u64))] {
            let q = build_admin_kind_count(42, since, until);
            let old = old_admin_count(42, since.is_some(), until.is_some());
            let binds = values(&q.grouped.params);
            for (name, sql, old) in [
                ("count", &q.grouped.sql, &old.0),
                ("expiring", &q.exceptions.sql, &old.1),
            ] {
                let fault = count_plan_fault(&plan(&c, sql, &binds));
                assert_eq!(fault, None, "{name}, ANALYZE {analyse}");
                let (now, before) = (steps(&c, sql, &binds), steps(&c, old, &binds));
                println!("{name}, ANALYZE {analyse}: {before} steps before, {now} now");
                assert_eq!(rows(&c, sql, &binds), rows(&c, old, &binds), "{name}");
            }
            let now = steps(&c, &q.exceptions.sql, &binds);
            assert!(now <= 500, "expiring, ANALYZE {analyse}: {now} steps");
        }
    }
}

/// The checks above notice the plans they are for: without statistics the
/// earlier wording fails every one. (If a newer SQLite plans it well unaided,
/// this is the test that says so; the others still hold.)
#[test]
fn the_earlier_wording_fails_the_plan_checks() {
    let c = seeded(false);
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
        let when = *rng.pick(&["1", "9999999999", "", "soon"]);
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
                let bound: Vec<String> = shape
                    .channels
                    .iter()
                    .filter_map(|c| match c.as_str() {
                        "locked" => Some("zone2".to_string()),
                        "public" => Some("pub".to_string()),
                        _ => None,
                    })
                    .collect();
                if bound.is_empty() {
                    RefScope::Unscoped
                } else {
                    RefScope::Zones(bound)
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
    }
    for kind in [40, 42] {
        for (since, until) in [
            (None, None),
            (Some(rng.below(9) as u64), None),
            (None, Some(rng.below(9) as u64)),
            (Some(rng.below(5) as u64), Some(rng.below(9) as u64)),
        ] {
            let q = build_admin_kind_count(kind, since, until);
            assert_eq!(q.grouped.params, q.exceptions.params);
            let binds = values(&q.grouped.params);
            let (count, expiring) = old_admin_count(kind, since.is_some(), until.is_some());
            same(&q.grouped.sql, &count, &binds, seen);
            seen.expiring += same(&q.exceptions.sql, &expiring, &binds, seen).len();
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

    let count = |sql: &str, what: &str| -> i64 {
        c.query_row(&format!("SELECT {what} FROM ({sql})"), [], |r| r.get(0))
            .unwrap()
    };
    let q = build_admin_kind_count(42, None, None);
    let expiring = 4 * SIGNERS.len() as i64;
    let stored = count("SELECT id FROM events WHERE kind = 42", "COUNT(*)");
    assert_eq!(count(&q.exceptions.sql, "COUNT(*)"), expiring);
    assert_eq!(count(&q.grouped.sql, "n"), stored - expiring);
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
