//! The batched target lookup against SQLite, with the relay's own schema and
//! statements: it answers what the one-at-a-time lookup answers, in a number
//! of statements that does not grow with the number of reactions.

use super::super::nip_handlers::{
    reference_write_rejection, scope_of_targets, RefScope, SEALED_TARGET_SQL, TARGET_BY_ID_SQL,
};
use super::*;
use crate::relay_do::governance_harness::block_on;
use rusqlite::{params, Connection};
use std::cell::Cell;
use TargetLookupError::{Missing, Unavailable};

struct Sqlite {
    c: Connection,
    statements: Cell<usize>,
    /// Fail the n-th statement from now (0: the next one).
    fail_at: Cell<Option<usize>>,
}

const NOTHING: &dyn Fn(&str) -> Option<Placement> = &|_| None;

impl Sqlite {
    fn new() -> Self {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
        c.execute_batch(include_str!("../../migrations/0004_event_tags.sql"))
            .unwrap();
        let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
        for s in crate::PROBE_BLIND_STMTS {
            c.execute_batch(s).unwrap();
        }
        c.execute_batch(
            "CREATE TABLE whitelist (pubkey TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0);
             INSERT INTO whitelist VALUES ('admin', 1), ('member', 0);
             CREATE TABLE pubkey_aliases (old_pubkey TEXT PRIMARY KEY, new_pubkey TEXT NOT NULL);
             CREATE INDEX idx_pubkey_aliases_new ON pubkey_aliases(new_pubkey);
             INSERT INTO pubkey_aliases VALUES ('old-admin', 'admin');",
        )
        .unwrap();
        Self {
            c,
            statements: Cell::new(0),
            fail_at: Cell::new(None),
        }
    }

    fn put(&self, id: &str, pubkey: &str, kind: u64, tags: &[&[&str]]) {
        self.c
            .execute(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
                 VALUES (?1, ?2, 1, ?3, ?4, 'x', 'sig')",
                params![id, pubkey, kind as i64, serde_json::json!(tags).to_string()],
            )
            .unwrap();
    }

    fn post(&self, id: &str, channel: &str) {
        self.put(id, "member", 42, &[&["e", channel, "", "root"]]);
    }

    fn envelope(&self, id: &str, sealer: &str, original: &str, channel: &str) {
        self.put(
            id,
            sealer,
            42,
            &[
                &["e", channel, "", "root"],
                &["zk", "zone2", "1", "pk"],
                &["sealed", original, "1"],
            ],
        );
    }

    fn tick(&self) -> Result<(), TargetLookupError> {
        self.statements.set(self.statements.get() + 1);
        match self.fail_at.get() {
            Some(0) => {
                self.fail_at.set(None);
                Err(Unavailable)
            }
            n => {
                self.fail_at.set(n.map(|n| n - 1));
                Ok(())
            }
        }
    }

    fn rows(&self, sql: &str, binds: &[&dyn rusqlite::ToSql]) -> Vec<TargetRow> {
        let mut st = self.c.prepare(sql).unwrap();
        let has_original = st.column_names().any(|c| c == "original");
        let rows = st
            .query_map(binds, |r| {
                let id: String = r.get("id")?;
                Ok(TargetRow {
                    original: if has_original {
                        r.get("original")?
                    } else {
                        id.clone()
                    },
                    id,
                    kind: r.get::<_, i64>("kind")? as f64,
                    tags: r.get("tags")?,
                })
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    }

    /// The lookup as it was: one id at a time, following one hop.
    fn one_by_one(&self, id: &str, hops: u8) -> Placement {
        let events = |rows: Vec<TargetRow>| -> Vec<NostrEvent> {
            rows.into_iter()
                .filter_map(|r| r.into_target().map(|(_, e)| e))
                .collect()
        };
        self.tick()?;
        let mut found = events(self.rows(TARGET_BY_ID_SQL, &[&id]));
        if found.is_empty() {
            self.tick()?;
            let sql = format!("{SEALED_TARGET_SQL} LIMIT {}", MAX_REFERENCE_TARGETS + 1);
            found = events(self.rows(&sql, &[&id, &"[]"]));
            if found.is_empty() || found.len() > MAX_REFERENCE_TARGETS {
                return Err(Missing);
            }
        }
        let shape = target_shape(&found)
            .and_then(|shape| shape.within(hops))
            .map_err(|()| Missing)?;
        let mut places = channels(shape.channels);
        for next in shape.next {
            merge_places(&mut places, self.one_by_one(&next, hops - 1)?);
        }
        Ok(places)
    }
}

impl ReferenceDb for Sqlite {
    async fn by_ids(&self, ids: &[String]) -> Result<Vec<TargetRow>, ()> {
        self.tick().map_err(|_| ())?;
        let ids = serde_json::to_string(ids).unwrap();
        Ok(self.rows(TARGETS_BY_IDS_SQL, &[&ids]))
    }
    async fn sealed(&self, originals: &[String]) -> Result<Vec<TargetRow>, ()> {
        self.tick().map_err(|_| ())?;
        let ids = serde_json::to_string(originals).unwrap();
        let cap = (MAX_REFERENCE_TARGETS + 1) as i64;
        Ok(self.rows(SEALED_TARGETS_SQL, &[&ids, &"[]", &cap]))
    }
}

fn channels(ids: Vec<String>) -> Vec<Place> {
    ids.into_iter().map(Place::Channel).collect()
}

fn reaction(target: &str) -> NostrEvent {
    NostrEvent {
        id: String::new(),
        pubkey: String::new(),
        created_at: 0,
        kind: 7,
        tags: vec![vec!["e".into(), target.into()]],
        content: "+".into(),
        sig: String::new(),
    }
}

fn answers(db: &Sqlite, ids: &[String]) -> HashMap<String, Placement> {
    block_on(resolve_batch(db, ids, NOTHING))
        .into_iter()
        .map(|(id, r)| {
            let answer = match r {
                Resolution::Direct(c) => Ok(channels(c)),
                Resolution::Changing(places) => Ok(places),
                Resolution::Missing => Err(Missing),
                Resolution::Unavailable => Err(Unavailable),
                Resolution::Settled(a) => a,
            };
            (id, answer)
        })
        .collect()
}

/// Sort the places: their order never decides anything.
fn sorted(r: Placement) -> Placement {
    r.map(|mut c| {
        c.sort_by_key(|place| format!("{place:?}"));
        c
    })
}

#[test]
fn a_section_of_reactions_costs_a_fixed_number_of_statements() {
    for n in [20usize, 500] {
        let db = Sqlite::new();
        let mut events = Vec::new();
        for i in 0..n {
            // Half live posts, half sealed originals (known only by envelope).
            let id = format!("post-{i}");
            if i % 2 == 0 {
                db.post(&id, "chan");
            } else {
                db.envelope(&format!("env-{i}"), "admin", &id, "chan");
            }
            events.push(reaction(&id));
        }
        // Before: one statement per live target, two per sealed one.
        for e in &events {
            assert_eq!(
                db.one_by_one(&reference_targets(e)[0], 1),
                Ok(vec!["chan".into()])
            );
        }
        assert_eq!(db.statements.replace(0), n / 2 + n / 2 * 2, "before, {n}");

        let wanted = wanted_targets(&events, NOTHING);
        assert_eq!(wanted.len(), n);
        let got = answers(&db, &wanted);
        assert_eq!(db.statements.get(), 2, "after, {n}");
        assert_eq!(got.len(), n);
        assert!(got.values().all(|a| *a == Ok(vec!["chan".into()])));
    }
}

#[test]
fn every_kind_of_target_is_decided_as_one_at_a_time() {
    let db = Sqlite::new();
    db.post("post", "chan-a");
    db.post("post-b", "chan-b");
    db.put("chan-a", "admin", 40, &[]);
    db.put("note", "member", 1, &[&["t", "x"]]);
    // Sealed originals: one envelope, two that agree, two that disagree, too
    // many, and one by nobody trusted.
    db.envelope("e1", "admin", "sealed", "chan-a");
    db.envelope("e2", "admin", "twice", "chan-a");
    db.envelope("e3", "old-admin", "twice", "chan-a");
    db.envelope("e4", "admin", "split", "chan-a");
    db.envelope("e5", "admin", "split", "chan-b");
    for i in 0..=MAX_REFERENCE_TARGETS {
        db.envelope(&format!("many-{i}"), "admin", "crowded", "chan-a");
    }
    for i in 0..MAX_REFERENCE_TARGETS {
        db.envelope(&format!("full-{i}"), "admin", "full", "chan-a");
    }
    db.envelope("forged", "member", "planted", "chan-a");
    db.put(
        "bare",
        "admin",
        42,
        &[&["e", "x"], &["sealed", "no-zk", "1"]],
    );
    // References to references.
    db.put("comment", "member", 1111, &[&["E", "post"], &["e", "post"]]);
    db.put(
        "comment-two",
        "member",
        1111,
        &[&["E", "post"], &["e", "post-b"]],
    );
    db.put("comment-sealed", "member", 1111, &[&["E", "sealed"]]);
    db.put(
        "comment-lost",
        "member",
        1111,
        &[&["E", "post"], &["e", "gone"]],
    );
    db.put("comment-deep", "member", 1111, &[&["e", "comment"]]);
    db.put("comment-none", "member", 1111, &[&["p", "x"]]);
    db.put("comment-loop", "member", 1111, &[&["e", "comment-loop"]]);
    let too_many: Vec<Vec<String>> = (0..=MAX_REFERENCE_TARGETS)
        .map(|i| vec!["e".into(), format!("t{i}")])
        .collect();
    let too_many: Vec<Vec<&str>> = too_many
        .iter()
        .map(|t| t.iter().map(String::as_str).collect())
        .collect();
    let too_many: Vec<&[&str]> = too_many.iter().map(Vec::as_slice).collect();
    db.put("comment-wide", "member", 1111, &too_many);

    // What has places of its own, or is named by address, is left to the
    // per-event path, and so is whatever leads there.
    let address = format!("30302:{}:card", "a".repeat(64));
    let board = format!("30301:{}:board", "a".repeat(64));
    db.put("a-card", "member", 30302, &[&["d", "card"], &["a", &board]]);
    db.put("a-date", "member", 31923, &[&["zone", "zone2"]]);
    db.put("a-quote", "member", 42, &[&["e", "chan-a"], &["a", &board]]);
    db.put("on-card", "member", 1111, &[&["e", "a-card"]]);
    db.put(
        "on-address",
        "member",
        1111,
        &[&["e", "post"], &["a", &address]],
    );
    let left = ["a-card", "a-date", "a-quote", "on-card", "on-address"];
    let left = left.map(String::from);
    let together = answers(&db, &left);
    for id in &left {
        assert_eq!(together.get(id), None, "{id}, together");
        let alone = answers(&db, std::slice::from_ref(id));
        assert_eq!(alone.get(id), None, "{id}, alone");
    }

    let ids: Vec<String> = [
        "post",
        "post-b",
        "chan-a",
        "note",
        "sealed",
        "twice",
        "split",
        "crowded",
        "full",
        "planted",
        "no-zk",
        "comment",
        "comment-two",
        "comment-sealed",
        "comment-lost",
        "comment-deep",
        "comment-none",
        "comment-loop",
        "comment-wide",
        "gone",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let expected: Vec<_> = ids.iter().map(|id| sorted(db.one_by_one(id, 1))).collect();
    // Not a vacuous comparison.
    assert_eq!(expected.iter().filter(|e| e.is_ok()).count(), 10);

    // All together, and each alone (so its hop is not already loaded).
    let together = answers(&db, &ids);
    for (id, want) in ids.iter().zip(&expected) {
        assert_eq!(&sorted(together[id].clone()), want, "{id}, together");
        let alone = answers(&db, std::slice::from_ref(id));
        assert_eq!(&sorted(alone[id].clone()), want, "{id}, alone");
    }
}

#[test]
fn two_hops_cost_at_most_four_statements() {
    let db = Sqlite::new();
    let mut ids = Vec::new();
    for i in 0..200 {
        db.post(&format!("p{i}"), "chan");
        db.envelope(&format!("env{i}"), "admin", &format!("s{i}"), "chan");
        db.put(
            &format!("c{i}"),
            "member",
            1111,
            &[&["E", &format!("p{i}")]],
        );
        db.put(
            &format!("d{i}"),
            "member",
            1111,
            &[&["E", &format!("s{i}")]],
        );
        ids.extend([format!("c{i}"), format!("d{i}"), format!("lost{i}")]);
    }
    let got = answers(&db, &ids);
    assert_eq!(db.statements.get(), 4);
    assert_eq!(got["c7"], Ok(vec!["chan".into()]));
    assert_eq!(got["d7"], Ok(vec!["chan".into()]));
    assert_eq!(got["lost7"], Err(Missing));
}

#[test]
fn a_failed_statement_leaves_its_ids_to_the_per_event_path() {
    let db = Sqlite::new();
    db.post("post", "chan");
    db.put("comment", "member", 1111, &[&["E", "post"]]);
    let ids = vec!["comment".to_string(), "gone".to_string()];
    // by id fails: nothing is claimed about either.
    db.fail_at.set(Some(0));
    assert!(answers(&db, &ids).is_empty());
    // The sealed lookup fails: "gone" is not reported missing.
    db.fail_at.set(Some(1));
    let got = answers(&db, &ids);
    assert_eq!(got.get("gone"), None);
    assert_eq!(got["comment"], Ok(vec!["chan".into()]));
    // The second hop fails: the comment is not refused.
    db.fail_at.set(Some(2));
    let got = answers(&db, &ids);
    assert_eq!(got.get("comment"), None);
    assert_eq!(got["gone"], Err(Missing));
}

#[test]
fn memoised_targets_are_not_asked_for_again() {
    let db = Sqlite::new();
    db.put("comment", "member", 1111, &[&["E", "post"]]);
    let known = |id: &str| (id == "post").then(|| Ok(vec!["chan".into()]));
    let events = [reaction("post"), reaction("comment"), reaction("comment")];
    let wanted = wanted_targets(&events, &known);
    assert_eq!(wanted, vec!["comment".to_string()]);
    let got = block_on(resolve_batch(&db, &wanted, &known));
    assert_eq!(
        got,
        vec![(
            "comment".to_string(),
            Resolution::Settled(Ok(vec!["chan".into()]))
        )]
    );
    assert_eq!(db.statements.get(), 1);
}

#[test]
fn both_statements_search_by_index() {
    let db = Sqlite::new();
    for (sql, binds) in [(TARGETS_BY_IDS_SQL, 1), (SEALED_TARGETS_SQL, 3)] {
        let args: Vec<&dyn rusqlite::ToSql> = vec![&"[]"; binds];
        let mut st = db.c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = st
            .query_map(args.as_slice(), |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in ["e", "s", "t", "z"] {
            assert!(
                !plan
                    .iter()
                    .any(|l| l.starts_with(&format!("SCAN {table}")) && !l.contains("VIRTUAL")),
                "{plan:?}"
            );
        }
    }
}

/// The gate decides per event; the batch must come first or it saves nothing.
#[test]
fn req_and_count_resolve_their_targets_before_the_per_event_gate() {
    let src = include_str!("nip_handlers.rs");
    let looped = "for event in &events {\n            let readable = match &read_set";
    assert_eq!(src.matches(looped).count(), 2);
    for (at, _) in src.match_indices(looped) {
        let before = &src[at.saturating_sub(200)..at];
        assert!(before.contains("self.prefetch_reference_targets(&events).await;"));
    }
}

/// Who may read depends on the memos as much as on the lookup.
#[test]
fn the_memos_never_answer_more_than_was_found() {
    let memos = TargetMemos::new(60, 5);
    let placed = || Ok(vec!["chan".into()]);
    memos.remember("post", Resolution::Direct(vec!["chan".into()]), 100);
    memos.remember("gone", Resolution::Missing, 100);
    memos.remember("comment", Resolution::Settled(placed()), 100);
    memos.remember("split", Resolution::Settled(Err(Missing)), 100);
    for hops in [0, 1] {
        assert_eq!(memos.get("post", hops, 101), Some(placed()));
        assert_eq!(memos.get("gone", hops, 101), Some(Err(Missing)), "refused");
        assert_eq!(memos.get("never-seen", hops, 101), None);
    }
    // An answer that took a hop is for callers that have one.
    assert_eq!(memos.get("comment", 1, 101), Some(placed()));
    assert_eq!(memos.get("comment", 0, 101), None);
    assert_eq!(
        memos.get("split", 1, 101),
        Some(Err(Missing)),
        "stays refused"
    );
    assert_eq!(memos.get("split", 0, 101), None);
    // Only what is placed by its own tags is kept for long.
    assert_eq!(memos.get("post", 1, 110), Some(placed()));
    for id in ["gone", "comment", "split"] {
        assert_eq!(memos.get(id, 1, 110), None, "{id}");
    }
}

/// A lookup that failed is remembered as that, not as "not stored": the two
/// refusals differ, and only the first says to try again.
#[test]
fn the_memos_keep_a_failed_lookup_apart_from_an_absent_post() {
    let memos = TargetMemos::new(60, 5);
    memos.remember("failed", Resolution::Unavailable, 100);
    for hops in [0, 1] {
        assert_eq!(memos.get("failed", hops, 101), Some(Err(Unavailable)));
    }
    assert_eq!(memos.get("failed", 1, 110), None, "asked again soon");

    // A comment whose own target failed is not settled as unplaceable.
    let db = Sqlite::new();
    db.put("comment", "member", 1111, &[&["E", "failed"]]);
    let known = |id: &str| memos.get(id, 0, 101);
    let got = block_on(resolve_batch(&db, &["comment".to_string()], &known));
    assert_eq!(got, vec![]);
}

#[test]
fn a_caller_without_hops_is_refused_a_reference_to_a_reference() {
    let direct = TargetShape {
        channels: vec!["chan".into()],
        next: vec![],
    };
    let onward = TargetShape {
        channels: vec!["chan".into()],
        next: vec!["post".into()],
    };
    assert!(direct.within(0).is_ok());
    assert!(onward.within(0).is_err());
    let onward = TargetShape {
        channels: vec![],
        next: vec!["post".into()],
    };
    assert!(onward.within(1).is_ok());
}

/// A reaction, comment or report is judged by every post it names, whoever
/// writes it: a readable comment is refused when any of them is encrypted, and
/// all three when any is unknown or there are too many.
#[test]
fn every_post_named_counts_whoever_writes() {
    const UNKNOWN: Option<&str> = Some("blocked: referenced event unknown");
    const READABLE: Option<&str> = Some("blocked: encrypted zone requires zone-key ciphertext");
    let db = Sqlite::new();
    db.envelope("envelope", "admin", "sealed", "locked");
    let open: Vec<String> = (0..MAX_REFERENCE_TARGETS)
        .map(|i| format!("open-{i}"))
        .collect();
    for id in &open {
        db.post(id, "public");
    }
    let scope = |named: &[&str]| {
        let targets: Vec<String> = named.iter().map(|id| id.to_string()).collect();
        block_on(scope_of_targets(
            &targets,
            async |id: &str| db.one_by_one(id, 1),
            async |channel: &str| Ok::<_, ()>((channel == "locked").then(|| "zone2".to_string())),
        ))
    };
    // `comment`: the answer to a readable comment; `other`: to a reaction or a
    // report. The writer may read and write the zone.
    let check = |named: &[&str], comment: Option<&str>, other: Option<&str>| {
        for is_admin in [true, false] {
            for (kind, want) in [(1111, comment), (7, other), (1984, other)] {
                let got = reference_write_rejection(
                    &scope(named),
                    kind,
                    is_admin,
                    |_| true,
                    |_| true,
                    |zone| zone == "zone2",
                    |_| false,
                );
                assert_eq!(got, want, "{named:?}, kind {kind}, admin {is_admin}");
            }
        }
    };
    let open: Vec<&str> = open.iter().map(String::as_str).collect();

    check(&["open-0"], None, None);
    check(&["sealed"], READABLE, None);
    check(&["open-0", "sealed"], READABLE, None);
    check(&["sealed", "open-0"], READABLE, None);
    for named in [&["gone"][..], &["gone", "sealed"], &["sealed", "gone"]] {
        check(named, UNKNOWN, UNKNOWN);
    }
    // As many as may be named, then one more; the encrypted one last or first.
    check(&open, None, None);
    let last = [&open[1..], &["sealed"]].concat();
    let first = [&["sealed"], &open[1..]].concat();
    for named in [&last, &first] {
        assert_eq!(named.len(), MAX_REFERENCE_TARGETS);
        check(named, READABLE, None);
    }
    let last = [&open[..], &["sealed"]].concat();
    let first = [&["sealed"], &open[..]].concat();
    let all_open = [&open[..], &["public"]].concat();
    for named in [&last, &first, &all_open] {
        assert_eq!(named.len(), MAX_REFERENCE_TARGETS + 1);
        check(named, UNKNOWN, UNKNOWN);
    }

    // A failed lookup is never taken for an unknown post, whatever its place:
    // "gone" takes two statements, and the third is the next post's.
    for (named, fail_at) in [(["sealed", "gone"], 1), (["gone", "sealed"], 2)] {
        db.fail_at.set(Some(fail_at));
        assert_eq!(scope(&named), RefScope::Unavailable, "{named:?}");
    }
}

/// An envelope whose `sealed` tag has no epoch number places nothing, in the
/// batch as one at a time.
#[test]
fn a_malformed_sealed_tag_places_nothing() {
    for epoch in ["", "x", "1x", "-1", "1 "] {
        let db = Sqlite::new();
        db.put(
            "env",
            "admin",
            42,
            &[
                &["e", "chan", "", "root"],
                &["zk", "zone2", "1", "pk"],
                &["sealed", "original", epoch],
            ],
        );
        let ids = ["original".to_string()];
        assert_eq!(answers(&db, &ids)["original"], Err(Missing), "{epoch:?}");
        assert_eq!(db.one_by_one("original", 1), Err(Missing), "{epoch:?}");
    }
}

fn event(kind: u64, tags: &[&[&str]]) -> NostrEvent {
    let mut e = reaction("");
    e.kind = kind;
    e.tags = tags
        .iter()
        .map(|t| t.iter().map(|v| v.to_string()).collect())
        .collect();
    e
}

/// Each kind that lives in a zone is placed there, by its own rule.
#[test]
fn every_kind_in_a_zone_has_its_place() {
    let zone = |rule: ZoneRule| {
        Place::Zone(RefZone {
            zone: "zone2".into(),
            rule,
        })
    };
    let members = || Some(Readers::Zones(vec!["zone2".into()]));
    let board = format!("30301:{}:board", "a".repeat(64));
    for kind in [30301, 30302] {
        let e = event(kind, &[&["d", "x"], &["a", &board]]);
        assert!(has_own_places(&e), "{kind}");
        assert_eq!(own_places(&e, members(), None), [zone(ZoneRule::Post)]);
        assert_eq!(own_places(&e, Some(Readers::Everyone), None), []);
        let author = Some(Readers::AuthorOnly);
        assert_eq!(own_places(&e, author, None), [Place::Hidden]);
    }
    for kind in [38000, 31402, 31403, 42] {
        let e = event(kind, &[&["a", &board]]);
        assert!(has_own_places(&e), "{kind}");
        assert_eq!(own_places(&e, members(), None), [zone(ZoneRule::Quote)]);
    }
    for kind in [31922, 31923] {
        for venue in [None, Some("hall".to_string())] {
            let mut e = event(kind, &[&["zone", "zone2"]]);
            if let Some(venue) = &venue {
                e.tags.push(vec!["venue".into(), venue.clone()]);
            }
            assert!(has_own_places(&e), "{kind}");
            let placed = own_places(&e, None, None);
            assert_eq!(placed, [zone(ZoneRule::Calendar(venue))]);
        }
        assert_eq!(own_places(&event(kind, &[]), None, None), [], "{kind}");
    }
    // An answer is placed by the event it answers, never by its own tag.
    let rsvp = event(31925, &[&["e", "date"], &["zone", "public"]]);
    assert!(has_own_places(&rsvp));
    let answered = Some(("zone2".to_string(), None));
    let placed = own_places(&rsvp, None, answered);
    assert_eq!(placed, [zone(ZoneRule::Calendar(None))]);
    assert_eq!(own_places(&rsvp, None, None), [Place::Hidden]);
    // Channel events, notes and references are placed by their tags alone.
    for kind in [1, 7, 40, 41, 42, 1111, 1984, 30023] {
        assert!(!has_own_places(&event(kind, &[&["e", "x"]])), "{kind}");
    }
}

/// A place counts whatever else is named, and one for the author alone is as
/// unknown.
#[test]
fn a_reference_is_judged_by_every_place_it_leads_to() {
    let scope = |places: &[(&str, Placement)]| {
        let named: Vec<String> = places.iter().map(|(id, _)| id.to_string()).collect();
        block_on(scope_of_targets(
            &named,
            async |id: &str| places.iter().find(|(n, _)| *n == id).unwrap().1.clone(),
            async |channel: &str| Ok::<_, ()>((channel == "locked").then(|| "zone2".to_string())),
        ))
    };
    let post = RefZone::from("zone2");
    let date = RefZone {
        zone: "zone3".into(),
        rule: ZoneRule::Calendar(None),
    };
    let open = || ("open", Ok(vec!["public".into()]));
    let card = || ("card", Ok(vec![Place::Zone(post.clone())]));
    let zones = |all: &[&RefZone]| RefScope::Zones(all.iter().map(|z| (*z).clone()).collect());
    assert_eq!(scope(&[open()]), RefScope::Unscoped);
    assert_eq!(scope(&[open(), card()]), zones(&[&post]));
    let locked = ("locked-post", Ok(vec!["locked".into()]));
    assert_eq!(scope(&[locked, card()]), zones(&[&post]), "once");
    let both = Ok(vec!["locked".into(), Place::Zone(date.clone())]);
    assert_eq!(scope(&[("both", both)]), zones(&[&post, &date]));
    let hidden = || ("hidden", Ok(vec![Place::Hidden]));
    assert_eq!(scope(&[hidden(), card()]), RefScope::Unknown);
    assert_eq!(scope(&[card(), hidden()]), RefScope::Unknown);
    let failed = ("failed", Err(Unavailable));
    assert_eq!(scope(&[hidden(), failed]), RefScope::Unavailable);
}

/// An address finds the latest version of what is stored there and nothing
/// else, through its index whatever the statistics say.
#[test]
fn an_address_finds_the_latest_version_through_its_index() {
    let (me, other) = ("a".repeat(64), "b".repeat(64));
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(include_str!("../../migrations/0009_events.sql"))
        .unwrap();
    let put = |id: &str, pubkey: &str, at: i64, kind: i64, d: &str| {
        c.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) \
             VALUES (?1, ?2, ?3, ?4, '[]', '', '', ?5)",
            params![id, pubkey, at, kind, d],
        )
        .unwrap();
    };
    put("old", &me, 1, 30302, "Card");
    put("new", &me, 2, 30302, "Card");
    put("other-case", &me, 3, 30302, "card");
    put("other-kind", &me, 3, 30301, "Card");
    put("other-author", &other, 3, 30302, "Card");
    put("unnamed", &me, 3, 30023, "");
    put("list", &me, 2, 10002, "stray");
    put("post", &me, 2, 42, "");
    // Statistics taken when these few rows were all there was.
    c.execute_batch(
        "ANALYZE; UPDATE sqlite_stat1 SET stat = '8 1'; \
         UPDATE sqlite_stat1 SET stat = '8 8 8 8' WHERE idx = 'idx_events_replaceable'; \
         ANALYZE sqlite_schema;",
    )
    .unwrap();
    let find = |target: &str| -> Option<String> {
        let address = address_of(target).expect(target);
        let (sql, by_d) = address_lookup(&address)?;
        let kind = address.kind as i64;
        let mut binds: Vec<&dyn rusqlite::ToSql> = vec![&kind, &address.pubkey];
        if by_d {
            binds.push(&address.d);
        }
        let plan: Vec<String> = c
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(binds.as_slice(), |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            plan[0].contains("idx_events_replaceable (kind=? AND pubkey=?"),
            "{plan:?}"
        );
        assert_eq!(plan[0].contains("d_tag=?"), by_d, "{plan:?}");
        let mut st = c.prepare(sql).unwrap();
        let mut found = st.query_map(binds.as_slice(), |r| r.get("id")).unwrap();
        found.next().map(Result::unwrap)
    };
    let found = |target: String| find(&target);
    assert_eq!(found(format!("30302:{me}:Card")).as_deref(), Some("new"));
    assert_eq!(
        found(format!("30302:{me}:card")).as_deref(),
        Some("other-case")
    );
    assert_eq!(found(format!("30023:{me}:")).as_deref(), Some("unnamed"));
    assert_eq!(found(format!("10002:{me}:")).as_deref(), Some("list"));
    for nothing in [
        format!("30302:{me}:gone"),
        format!("30302:{me}:"),
        format!("30302:{other}:card"),
        // No such address: a list has no `d`, a post none at all.
        format!("10002:{me}:stray"),
        format!("42:{me}:"),
    ] {
        assert_eq!(found(nothing.clone()), None, "{nothing}");
    }
    for id in ["a".repeat(64), format!("30302:{}:card", me.to_uppercase())] {
        assert_eq!(address_of(&id), None, "{id}");
    }
}

/// What can change is remembered for as short a time as what is unknown, and
/// needs no hop.
#[test]
fn a_changing_place_is_remembered_briefly() {
    let memos = TargetMemos::new(60, 5);
    let places = vec![Place::Zone("zone2".into()), Place::Hidden];
    memos.remember("card", Resolution::Changing(places.clone()), 100);
    for hops in [0, 1] {
        assert_eq!(memos.get("card", hops, 101), Some(Ok(places.clone())));
        assert_eq!(memos.get("card", hops, 110), None);
    }
}
