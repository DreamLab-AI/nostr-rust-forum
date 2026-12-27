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
        let mut channels = shape.channels;
        for next in shape.next {
            for c in self.one_by_one(&next, hops - 1)? {
                if !channels.contains(&c) {
                    channels.push(c);
                }
            }
        }
        Ok(channels)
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
                Resolution::Direct(c) => Ok(c),
                Resolution::Missing => Err(Missing),
                Resolution::Unavailable => Err(Unavailable),
                Resolution::Settled(a) => a,
            };
            (id, answer)
        })
        .collect()
}

/// Sort the channels: their order never decides anything.
fn sorted(r: Placement) -> Placement {
    r.map(|mut c| {
        c.sort();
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
    let known = |id: &str| (id == "post").then(|| Ok(vec!["chan".to_string()]));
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
    let placed = || Ok(vec!["chan".to_string()]);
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

/// A lookup that failed is remembered as that, not as "not stored": an admin
/// may write about a post the relay does not have, and a second try within the
/// memo's time must not find that answer.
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
