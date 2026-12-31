//! Placing what references name, against SQLite with the relay's own schema and
//! statements: a page answers what one lookup at a time answers, in a number of
//! statements that does not grow with the number of references.

use super::super::kanban_gate::{SELECT_BOARD_SQL, SELECT_CARD_BY_ADDRESS_SQL, SELECT_REQUEST_SQL};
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
    /// How many statements then fail in a row.
    failures: Cell<usize>,
}

const NOTHING: &dyn Fn(&str) -> Option<Placement> = &|_| None;

fn nothing<'a>() -> Remembered<'a> {
    Remembered {
        target: &|_, _| None,
        zone: &|_| None,
    }
}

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
             INSERT INTO pubkey_aliases VALUES ('old-admin', 'admin');
             CREATE TABLE channel_zones (channel_id TEXT PRIMARY KEY, zone TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_events_replaceable ON events(kind, pubkey, d_tag);",
        )
        .unwrap();
        Self {
            c,
            statements: Cell::new(0),
            fail_at: Cell::new(None),
            failures: Cell::new(1),
        }
    }

    fn put(&self, id: &str, pubkey: &str, kind: u64, tags: &[&[&str]]) {
        self.c
            .execute(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) \
                 VALUES (?1, ?2, 1, ?3, ?4, 'x', 'sig', ?5)",
                params![
                    id,
                    pubkey,
                    kind as i64,
                    serde_json::json!(tags).to_string(),
                    super::super::filter::d_tag_value(&event(kind, tags)),
                ],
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

    fn tick(&self) -> Result<(), ()> {
        self.statements.set(self.statements.get() + 1);
        match self.fail_at.get() {
            Some(0) => {
                let more = self.failures.get() - 1;
                self.failures.set(more.max(1));
                self.fail_at.set((more > 0).then_some(0));
                Err(())
            }
            n => {
                self.fail_at.set(n.map(|n| n - 1));
                Ok(())
            }
        }
    }

    /// The rows of `sql` as D1 hands them over.
    fn json(&self, sql: &str, binds: &[&dyn rusqlite::ToSql]) -> Vec<serde_json::Value> {
        use rusqlite::types::ValueRef;
        let mut st = self.c.prepare(sql).unwrap();
        let names: Vec<String> = st.column_names().map(|n| n.to_string()).collect();
        let rows = st
            .query_map(binds, |r| {
                let mut row = serde_json::Map::new();
                for (i, name) in names.iter().enumerate() {
                    let value = match r.get_ref(i)? {
                        ValueRef::Integer(n) => (n as f64).into(),
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into(),
                        other => panic!("{other:?}"),
                    };
                    row.insert(name.clone(), value);
                }
                Ok(serde_json::Value::Object(row))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    }

    /// The events `sql` finds, looked up alone.
    fn find(&self, sql: &str, binds: &[&dyn rusqlite::ToSql]) -> Result<Vec<NostrEvent>, ()> {
        self.tick()?;
        let text = |row: &serde_json::Value, name: &str| row[name].as_str().unwrap().to_string();
        Ok(self
            .json(sql, binds)
            .iter()
            .map(|row| NostrEvent {
                id: text(row, "id"),
                pubkey: text(row, "pubkey"),
                created_at: 1,
                kind: row["kind"].as_f64().unwrap() as u64,
                tags: serde_json::from_str(&text(row, "tags")).unwrap(),
                content: String::new(),
                sig: String::new(),
            })
            .collect())
    }

    /// One target at a time, as for a write.
    fn one_by_one(&self, id: &str, hops: u8) -> Placement {
        block_on(resolve(self, id, NOTHING)).placement(hops)
    }
}

/// The relay's own lookups, one statement each.
impl Stored for Sqlite {
    async fn behind(&self, target: &str) -> Result<Vec<NostrEvent>, TargetLookupError> {
        let failed = |()| Unavailable;
        let found = if let Some(at) = address_of(target) {
            let (sql, by_d) = address_lookup(&at).ok_or(Missing)?;
            let kind = at.kind as i64;
            let binds: [&dyn rusqlite::ToSql; 3] = [&kind, &at.pubkey, &at.d];
            self.find(sql, &binds[..if by_d { 3 } else { 2 }])
                .map_err(failed)?
        } else {
            let found = self.find(TARGET_BY_ID_SQL, &[&target]).map_err(failed)?;
            if found.is_empty() {
                let sql = format!("{SEALED_TARGET_SQL} LIMIT {}", MAX_REFERENCE_TARGETS + 1);
                self.find(&sql, &[&target, &"[]"]).map_err(failed)?
            } else {
                found
            }
        };
        if found.is_empty() || found.len() > MAX_REFERENCE_TARGETS {
            return Err(Missing);
        }
        Ok(found)
    }

    async fn audience(&self, event: &NostrEvent) -> Result<Option<Readers>, ()> {
        audience_from(self, &TtlCache::new(1), event).await
    }

    async fn answered(&self, answer: &NostrEvent) -> Result<Answered, ()> {
        let date = super::super::filter::tag_value(answer, "e").unwrap();
        let found = self.find(TARGET_BY_ID_SQL, &[&date])?;
        Ok(found.first().and_then(|e| zone_and_venue(&e.tags)))
    }

    fn mode(&self) -> AuthMode {
        AuthMode::Nip42
    }
}

impl KanbanStore for Sqlite {
    async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        let found = self.find(SELECT_BOARD_SQL, &[&pubkey, &d])?;
        Ok(found.into_iter().next())
    }

    async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        let found = self.find(SELECT_CARD_BY_ADDRESS_SQL, &[&pubkey, &d])?;
        Ok(found.into_iter().next())
    }

    async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()> {
        let found = self.find(SELECT_REQUEST_SQL, &[&id])?;
        Ok(found.into_iter().next())
    }
}

impl ReferenceDb for Sqlite {
    async fn rows<T: serde::de::DeserializeOwned>(
        &self,
        sql: &'static str,
        list: &str,
    ) -> Result<Vec<T>, ()> {
        self.tick()?;
        let cap = (MAX_REFERENCE_TARGETS + 1) as i64;
        let binds: [&dyn rusqlite::ToSql; 3] = [&list, &"[]", &cap];
        let used = if sql == SEALED_TARGETS_SQL { 3 } else { 1 };
        let rows = self.json(sql, &binds[..used]).into_iter();
        Ok(rows.map(|r| serde_json::from_value(r).unwrap()).collect())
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

fn page_of(db: &Sqlite, events: &[NostrEvent]) -> ReferencePage {
    block_on(load_page(db, AuthMode::Nip42, events, nothing())).0
}

fn answers(db: &Sqlite, ids: &[String]) -> HashMap<String, Placement> {
    let events: Vec<NostrEvent> = ids.iter().map(|id| reaction(id)).collect();
    page_of(db, &events).places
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

        // By id, the envelopes, and the channel's zone.
        let got = page_of(&db, &events).places;
        assert_eq!(db.statements.get(), 3, "after, {n}");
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

    // Things with places of their own, by id and by address.
    let me = "a".repeat(64);
    let at = |kind: u64, d: &str| format!("{kind}:{me}:{d}");
    let (board, card) = (at(30301, "board"), at(30302, "card"));
    let zone: &[&str] = &["zone", "zone2"];
    db.put("a-board", &me, 30301, &[&["d", "board"], zone]);
    db.put(
        "a-card",
        &me,
        30302,
        &[&["d", "card"], &["a", &board], zone],
    );
    db.put("a-stray", &me, 30302, &[&["d", "stray"], &["a", &board]]);
    db.put(
        "a-date",
        &me,
        31923,
        &[&["d", "date"], zone, &["venue", "hall"]],
    );
    db.put("an-answer", &me, 31925, &[&["d", "yes"], &["e", "a-date"]]);
    db.put("a-lost-answer", &me, 31925, &[&["d", "no"], &["e", "gone"]]);
    db.put("a-quote", "member", 42, &[&["e", "chan-a"], &["a", &card]]);
    let case: &[&str] = &["d", "kanban-approval:1"];
    let about: &[&str] = &["k", "30302"];
    db.put(
        "a-request",
        &me,
        31402,
        &[case, about, &["a", &board], zone],
    );
    db.put("a-decision", &me, 31403, &[case, &["e", "a-request"]]);
    // Its request is for its author only, which is no failed lookup.
    let shut: &[&str] = &["d", "kanban-approval:2"];
    let lost = at(30301, "gone");
    db.put("a-shut-request", &me, 31402, &[shut, about, &["a", &lost]]);
    db.put(
        "a-shut-decision",
        &me,
        31403,
        &[shut, &["e", "a-shut-request"]],
    );
    db.put("a-list", &me, 10002, &[]);
    db.put("a-message", "member", 4, &[&["p", "member"]]);
    db.put(
        "a-warning",
        "admin",
        30912,
        &[&["d", "w"], &["p", "member"]],
    );
    db.put("on-card", "member", 1111, &[&["e", "a-card"]]);
    db.put(
        "on-address",
        "member",
        1111,
        &[&["e", "post"], &["a", &card]],
    );
    let named: Vec<String> = [
        "a-board",
        "a-card",
        "a-stray",
        "a-date",
        "an-answer",
        "a-lost-answer",
        "a-quote",
        "a-request",
        "a-decision",
        "a-shut-decision",
        "a-message",
        "a-warning",
        "on-card",
        "on-address",
    ]
    .map(String::from)
    .into_iter()
    .chain([
        board.clone(),
        card.clone(),
        at(30302, "stray"),
        at(31923, "date"),
        at(31925, "yes"),
        at(31925, "no"),
        at(31403, "kanban-approval:1"),
        at(10002, ""),
        at(30302, "gone"),
        at(42, ""),
    ])
    .collect();
    let within = |rule: ZoneRule| {
        let zone = "zone2".into();
        Place::Within(RefZone { zone, rule }.into())
    };
    let post = || Ok(vec![within(ZoneRule::Post)]);
    let quote = || Ok(vec![within(ZoneRule::Quote)]);
    let date = || Ok(vec![within(ZoneRule::Calendar(Some("hall".into())))]);
    let hidden = || Ok(vec![Place::Hidden]);
    let together = answers(&db, &named);
    for (id, want) in [
        ("a-board", post()),
        ("a-card", post()),
        ("a-stray", hidden()),
        ("a-date", date()),
        ("an-answer", date()),
        ("a-lost-answer", hidden()),
        (
            "a-quote",
            Ok(vec!["chan-a".into(), within(ZoneRule::Quote)]),
        ),
        ("a-request", quote()),
        ("a-decision", quote()),
        ("a-shut-decision", hidden()),
        ("on-card", post()),
        (
            "on-address",
            Ok(vec!["chan-a".into(), within(ZoneRule::Post)]),
        ),
        (&board, post()),
        (&card, post()),
        (&at(30302, "stray"), hidden()),
        (&at(31923, "date"), date()),
        (&at(31925, "yes"), date()),
        (&at(31925, "no"), hidden()),
        (&at(31403, "kanban-approval:1"), quote()),
        (&at(10002, ""), Ok(vec![])),
        (&at(30302, "gone"), Err(Missing)),
        (&at(42, ""), Err(Missing)),
    ] {
        assert_eq!(together[id], want, "{id}");
    }
    for id in &named {
        let want = sorted(db.one_by_one(id, 1));
        assert_ne!(want, Err(Unavailable), "{id}");
        assert_eq!(sorted(together[id].clone()), want, "{id}, together");
        let alone = answers(&db, std::slice::from_ref(id));
        assert_eq!(sorted(alone[id].clone()), want, "{id}, alone");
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
fn two_hops_cost_a_fixed_number_of_statements() {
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
    // By id and the envelopes, twice, and the channel's zone.
    assert_eq!(db.statements.get(), 5);
    assert_eq!(got["c7"], Ok(vec!["chan".into()]));
    assert_eq!(got["d7"], Ok(vec!["chan".into()]));
    assert_eq!(got["lost7"], Err(Missing));
}

#[test]
fn a_failed_statement_is_asked_again_once_and_then_says_so() {
    let db = Sqlite::new();
    db.post("post", "chan");
    db.put("comment", "member", 1111, &[&["E", "post"]]);
    let ids = vec!["comment".to_string(), "gone".to_string()];
    let failing = |at: usize, times: usize| {
        db.fail_at.set(Some(at));
        db.failures.set(times);
        let got = answers(&db, &ids);
        db.fail_at.set(None);
        db.failures.set(1);
        (got["comment"].clone(), got["gone"].clone())
    };
    let placed = Ok(vec!["chan".into()]);
    // By id, the envelopes of "gone", and "post": once is made good.
    for at in 0..3 {
        assert_eq!(failing(at, 1), (placed.clone(), Err(Missing)), "{at}");
    }
    assert_eq!(failing(0, 2), (Err(Unavailable), Err(Unavailable)));
    // Neither is "gone" said to be missing, nor the comment unplaceable. The
    // second step asks for "post" by id and for the envelopes of "gone".
    assert_eq!(failing(1, 2), (Err(Unavailable), Err(Missing)));
    assert_eq!(failing(2, 2), (placed, Err(Unavailable)));

    // What could not be looked up is not remembered.
    db.fail_at.set(Some(0));
    db.failures.set(2);
    let events = [reaction("comment")];
    let (_, resolved, _) = block_on(load_page(&db, AuthMode::Nip42, &events, nothing()));
    assert_eq!(resolved, []);
}

#[test]
fn memoised_targets_are_not_asked_for_again() {
    let db = Sqlite::new();
    db.put("comment", "member", 1111, &[&["E", "post"]]);
    let remembered = Remembered {
        target: &|id, _| (id == "post").then(|| Ok(vec!["chan".into()])),
        zone: &|channel| (channel == "chan").then_some(None),
    };
    let events = [reaction("post"), reaction("comment"), reaction("comment")];
    let (page, resolved, zones) = block_on(load_page(&db, AuthMode::Nip42, &events, remembered));
    assert_eq!(page.places.len(), 2);
    let comment = Resolution::Settled(Ok(vec!["chan".into()]));
    assert_eq!(resolved, vec![("comment".to_string(), comment)]);
    assert_eq!(zones, vec![]);
    assert_eq!(db.statements.get(), 1);
}

/// The pages that name the most: a page costs a few statements whatever its
/// comments name, and however.
#[test]
fn a_page_costs_a_few_statements_whatever_it_names() {
    const A_FEW: usize = 8;
    let me = "a".repeat(64);
    let db = Sqlite::new();
    db.c.execute_batch("BEGIN").unwrap();
    let zone: &[&str] = &["zone", "zone2"];
    for i in 0..800 {
        let name = |what: &str| format!("{what}{i}");
        // Each card on a board of its own, each post in a channel of its own.
        let board = format!("30301:{me}:{}", name("b"));
        db.put(&name("board"), &me, 30301, &[&["d", &name("b")], zone]);
        db.put(
            &name("card"),
            &me,
            30302,
            &[&["d", &name("c")], &["a", &board], zone],
        );
        db.put(&name("date"), &me, 31923, &[&["d", &name("t")], zone]);
        db.put(
            &name("answer"),
            &me,
            31925,
            &[&["d", &name("r")], &["e", &name("date")]],
        );
        db.post(&name("post"), &name("chan"));
        let case = name("kanban-approval:");
        db.put(
            &name("request"),
            &me,
            31402,
            &[&["d", &case], &["k", "30302"], &["a", &board], zone],
        );
        db.put(
            &name("decision"),
            &me,
            31403,
            &[&["d", &case], &["e", &name("request")]],
        );
        db.put(
            &name("comment"),
            "member",
            1111,
            &[&["a", &format!("30302:{me}:{}", name("c"))]],
        );
    }
    db.c.execute_batch("COMMIT").unwrap();
    type Names<'a> = &'a dyn Fn(usize) -> String;
    let pages: [(&str, Names<'_>); 11] = [
        ("cards by id", &|i| format!("card{i}")),
        ("cards by address", &|i| format!("30302:{me}:c{i}")),
        ("boards by address", &|i| format!("30301:{me}:b{i}")),
        ("dates by address", &|i| format!("31923:{me}:t{i}")),
        ("answers by id", &|i| format!("answer{i}")),
        ("answers by address", &|i| format!("31925:{me}:r{i}")),
        ("decisions by id", &|i| format!("decision{i}")),
        ("posts by id", &|i| format!("post{i}")),
        ("comments on cards", &|i| format!("comment{i}")),
        ("nothing, by id", &|i| format!("gone{i}")),
        ("all of these", &|i| match i % 8 {
            0 => format!("card{i}"),
            1 => format!("30302:{me}:c{i}"),
            2 => format!("31925:{me}:r{i}"),
            3 => format!("decision{i}"),
            4 => format!("post{i}"),
            5 => format!("comment{i}"),
            6 => format!("gone{i}"),
            _ => format!("10002:{me}:"),
        }),
    ];
    for (what, name) in pages {
        let page: Vec<NostrEvent> = (0..100)
            .map(|row| {
                let mut comment = event(1111, &[]);
                for i in row * 8..row * 8 + 8 {
                    comment.tags.push(vec!["a".into(), name(i)]);
                }
                comment
            })
            .collect();
        db.statements.set(0);
        let got = page_of(&db, &page);
        let cost = db.statements.get();
        println!("{what}: {cost}");
        // A mixed page takes the steps of the longest, each of a few kinds.
        let most = if what == "all of these" { 12 } else { A_FEW };
        assert!(cost <= most, "{what}: {cost} statements");
        for id in [name(0), name(5), name(799)] {
            let alone = db.one_by_one(&id, 1);
            assert_ne!(alone, Err(Unavailable), "{what}: {id}");
            assert_eq!(got.places[&id], alone, "{what}: {id}");
        }
    }
}

/// However much an answer names, it runs no more than [`MAX_PAGE_LOOKUPS`]
/// statements; what is left is for its author.
#[test]
fn an_answer_runs_a_bounded_number_of_lookups() {
    let db = Sqlite::new();
    // Each takes two lookups: by id, then the envelopes.
    let most = (MAX_PAGE_LOOKUPS - ZONE_LOOKUPS) * BATCH_IDS / 2;
    let page: Vec<NostrEvent> = (0..(most + 5_000) / 8)
        .map(|row| {
            let mut comment = event(1111, &[]);
            for i in row * 8..row * 8 + 8 {
                comment.tags.push(vec!["e".into(), format!("gone{i}")]);
            }
            comment
        })
        .collect();
    let got = page_of(&db, &page);
    assert_eq!(db.statements.get(), MAX_PAGE_LOOKUPS - ZONE_LOOKUPS);
    let not_looked_up = got.places.values().filter(|p| **p == Err(Unavailable));
    assert!(not_looked_up.count() > 0);
    assert!(got.places.values().all(Result::is_err));

    // Long names make more statements, not larger ones.
    let long = |i: usize| format!("{i}{}", "x".repeat(BATCH_BYTES / 4));
    let sizes: Vec<usize> = batches((0..10).map(long).collect())
        .iter()
        .map(|(_, list)| list.len())
        .collect();
    assert!(
        sizes.len() > 1 && sizes.iter().all(|n| *n <= BATCH_BYTES + 1),
        "{sizes:?}"
    );
}

/// Comments that name very much, by one author or spread over many events, are
/// left out before anybody else's, and which are left out does not change.
#[test]
fn who_names_much_waits_behind_who_names_little() {
    let me = "a".repeat(64);
    let db = Sqlite::new();
    db.c.execute_batch("BEGIN").unwrap();
    let zone: &[&str] = &["zone", "zone2"];
    // Articles that each name eight boards nobody has, by very long names.
    let mut greedy = Vec::new();
    for i in 0..320 {
        let mut comment = event(1111, &[]);
        comment.pubkey = "greedy".into();
        for j in 0..8 {
            let boards: Vec<String> = (0..8)
                .map(|k| format!("30301:{me}:{:05}{}", i * 64 + j * 8 + k, "0".repeat(900)))
                .collect();
            let tags: Vec<[&str; 2]> = boards.iter().map(|b| ["a", b.as_str()]).collect();
            let tags: Vec<&[&str]> = tags.iter().map(|t| t.as_slice()).collect();
            let id = format!("0-article-{i}-{j}");
            db.put(&id, "greedy", 30023, &tags);
            comment.tags.push(vec!["e".into(), id]);
        }
        greedy.push(comment);
    }
    // Ordinary ones, the longest way round: a comment on a comment on a card,
    // whose board's name sorts last; and one that names eight cards.
    let mut names = Vec::new();
    for i in 0..8 {
        let (board, d) = (format!("30301:{me}:zz{i}"), format!("zz{i}"));
        db.put(&format!("zz-board{i}"), &me, 30301, &[&["d", &d], zone]);
        let card = format!("zz-card{i}");
        db.put(&card, &me, 30302, &[&["d", &card], &["a", &board], zone]);
        db.put(&format!("zz-comment{i}"), "member", 1111, &[&["e", &card]]);
        db.post(&format!("zz-post{i}"), "zz-chan");
        names.push([card, format!("zz-comment{i}"), format!("zz-post{i}")]);
    }
    db.c.execute_batch("COMMIT").unwrap();
    let by = |author: &str, targets: &[&String]| {
        let mut comment = event(1111, &[]);
        comment.pubkey = author.into();
        comment.tags = targets
            .iter()
            .map(|t| vec!["e".into(), t.to_string()])
            .collect();
        comment
    };
    let mut ordinary: Vec<NostrEvent> = names
        .iter()
        .flatten()
        .map(|name| by("member", &[name]))
        .collect();
    let cards: Vec<&String> = names.iter().map(|n| &n[0]).collect();
    ordinary.push(by("another", &cards));

    let first = [ordinary.clone(), greedy.clone()].concat();
    let last = [greedy.clone(), ordinary.clone()].concat();
    let mut left_out = Vec::new();
    for page in [&first, &last, &last] {
        db.statements.set(0);
        let got = page_of(&db, page);
        assert!(db.statements.get() <= MAX_PAGE_LOOKUPS);
        for comment in &ordinary {
            for target in reference_targets(comment) {
                let alone = db.one_by_one(&target, 1);
                assert!(alone.is_ok(), "{target}");
                assert_eq!(got.places[&target], alone, "{target}");
            }
        }
        assert_eq!(got.zones.get("zz-chan"), Some(&None));
        let mut out: Vec<String> = got
            .places
            .into_iter()
            .filter(|p| p.1 == Err(Unavailable))
            .map(|p| p.0)
            .collect();
        out.sort();
        left_out.push(out);
    }
    assert!(!left_out[0].is_empty(), "the page is not too large to load");
    assert_eq!(left_out[1], left_out[2]);
}

/// A name counts for as long as it is in the statement, where a character may
/// take six.
#[test]
fn a_name_costs_what_it_takes_in_the_statement() {
    let name = "\u{1}\"".repeat(100);
    for key in [
        Key::Id(name.clone()),
        Key::Envelopes(name.clone()),
        Key::Address(30301, name.clone(), name.clone()),
        Key::List(10_050, name.clone()),
    ] {
        let written = key.json().len();
        assert!(written > 800, "{key:?}");
        assert!(key.cost() >= written, "{key:?}: {}", key.cost());
    }
}

/// The turn of an event is what its author has asked for up to it.
#[test]
fn an_authors_events_share_one_turn() {
    // One comment each, and one author with many small ones.
    let mut events = vec![("many", 10); 5];
    events.extend([("one", 10), ("two", 25), ("three", 1_000)]);
    let order = fair_order(&events);
    assert_eq!(order, [0, 5, 1, 6, 2, 3, 4, 7]);
}

/// Channels are looked up in the same order: one comment on a post keeps its
/// place whatever another names.
#[test]
fn the_zones_of_channels_are_shared_out_too() {
    let db = Sqlite::new();
    db.c.execute_batch("BEGIN").unwrap();
    let mut page = Vec::new();
    // A statement by id and one for its zone for every thousand: more than there are.
    for i in 0..(MAX_PAGE_LOOKUPS / 2 + 2) * BATCH_IDS / 8 {
        let mut comment = event(1111, &[]);
        comment.pubkey = "greedy".into();
        for j in i * 8..i * 8 + 8 {
            db.post(&format!("post{j}"), &format!("chan{j}"));
            comment.tags.push(vec!["e".into(), format!("post{j}")]);
        }
        page.push(comment);
    }
    db.post("zz", "zz-chan");
    db.c.execute_batch("COMMIT").unwrap();
    page.push(reaction("zz"));
    let got = page_of(&db, &page);
    assert_eq!(got.zones.get("zz-chan"), Some(&None));
    assert!(
        got.zones.len() < page.len() * 8 - 8,
        "the page is not too large"
    );
    assert!(db.statements.get() <= MAX_PAGE_LOOKUPS);
}

/// A private message that is gone leaves nothing to say whom it was for, so
/// what was said of it is its author's: not the admin's, and not a stranger's.
#[test]
fn what_was_said_of_a_deleted_private_message_stays_private() {
    let zones = ZoneConfig::from_json("[]");
    let viewer = |key: &str, admin: bool| super::super::nip_handlers::ViewerContext {
        session_pubkey: Some(key.into()),
        access_pubkey: Some(key.into()),
        is_admin: admin,
        viewer_cohorts: vec![],
        viewer_is_admin: admin,
        recipient_keys: vec![],
        reads_reports: Default::default(),
    };
    for kind in [4, 13, 14, 1059] {
        let db = Sqlite::new();
        db.put("dm", "sender", kind, &[&["p", "recipient"]]);
        db.put("on-dm", "recipient", 1111, &[&["e", "dm"]]);
        let readers = |target: &str| {
            let mut comment = reaction(target);
            comment.pubkey = "recipient".into();
            let page = page_of(&db, std::slice::from_ref(&comment));
            let scope = block_on(page.scope(&comment, &zones));
            let people = [
                ("sender", false),
                ("recipient", false),
                ("admin", true),
                ("other", false),
            ];
            people.map(|(who, admin)| {
                let ctx = viewer(who, admin);
                let read = super::super::nip_handlers::reference_read_decision(
                    &scope,
                    &zones,
                    &ctx,
                    who == "recipient",
                );
                !matches!(read, super::super::nip_handlers::ReadDecision::Withhold)
            })
        };
        for target in ["dm", "on-dm"] {
            let [_, recipient, admin, other] = readers(target);
            assert!(recipient && !admin && !other, "{kind}, there: {target}");
        }
        db.c.execute("DELETE FROM events WHERE id = 'dm'", [])
            .unwrap();
        for target in ["dm", "on-dm"] {
            assert_eq!(
                readers(target),
                [false, true, false, false],
                "{kind}, gone: {target}"
            );
        }
    }
}

/// Someone outside the zone gets one answer, the same to the letter, about
/// what is there and what is not, in every form and kind. Someone who may read
/// it is told when it is writing that they lack.
#[test]
fn a_refusal_does_not_say_whether_a_hidden_thing_exists() {
    let me = "a".repeat(64);
    let db = Sqlite::new();
    let zone: &[&str] = &["zone", "zone2"];
    let at = |kind: u64, d: &str| format!("{kind}:{me}:{d}");
    let board = at(30301, "board");
    db.c.execute("INSERT INTO channel_zones VALUES ('locked', 'zone2')", [])
        .unwrap();
    db.post("post", "locked");
    db.envelope("envelope", "admin", "sealed", "locked");
    db.put("board", &me, 30301, &[&["d", "board"], zone]);
    db.put("card", &me, 30302, &[&["d", "card"], &["a", &board], zone]);
    db.put("date", &me, 31923, &[&["d", "date"], &["zone", "family"]]);
    db.put("answer", &me, 31925, &[&["d", "yes"], &["e", "date"]]);
    db.put(
        "intent",
        &me,
        38000,
        &[&["d", "intent"], &["a", &board], zone],
    );
    db.put("message", &me, 4, &[&["p", &me]]);
    db.put("comment", &me, 1111, &[&["e", "post"]]);
    db.put("report", &me, 1984, &[&["e", "post"]]);
    db.put("on-report", &me, 1111, &[&["e", "report"]]);
    let cfg = ZoneConfig::from_json(
        r#"[{"id":"zone2","required_cohorts":["m"],"visibility":"locked"},
            {"id":"family","required_cohorts":["family"],"visibility":"hidden"}]"#,
    );
    let outsider = "b".repeat(64);
    let refusal = |target: &str, kind: u64, cohorts: &[&str]| {
        let cohorts: Vec<String> = cohorts.iter().map(|c| c.to_string()).collect();
        let mut event = reaction(target);
        event.kind = kind;
        let page = page_of(&db, std::slice::from_ref(&event));
        let writer = Person {
            pubkey: Some(&outsider),
            inbox_keys: &[],
            cohorts: &cohorts,
            is_admin: false,
        };
        reference_write_rejection(
            &block_on(page.scope(&event, &cfg)),
            kind,
            false,
            |limit| limit.shown_to(&writer, |zone| cfg.cohorts_can_read(zone, &cohorts)),
            |_| false,
            |zone| zone == "zone2",
            |_| false,
        )
    };
    let there = [
        "post", "sealed", "board", "card", "date", "answer", "intent", "comment",
    ]
    .map(String::from)
    .into_iter()
    .chain([
        board.clone(),
        at(30302, "card"),
        at(31923, "date"),
        at(31925, "yes"),
        at(38000, "intent"),
    ]);
    // A report, and what is said of one, are not there for anybody.
    let not_there = [
        "gone".to_string(),
        at(30301, "gone"),
        at(31923, "gone"),
        "report".to_string(),
        "on-report".to_string(),
    ];
    for kind in [7, 1111, 1984] {
        for id in &not_there {
            for cohorts in [&[][..], &["m", "family"]] {
                let unknown = Some("blocked: referenced event unknown");
                assert_eq!(refusal(id, kind, cohorts), unknown, "{id} {kind}");
            }
        }
        for id in there.clone().chain(["message".to_string()]) {
            let gone = refusal("gone", kind, &[]);
            assert_eq!(refusal(&id, kind, &[]), gone, "{id} {kind}");
        }
        for id in there.clone() {
            let told = refusal(&id, kind, &["m", "family"]);
            let quotes = id.contains("intent");
            let want = match kind {
                7 if !quotes => Some("zone access denied"),
                1111 if !quotes => Some("zone access denied"),
                1111 => Some("blocked: encrypted zone requires zone-key ciphertext"),
                _ => None,
            };
            assert_eq!(told, want, "{id} {kind}");
        }
    }
    // The handler asks this before it looks at anything else about the target.
    let src = include_str!("nip_handlers.rs");
    let handler = &src[src
        .find("let scope = self.resolve_reference_scope(&event")
        .unwrap()..];
    let position = |text: &str| handler.find(text).unwrap();
    let asked = position("match judged_by_groups(self, &principal, judge).await {");
    assert!(position("reference_unseen(&scope, is_admin, ") < asked);
    assert!(asked < position("self.reference_pinned_zones(&event"));
    assert!(asked < position("trust::has_zone_write_access("));
}

#[test]
fn the_page_statements_search_by_index() {
    let db = Sqlite::new();
    for (sql, binds) in [
        (TARGETS_BY_IDS_SQL, 1),
        (SEALED_TARGETS_SQL, 3),
        (TARGETS_BY_ADDRESS_SQL, 1),
        (TARGETS_BY_AUTHOR_SQL, 1),
        (CHANNEL_ZONES_SQL, 1),
    ] {
        let args: Vec<&dyn rusqlite::ToSql> = vec![&"[]"; binds];
        let mut st = db.c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = st
            .query_map(args.as_slice(), |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in ["e", "s", "t", "z", "v"] {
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
        assert!(before.contains("let page = self.reference_page(&events, &zones).await;"));
        let after = &src[at..at + 700];
        assert!(after.contains(".authorize_event(event, &ctx, &zones, Some(&page))"));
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
    let got = block_on(resolve(&db, "comment", &known));
    assert_eq!(got, Resolution::Unavailable);
}

#[test]
fn a_caller_without_hops_is_refused_a_reference_to_a_reference() {
    let db = Sqlite::new();
    db.post("post", "chan");
    db.put("comment", "member", 1111, &[&["e", "post"]]);
    let placed = Ok(vec!["chan".into()]);
    assert_eq!(db.one_by_one("post", 0), placed);
    assert_eq!(db.one_by_one("comment", 0), Err(Missing));
    assert_eq!(db.one_by_one("comment", 1), placed);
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
    let placed_by =
        |e: &NostrEvent, readers, answered| own_places(e, readers, answered, AuthMode::Nip42);
    let zone = |rule: ZoneRule| {
        let zone = "zone2".into();
        Place::Within(RefZone { zone, rule }.into())
    };
    let members = || Some(Readers::Zones(vec!["zone2".into()]));
    let board = format!("30301:{}:board", "a".repeat(64));
    for kind in [30301, 30302] {
        let e = event(kind, &[&["d", "x"], &["a", &board]]);
        assert!(has_own_places(&e), "{kind}");
        assert_eq!(placed_by(&e, members(), None), [zone(ZoneRule::Post)]);
        assert_eq!(placed_by(&e, Some(Readers::Everyone), None), []);
        let author = Some(Readers::AuthorOnly);
        assert_eq!(placed_by(&e, author, None), [Place::Hidden]);
    }
    for kind in [38000, 31402, 31403, 42] {
        let e = event(kind, &[&["a", &board]]);
        assert!(has_own_places(&e), "{kind}");
        assert_eq!(placed_by(&e, members(), None), [zone(ZoneRule::Quote)]);
    }
    for kind in [31922, 31923] {
        for venue in [None, Some("hall".to_string())] {
            let mut e = event(kind, &[&["zone", "zone2"]]);
            if let Some(venue) = &venue {
                e.tags.push(vec!["venue".into(), venue.clone()]);
            }
            assert!(has_own_places(&e), "{kind}");
            let placed = placed_by(&e, None, None);
            assert_eq!(placed, [zone(ZoneRule::Calendar(venue))]);
        }
        assert_eq!(placed_by(&event(kind, &[]), None, None), [], "{kind}");
    }
    // An answer is placed by the event it answers, never by its own tag.
    let rsvp = event(31925, &[&["e", "date"], &["zone", "public"]]);
    assert!(has_own_places(&rsvp));
    let answered = Some(("zone2".to_string(), None));
    let placed = placed_by(&rsvp, None, answered);
    assert_eq!(placed, [zone(ZoneRule::Calendar(None))]);
    assert_eq!(placed_by(&rsvp, None, None), [Place::Hidden]);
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
    let card = || ("card", Ok(vec![Place::Within(post.clone().into())]));
    let zones = |all: &[&RefZone]| {
        RefScope::Within(all.iter().map(|z| Limit::Zone((*z).clone())).collect())
    };
    assert_eq!(scope(&[open()]), RefScope::Unscoped);
    assert_eq!(scope(&[open(), card()]), zones(&[&post]));
    let locked = ("locked-post", Ok(vec!["locked".into()]));
    assert_eq!(scope(&[locked, card()]), zones(&[&post]), "once");
    let both = Ok(vec!["locked".into(), Place::Within(date.clone().into())]);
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
    for (sql, by_d) in [
        (TARGETS_BY_ADDRESS_SQL, true),
        (TARGETS_BY_AUTHOR_SQL, false),
    ] {
        let mut st = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = st
            .query_map([&"[]"], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let of = |text: &str| plan.iter().find(|l| l.contains(text)).expect(text);
        assert_eq!(
            of("idx_events_replaceable (kind=? AND pubkey=?").contains("d_tag=?"),
            by_d
        );
        of("SEARCH e USING INDEX sqlite_autoindex_events_1 (id=?)");
    }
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
    let places = vec![Place::Within("zone2".into()), Place::Hidden];
    memos.remember("card", Resolution::Changing(places.clone()), 100);
    for hops in [0, 1] {
        assert_eq!(memos.get("card", hops, 101), Some(Ok(places.clone())));
        assert_eq!(memos.get("card", hops, 110), None);
    }
}
