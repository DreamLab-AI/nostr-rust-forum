//! ADR-2039 topic pages: the exact SQL against SQLite with the relay's
//! schema, checked against the clients' own tag rules over the same seeded
//! events (edits, deletions, sealed and dual-present posts, expired and
//! crafted cross-channel events), plus selectors, the cap, refusals, the
//! memo and its invalidation, and the cost measurement.

use super::super::storage::Stored;
use super::*;
use crate::trust::{resolve_channel_zone, ZoneLookupError};
use crate::zone_config::ZoneConfig;
use nostr_bbs_core::NostrEvent;
use rusqlite::{types::Value, Connection};
use std::collections::HashSet;

const MIGRATION_0004: &str = include_str!("../../migrations/0004_event_tags.sql");
const NOW: u64 = 2_000_000;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// The relay's schema as `ensure_schema` leaves it. No migration of this
/// work is applied: the verb needs none.
fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
    c.execute_batch(crate::CHANNEL_CREATORS_CREATE_SQL).unwrap();
    c.execute_batch(MIGRATION_0004).unwrap();
    let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
    for s in crate::PROBE_BLIND_STMTS {
        c.execute_batch(s).unwrap();
    }
    for s in crate::PAGING_INDEX_STMTS {
        c.execute_batch(s).unwrap();
    }
    c
}

fn store(c: &Connection, events: &[NostrEvent]) {
    let tx = c.unchecked_transaction().unwrap();
    {
        let mut s = tx
            .prepare(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .unwrap();
        for e in events {
            s.execute(rusqlite::params![
                e.id,
                e.pubkey,
                e.created_at as i64,
                e.kind as i64,
                serde_json::to_string(&e.tags).unwrap(),
                e.content,
                e.sig
            ])
            .unwrap();
        }
    }
    tx.commit().unwrap();
}

fn delete(c: &Connection, id: &str) {
    c.execute("DELETE FROM events WHERE id = ?1", [id]).unwrap();
}

/// The SQLite side of [`TopicDb`], with the VM steps each statement took,
/// the rows it returned and what was logged.
struct Sqlite<'a> {
    c: &'a Connection,
    steps: std::cell::RefCell<Vec<(&'static str, i32, usize)>>,
    warnings: std::cell::RefCell<Vec<String>>,
    fail: std::cell::Cell<bool>,
}

impl<'a> Sqlite<'a> {
    fn new(c: &'a Connection) -> Self {
        Self {
            c,
            steps: Default::default(),
            warnings: Default::default(),
            fail: Default::default(),
        }
    }

    fn rows<T: serde::de::DeserializeOwned>(
        &self,
        label: &'static str,
        sql: &str,
        params: Vec<Value>,
    ) -> Result<Vec<T>, String> {
        if self.fail.get() {
            return Err("D1_ERROR: database is overloaded".into());
        }
        let mut s = self.c.prepare(sql).map_err(|e| e.to_string())?;
        let names: Vec<String> = s.column_names().map(|n| n.to_string()).collect();
        let out: Vec<T> = s
            .query_map(rusqlite::params_from_iter(params.iter()), |r| {
                let mut m = serde_json::Map::new();
                for (i, n) in names.iter().enumerate() {
                    let v = match r.get::<_, Value>(i)? {
                        Value::Null => serde_json::Value::Null,
                        Value::Integer(n) => serde_json::json!(n as f64),
                        Value::Real(f) => serde_json::json!(f),
                        Value::Text(t) => serde_json::Value::String(t),
                        Value::Blob(_) => serde_json::Value::Null,
                    };
                    m.insert(n.clone(), v);
                }
                Ok(serde_json::Value::Object(m))
            })
            .unwrap()
            .map(|v| serde_json::from_value(v.unwrap()).unwrap())
            .collect();
        let steps = s.get_status(rusqlite::StatementStatus::VmStep);
        self.steps.borrow_mut().push((label, steps, out.len()));
        Ok(out)
    }

    fn steps(&self, label: &str) -> i64 {
        self.steps
            .borrow()
            .iter()
            .filter(|(l, _, _)| *l == label)
            .map(|(_, s, _)| *s as i64)
            .sum()
    }

    fn statements(&self, label: &str) -> usize {
        self.steps
            .borrow()
            .iter()
            .filter(|(l, _, _)| *l == label)
            .count()
    }

    /// Rows the statements labelled `label` handed back to the relay.
    fn returned(&self, label: &str) -> usize {
        self.steps
            .borrow()
            .iter()
            .filter(|(l, _, _)| *l == label)
            .map(|(_, _, n)| *n)
            .sum()
    }

    fn total_statements(&self) -> usize {
        self.steps.borrow().len()
    }
}

impl TopicDb for Sqlite<'_> {
    async fn resolve_root(&self, id: &str) -> Result<Vec<StoredRow>, String> {
        self.rows(
            "resolve",
            RESOLVE_ROOT_SQL,
            vec![
                Value::Text(id.into()),
                Value::Integer(RESOLVE_LIMIT),
                Value::Integer(MAX_TAGS_CHARS as i64),
            ],
        )
    }

    async fn walk_probe(&self, channel: &str, key: &str) -> Result<Probe, String> {
        #[derive(serde::Deserialize)]
        struct Row {
            visited: f64,
            n: f64,
            bytes: f64,
        }
        let rows: Vec<Row> = self.rows(
            "probe",
            WALK_PROBE_SQL,
            vec![
                Value::Text(key.into()),
                Value::Text(channel.into()),
                Value::Integer(WALK_VISIT_CAP as i64 + 1),
                Value::Integer(MAX_TAGS_CHARS as i64),
            ],
        )?;
        Ok(Probe {
            visited: rows[0].visited as u64,
            rows: rows[0].n as u64,
            bytes: rows[0].bytes as u64,
        })
    }

    async fn walk(&self, channel: &str, key: &str) -> Result<Vec<StoredRow>, String> {
        self.rows(
            "walk",
            WALK_SQL,
            vec![
                Value::Text(key.into()),
                Value::Text(channel.into()),
                Value::Integer(WALK_VISIT_CAP as i64),
                Value::Integer(MAX_TAGS_CHARS as i64),
                Value::Integer(WALK_CAP as i64),
            ],
        )
    }

    fn warn(&self, message: &str) {
        self.warnings.borrow_mut().push(message.to_string());
    }
}

// ---------------------------------------------------------------------------
// Event shapes, as the forum writes them
// ---------------------------------------------------------------------------

fn hex(n: u64) -> String {
    format!("{n:064x}")
}

fn tag(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn ev(id: &str, pk: &str, ts: u64, kind: u64, tags: Vec<Vec<String>>) -> NostrEvent {
    NostrEvent {
        id: id.to_string(),
        pubkey: pk.to_string(),
        created_at: ts,
        kind,
        tags,
        content: format!("c{id}"),
        sig: "00".repeat(64),
    }
}

fn root(id: &str, ch: &str, ts: u64) -> NostrEvent {
    ev(
        id,
        &hex(7),
        ts,
        42,
        nostr_bbs_client_core::topics::topic_root_tags(ch),
    )
}

fn reply(id: &str, ch: &str, root_id: &str, ts: u64) -> NostrEvent {
    ev(
        id,
        &hex(8),
        ts,
        42,
        nostr_bbs_client_core::topics::topic_reply_tags(ch, root_id, "", None),
    )
}

fn quoting(id: &str, ch: &str, root_id: &str, quoted: &str, ts: u64) -> NostrEvent {
    ev(
        id,
        &hex(8),
        ts,
        42,
        nostr_bbs_client_core::topics::topic_reply_tags(ch, root_id, "", Some((quoted, ""))),
    )
}

/// An edit by the author [`reply`] posts as.
fn edit(id: &str, ch: &str, root_id: &str, target: &str, ts: u64) -> NostrEvent {
    edit_by(id, ch, root_id, target, &hex(8), ts)
}

/// An edit signed by `pk`. The root's author is `hex(7)`, a reply's `hex(8)`.
fn edit_by(id: &str, ch: &str, root_id: &str, target: &str, pk: &str, ts: u64) -> NostrEvent {
    ev(
        id,
        pk,
        ts,
        42,
        nostr_bbs_client_core::topics::edit_tags(ch, Some((root_id, "")), target),
    )
}

/// A reply whose stored tags are `chars` characters long.
fn padded_reply(id: &str, ch: &str, root_id: &str, ts: u64, chars: usize) -> NostrEvent {
    let mut e = reply(id, ch, root_id, ts);
    let bare = serde_json::to_string(&e.tags).unwrap().len();
    // One more tag `,["x","…"]` costs 9 characters around its value.
    e.tags.push(tag(&["x", &"p".repeat(chars - bare - 9)]));
    assert_eq!(serde_json::to_string(&e.tags).unwrap().len(), chars);
    e
}

/// A sealed envelope (outer shape only; the content is never opened here).
fn sealed(id: &str, ch: &str, inner: &str, reply_to: Option<&str>, ts: u64) -> NostrEvent {
    let mut tags = vec![
        tag(&["e", ch, "", "root"]),
        tag(&["zk", "staff", "1", &"ab".repeat(32)]),
        tag(&["sealed", inner, "1"]),
    ];
    match reply_to {
        Some(r) => tags.push(tag(&["e", r, "", "reply"])),
        None => tags.push(tag(&["t", "topic"])),
    }
    ev(id, &"99".repeat(32), ts, 42, tags)
}

const C: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
const D: &str = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

fn id_of(s: &str) -> Id {
    Id::parse(s).unwrap()
}

/// The index of `root_id` in `channel`; panics when it is not a topic.
fn index(c: &Connection, channel: &str, root_id: &str) -> TopicIndex {
    match block_on(compute(&Sqlite::new(c), channel, root_id, NOW)).unwrap() {
        Some(Walked::Index(ix)) => ix,
        Some(Walked::TooLarge { .. }) => panic!("topic past the cap"),
        None => panic!("no such topic"),
    }
}

fn post_ids(ix: &TopicIndex) -> Vec<String> {
    ix.posts().iter().map(|p| p.id.to_string()).collect()
}

fn page_ids(answer: &serde_json::Value) -> Vec<String> {
    answer["posts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p[0].as_str().unwrap().to_string())
        .collect()
}

/// A topic of `n` posts (the root, then `n - 1` replies one second apart):
/// the root is `hex(1)` at 1,000, reply `k` is `hex(100 + k)` at `1,000 + k`.
fn plain_topic(c: &Connection, n: u64) -> Vec<String> {
    let r = hex(1);
    let mut events = vec![root(&r, C, 1_000)];
    for k in 1..n {
        events.push(reply(&hex(100 + k), C, &r, 1_000 + k));
    }
    store(c, &events);
    events.into_iter().map(|e| e.id).collect()
}

// ---------------------------------------------------------------------------
// The counting rule, against the clients' own tag readers
// ---------------------------------------------------------------------------

/// The client rule: the stored events `topics::pages::counts_as_post`
/// counts (the root among them), minus an envelope whose original is
/// itself counted, the root first and the rest in `(created_at, id)` order.
fn oracle(channel: &str, keys: &[String], all: &[NostrEvent]) -> Vec<String> {
    let counts = |e: &&NostrEvent| {
        nostr_bbs_client_core::topics::pages::counts_as_post(e, channel, keys, NOW)
    };
    let counted: HashSet<&str> = all.iter().filter(counts).map(|e| e.id.as_str()).collect();
    let mut posts: Vec<&NostrEvent> = all
        .iter()
        .filter(counts)
        .filter(|e| {
            nostr_bbs_sealed_original::parse_sealed(&e.tags)
                .is_none_or(|s| !counted.contains(s.inner_id.as_str()))
        })
        .collect();
    let is_root = |e: &NostrEvent| keys.contains(&e.id);
    posts.sort_by(|a, b| {
        is_root(b)
            .cmp(&is_root(a))
            .then(a.created_at.cmp(&b.created_at))
            .then(a.id.cmp(&b.id))
    });
    posts.into_iter().map(|e| e.id.clone()).collect()
}

/// A small deterministic generator.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A seeded topic in `C` under root `hex(1)`: replies with same-second
/// ties, quotes, edits (of replies, of the root, of edits), reactions,
/// kind-1111 comments, expired and not-yet-expired replies, sealed replies
/// alone and beside their originals, a reply filed in `D`, another topic in
/// `C`, then deletions. Returns what is stored.
fn seeded(c: &Connection, seed: u64) -> Vec<NostrEvent> {
    let mut rng = Lcg(seed);
    let mut next_id = 1_000u64;
    let mut id = || {
        next_id += 1;
        // Ids out of insertion order, so ties are not broken by arrival.
        hex(next_id.wrapping_mul(0x9e37_79b9) % 1_000_003 + 10_000)
    };
    let r = hex(1);
    let other = hex(2);
    let mut all = vec![root(&r, C, 1_000), root(&other, C, 1_001)];
    let mut replies: Vec<String> = Vec::new();
    for _ in 0..(60 + rng.below(40)) {
        let ts = 1_100 + rng.below(40);
        let rid = id();
        match rng.below(10) {
            0 => {
                let quoted = replies.last().cloned().unwrap_or_else(|| r.clone());
                all.push(quoting(&rid, C, &r, &quoted, ts));
            }
            1 => {
                let mut x = reply(&rid, C, &r, ts);
                x.tags.push(tag(&["expiration", &(NOW - 1).to_string()]));
                all.push(x);
            }
            2 => {
                let mut x = reply(&rid, C, &r, ts);
                x.tags.push(tag(&["expiration", &(NOW + 100).to_string()]));
                all.push(x);
            }
            3 => all.push(sealed(&rid, C, &id(), Some(&r), ts)),
            5 => {
                // The plaintext reply has expired, its envelope has not:
                // the envelope is the post.
                let inner = id();
                let mut x = reply(&inner, C, &r, ts);
                x.tags.push(tag(&["expiration", &(NOW - 1).to_string()]));
                all.push(x);
                all.push(sealed(&rid, C, &inner, Some(&r), ts));
            }
            4 => {
                // Dual-present: the plaintext reply beside its envelope.
                let inner = id();
                all.push(reply(&inner, C, &r, ts));
                all.push(sealed(&rid, C, &inner, Some(&r), ts));
                replies.push(inner);
                continue;
            }
            _ => all.push(reply(&rid, C, &r, ts)),
        }
        replies.push(rid);
        if rng.below(5) == 0 {
            let target = replies[rng.below(replies.len() as u64) as usize].clone();
            let e1 = id();
            all.push(edit(&e1, C, &r, &target, 5_000 + rng.below(50)));
            if rng.below(2) == 0 {
                all.push(edit(&id(), C, &r, &e1, 6_000));
            }
        }
        if rng.below(4) == 0 {
            all.push(ev(&id(), &hex(6), 7_000, 7, vec![tag(&["e", &r])]));
        }
    }
    all.push(edit(&id(), C, &r, &r, 9_000));
    // Never posts: a comment kind, a reply filed elsewhere, another topic's
    // reply that only quotes this root, a reply to the other topic.
    all.push(ev(
        &id(),
        &hex(6),
        1_150,
        1111,
        vec![tag(&["e", C, "", "root"]), tag(&["e", &r, "", "reply"])],
    ));
    all.push(reply(&id(), D, &r, 1_120));
    all.push(ev(
        &id(),
        &hex(6),
        1_130,
        42,
        vec![
            tag(&["e", C, "", "root"]),
            tag(&["e", &other, "", "reply"]),
            tag(&["e", &r, "", "quote"]),
        ],
    ));
    all.push(reply(&id(), C, &other, 1_125));
    store(c, &all);

    let mut gone: HashSet<String> = HashSet::new();
    for _ in 0..6 {
        gone.insert(replies[rng.below(replies.len() as u64) as usize].clone());
    }
    for g in &gone {
        delete(c, g);
    }
    all.retain(|e| !gone.contains(&e.id));
    all
}

#[test]
fn ordinals_equal_the_client_rule_on_seeded_topics() {
    for seed in 1..=12u64 {
        let c = db();
        let all = seeded(&c, seed);
        let ix = index(&c, C, &hex(1));
        let want = oracle(C, &[hex(1)], &all);
        assert_eq!(want[0], hex(1), "the root is post #1");
        assert_eq!(post_ids(&ix), want, "seed {seed}");
        assert!(want.len() > 40, "seed {seed}: a topic of several pages");

        // The pages, concatenated, are the same order with no gap or repeat.
        let pages = want.len().div_ceil(PER_PAGE);
        let mut paged: Vec<String> = Vec::new();
        for k in 1..=pages {
            let a = ix.answer(&hex(1), &Selector::Page(k as u64));
            assert_eq!(a["page"], k, "seed {seed}");
            assert_eq!(a["pages"], pages, "seed {seed}");
            assert_eq!(a["total"], want.len(), "seed {seed}");
            let ids = page_ids(&a);
            assert!(ids.len() <= PER_PAGE);
            if k < pages {
                assert_eq!(ids.len(), PER_PAGE, "seed {seed}: page {k} is full");
            }
            paged.extend(ids);
        }
        assert_eq!(paged, want, "seed {seed}");
    }
}

#[test]
fn an_unexpired_envelope_of_an_expired_original_is_the_post() {
    // The seed on which a rule that looks at every stored row and one that
    // looks at what counts disagree: the original is stored but expired.
    let c = db();
    let r = hex(1);
    let mut gone = reply(&hex(2), C, &r, 1_010);
    gone.tags.push(tag(&["expiration", &(NOW - 1).to_string()]));
    let all = [
        root(&r, C, 1_000),
        gone,
        sealed(&hex(3), C, &hex(2), Some(&r), 1_010),
        reply(&hex(4), C, &r, 1_020),
    ];
    store(&c, &all);
    let ix = index(&c, C, &r);
    assert_eq!(post_ids(&ix), vec![r.clone(), hex(3), hex(4)]);
    assert_eq!(post_ids(&ix), oracle(C, std::slice::from_ref(&r), &all));
}

#[test]
fn the_root_is_post_one_and_counts_toward_the_first_page() {
    let c = db();
    let ids = plain_topic(&c, 26);
    let ix = index(&c, C, &hex(1));
    let first = ix.answer(&hex(1), &Selector::Page(1));
    assert_eq!(page_ids(&first), ids[..25], "the root and 24 replies");
    assert_eq!(first["posts"][0][0], hex(1));
    assert_eq!(
        (first["total"].clone(), first["pages"].clone()),
        (26.into(), 2.into())
    );
    let second = ix.answer(&hex(1), &Selector::Page(2));
    assert_eq!(page_ids(&second), ids[25..]);
    // Exactly 25 posts are one page.
    let c = db();
    plain_topic(&c, 25);
    assert_eq!(
        index(&c, C, &hex(1)).answer(&hex(1), &Selector::Last)["pages"],
        1
    );
}

#[test]
fn a_topic_with_no_replies_is_one_page_of_one_post() {
    let c = db();
    store(&c, &[root(&hex(1), C, 1_000)]);
    let a = index(&c, C, &hex(1)).answer(&hex(1), &Selector::Last);
    assert_eq!(a["total"], 1);
    assert_eq!(a["pages"], 1);
    assert_eq!(a["page"], 1);
    assert_eq!(a["posts"], serde_json::json!([[hex(1), 1_000, null, null]]));
    assert_eq!(a["last"], serde_json::json!([1_000, hex(1)]));
}

#[test]
fn the_answer_has_the_contract_shape() {
    let c = db();
    let r = hex(1);
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            quoting(&hex(3), C, &r, &hex(2), 1_020),
            sealed(&hex(4), C, &hex(5), Some(&r), 1_030),
        ],
    );
    let a = index(&c, C, &r).answer(&r, &Selector::Page(1));
    assert_eq!(
        a,
        serde_json::json!({
            "channel": C,
            "root": r,
            "keys": [r],
            "as_of": NOW,
            "per_page": 25,
            "total": 4,
            "pages": 1,
            "page": 1,
            "fields": ["id", "created_at", "original", "quote"],
            "posts": [
                [r, 1_000, null, null],
                [hex(2), 1_010, null, null],
                [hex(3), 1_020, null, hex(2)],
                [hex(4), 1_030, hex(5), null],
            ],
            "edits": [],
            "focus": null,
            "first_unread": null,
            "last": [1_030, hex(4)],
        })
    );
}

#[test]
fn page_numbers_are_clamped() {
    let c = db();
    plain_topic(&c, 60);
    let ix = index(&c, C, &hex(1));
    assert_eq!(ix.answer(&hex(1), &Selector::Page(0))["page"], 1);
    assert_eq!(ix.answer(&hex(1), &Selector::Page(3))["page"], 3);
    assert_eq!(ix.answer(&hex(1), &Selector::Page(99))["page"], 3);
    assert_eq!(ix.answer(&hex(1), &Selector::Page(u64::MAX))["page"], 3);
    assert_eq!(ix.answer(&hex(1), &Selector::Last)["page"], 3);
}

// ---------------------------------------------------------------------------
// Edits and deletions
// ---------------------------------------------------------------------------

#[test]
fn edits_never_count_and_ride_with_their_targets_page() {
    let c = db();
    let ids = plain_topic(&c, 30);
    let r = hex(1);
    let (on_first, on_second) = (ids[3].clone(), ids[27].clone());
    store(
        &c,
        &[
            edit(&hex(900), C, &r, &on_first, 5_000),
            edit(&hex(901), C, &r, &on_second, 5_001),
            // An edit of an edit follows its chain to the post.
            edit(&hex(902), C, &r, &hex(900), 5_002),
            // An edit of the root: wanted on every page (the title).
            edit_by(&hex(903), C, &r, &r, &hex(7), 5_003),
            // An edit of a post that is not in this topic.
            edit(&hex(904), C, &r, &hex(77_777), 5_004),
        ],
    );
    let ix = index(&c, C, &r);
    assert_eq!(post_ids(&ix), ids, "no edit is a post");
    let first = ix.answer(&r, &Selector::Page(1));
    assert_eq!(first["total"], 30);
    assert_eq!(
        first["edits"],
        serde_json::json!([[hex(900), on_first], [hex(902), hex(900)], [hex(903), r]])
    );
    let second = ix.answer(&r, &Selector::Page(2));
    assert_eq!(
        second["edits"],
        serde_json::json!([[hex(901), on_second], [hex(903), r]])
    );
}

#[test]
fn a_post_lists_the_chain_its_author_made_and_no_one_elses_edit() {
    let c = db();
    let r = hex(1);
    let (author, forger) = (hex(8), hex(66));
    let mut events = vec![
        root(&r, C, 1_000),
        reply(&hex(2), C, &r, 1_010),
        reply(&hex(3), C, &r, 1_020),
    ];
    // Ten edits of post 2 by its author, each replacing the post itself:
    // the clients show the newest, so that is the one listed.
    for k in 0..10u64 {
        events.push(edit(&hex(100 + k), C, &r, &hex(2), 5_000 + k));
    }
    // Post 3: a chain of five, each editing the one before.
    events.push(edit(&hex(200), C, &r, &hex(3), 6_000));
    for k in 1..5u64 {
        events.push(edit(&hex(200 + k), C, &r, &hex(199 + k), 6_000 + k));
    }
    // Forged: someone else's edits of both posts and of the root, dated a
    // week ahead so they would be the newest of all.
    for (k, target) in [&hex(2), &hex(3), &r, &hex(109), &hex(200)]
        .into_iter()
        .enumerate()
    {
        events.push(edit_by(
            &hex(900 + k as u64),
            C,
            &r,
            target,
            &forger,
            9_000_000,
        ));
    }
    assert_ne!(author, forger);
    store(&c, &events);
    let ix = index(&c, C, &r);
    let a = ix.answer(&r, &Selector::Last);
    assert_eq!(a["total"], 3, "no edit is a post");
    assert_eq!(
        a["edits"],
        serde_json::json!([
            [hex(109), hex(2)],
            [hex(200), hex(3)],
            [hex(201), hex(200)],
            [hex(202), hex(201)]
        ]),
        "the author's newest edit of post 2; the first hops of post 3's chain"
    );
    // A link to a superseded edit still lands on its post; one to a forged
    // edit finds nothing.
    let focus = |id: u64| ix.answer(&r, &Selector::Focus(Some(id_of(&hex(id)))))["focus"].clone();
    assert_eq!(focus(100), hex(2));
    assert_eq!(focus(204), hex(3));
    assert_eq!(focus(900), serde_json::Value::Null);
}

#[test]
fn a_flood_of_edits_on_one_post_does_not_displace_another_posts_edit() {
    // A sealed post's author is not readable here, so its edits cannot be
    // checked by author. A flood of them never costs another post its edit.
    let c = db();
    let r = hex(1);
    let mut events = vec![
        root(&r, C, 1_000),
        reply(&hex(2), C, &r, 1_010),
        sealed(&hex(3), C, &hex(4), Some(&r), 1_020),
        edit(&hex(50), C, &r, &hex(2), 2_000),
        edit_by(&hex(51), C, &r, &r, &hex(7), 2_001),
    ];
    for k in 0..500u64 {
        // Five hundred edits of the sealed post, by fifty signers.
        let signer = hex(6_000 + k % 50);
        events.push(edit_by(
            &hex(1_000 + k),
            C,
            &r,
            &hex(4),
            &signer,
            9_000_000 + k,
        ));
    }
    store(&c, &events);
    let ix = index(&c, C, &r);
    let a = ix.answer(&r, &Selector::Last);
    assert_eq!(
        a["edits"],
        serde_json::json!([
            [hex(50), hex(2)],
            [hex(51), r],
            [hex(1_497), hex(4)],
            [hex(1_498), hex(4)],
            [hex(1_499), hex(4)]
        ])
    );
}

#[test]
fn one_signer_cannot_push_anothers_edit_off_a_sealed_post() {
    // The real author's edit of a sealed post, then someone else's edits of
    // it dated a week ahead: each signer has one place, so the author's
    // edit stays listed however many the other posts.
    let c = db();
    let r = hex(1);
    let (author, other) = (hex(8), hex(66));
    let mut events = vec![
        root(&r, C, 1_000),
        sealed(&hex(3), C, &hex(4), Some(&r), 1_020),
        edit_by(&hex(40), C, &r, &hex(4), &author, 2_000),
        edit_by(&hex(41), C, &r, &hex(4), &author, 2_500),
    ];
    for k in 0..10u64 {
        events.push(edit_by(
            &hex(900 + k),
            C,
            &r,
            &hex(4),
            &other,
            NOW + 600_000 + k,
        ));
    }
    // And a chain of the other signer's own edits.
    events.push(edit_by(&hex(950), C, &r, &hex(909), &other, NOW + 600_100));
    store(&c, &events);
    let want = serde_json::json!([[hex(41), hex(4)], [hex(909), hex(4)]]);
    assert_eq!(index(&c, C, &r).answer(&r, &Selector::Last)["edits"], want);

    // The same when the edits arrive one by one against a memoised topic.
    let c = db();
    store(&c, &events[..2]);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let n = told(&c, &pages, &s, &r, &events[2..]);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &r);
    assert_eq!(s.total_statements(), n, "no walk");
    assert_eq!(ask(&pages, &s, &r, Selector::Last, NOW + 1)["edits"], want);
}

#[test]
fn deleting_a_post_shifts_the_later_ones_up() {
    let c = db();
    let ids = plain_topic(&c, 30);
    let r = hex(1);
    let before = index(&c, C, &r);
    assert_eq!(page_ids(&before.answer(&r, &Selector::Page(2))), ids[25..]);
    delete(&c, &ids[10]);
    let after = index(&c, C, &r);
    let a = after.answer(&r, &Selector::Page(2));
    assert_eq!(a["total"], 29);
    assert_eq!(page_ids(&a), ids[26..], "one post moved to the first page");
    // A link by id still lands on the post.
    let f = after.answer(&r, &Selector::Focus(Some(id_of(&ids[26]))));
    assert_eq!(
        (f["page"].clone(), f["focus"].clone()),
        (2.into(), ids[26].clone().into())
    );
    let f = after.answer(&r, &Selector::Focus(Some(id_of(&ids[25]))));
    assert_eq!(f["page"], 1);
}

#[test]
fn expired_and_foreign_events_are_not_posts() {
    let c = db();
    let r = hex(1);
    let mut gone = reply(&hex(2), C, &r, 1_010);
    gone.tags.push(tag(&["expiration", &(NOW - 5).to_string()]));
    let mut live = reply(&hex(3), C, &r, 1_020);
    live.tags.push(tag(&["expiration", &(NOW + 5).to_string()]));
    store(
        &c,
        &[
            root(&r, C, 1_000),
            gone,
            live,
            // Filed in D, naming C's root: a reader of C learns nothing.
            reply(&hex(4), D, &r, 1_030),
            ev(&hex(5), &hex(6), 1_040, 7, vec![tag(&["e", &r])]),
        ],
    );
    assert_eq!(post_ids(&index(&c, C, &r)), vec![r.clone(), hex(3)]);
}

// ---------------------------------------------------------------------------
// Sealed posts and root aliasing
// ---------------------------------------------------------------------------

#[test]
fn an_envelope_beside_its_original_is_not_a_second_post() {
    let c = db();
    let r = hex(1);
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            sealed(&hex(3), C, &hex(2), Some(&r), 1_010),
            // Sealed only: listed under its envelope id with the original.
            sealed(&hex(4), C, &hex(5), Some(&r), 1_020),
        ],
    );
    let a = index(&c, C, &r).answer(&r, &Selector::Last);
    assert_eq!(
        a["posts"],
        serde_json::json!([
            [r, 1_000, null, null],
            [hex(2), 1_010, null, null],
            [hex(4), 1_020, hex(5), null]
        ])
    );
}

#[test]
fn a_sealed_root_is_one_topic_under_its_envelope_and_its_original() {
    // The original is purged: the envelope is post #1, replies name either.
    let c = db();
    let (env, inner) = (hex(1), hex(2));
    store(
        &c,
        &[
            sealed(&env, C, &inner, None, 1_000),
            sealed(&hex(3), C, &hex(4), Some(&inner), 1_010),
            reply(&hex(5), C, &inner, 1_020),
            reply(&hex(6), C, &env, 1_030),
        ],
    );
    let by_env = index(&c, C, &env);
    let by_inner = index(&c, C, &inner);
    assert_eq!(by_env, by_inner, "either id names the same topic");
    assert_eq!(post_ids(&by_env), vec![env.clone(), hex(3), hex(5), hex(6)]);
    let a = by_env.answer(&inner, &Selector::Last);
    assert_eq!(a["root"], inner, "the answer echoes the id asked for");
    assert_eq!(a["keys"], serde_json::json!([env, inner]));
    assert_eq!(a["posts"][0], serde_json::json!([env, 1_000, inner, null]));
}

#[test]
fn a_dual_present_root_is_the_original_and_counts_replies_to_either_id() {
    let c = db();
    let (orig, env) = (hex(1), hex(2));
    store(
        &c,
        &[
            root(&orig, C, 1_000),
            sealed(&env, C, &orig, None, 1_000),
            reply(&hex(3), C, &orig, 1_010),
            reply(&hex(4), C, &env, 1_020),
        ],
    );
    let by_orig = index(&c, C, &orig);
    assert_eq!(by_orig, index(&c, C, &env));
    let a = by_orig.answer(&orig, &Selector::Last);
    assert_eq!(a["keys"], serde_json::json!([orig, env]));
    assert_eq!(
        a["posts"],
        serde_json::json!([
            [orig, 1_000, null, null],
            [hex(3), 1_010, null, null],
            [hex(4), 1_020, null, null]
        ])
    );
    // The shadowed envelope's id still finds the root.
    let f = by_orig.answer(&orig, &Selector::Focus(Some(id_of(&env))));
    assert_eq!(f["focus"], orig);
}

#[test]
fn only_a_root_of_the_channel_is_a_topic() {
    let c = db();
    let r = hex(1);
    let mut expired = root(&hex(9), C, 1_000);
    expired
        .tags
        .push(tag(&["expiration", &(NOW - 5).to_string()]));
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            edit(&hex(3), C, &r, &r, 1_020),
            ev(&hex(4), &hex(7), 1_030, 1, vec![]),
            expired,
        ],
    );
    let none = |channel: &str, id: &str| {
        block_on(compute(&Sqlite::new(&c), channel, id, NOW))
            .unwrap()
            .is_none()
    };
    assert!(!none(C, &r));
    assert!(none(D, &r), "a root of another channel");
    assert!(none(C, &hex(2)), "a reply is not a root");
    assert!(none(C, &hex(3)), "an edit of the root is not a root");
    assert!(none(C, &hex(4)), "not a channel message");
    assert!(none(C, &hex(9)), "an expired root");
    assert!(none(C, &hex(404)), "nothing stored");
    assert!(none(&hex(405), &hex(404)), "no such channel");
}

// ---------------------------------------------------------------------------
// Selectors
// ---------------------------------------------------------------------------

#[test]
fn focus_finds_a_post_by_stored_id_inner_id_or_edit_id() {
    let c = db();
    let ids = plain_topic(&c, 60);
    let r = hex(1);
    store(
        &c,
        &[
            sealed(&hex(800), C, &hex(801), Some(&r), 1_200),
            edit(&hex(900), C, &r, &ids[30], 5_000),
            edit(&hex(901), C, &r, &hex(900), 5_001),
            edit(&hex(902), C, &r, &hex(801), 5_002),
        ],
    );
    let ix = index(&c, C, &r);
    let focus = |f: &str| {
        let a = ix.answer(&r, &Selector::Focus(Some(id_of(f))));
        (a["page"].as_u64().unwrap(), a["focus"].clone())
    };
    assert_eq!(focus(&ids[30]), (2, ids[30].clone().into()), "stored id");
    assert_eq!(focus(&ids[0]), (1, r.clone().into()), "the root");
    assert_eq!(focus(&hex(800)), (3, hex(800).into()), "envelope id");
    assert_eq!(focus(&hex(801)), (3, hex(800).into()), "sealed inner id");
    assert_eq!(focus(&hex(900)), (2, ids[30].clone().into()), "edit id");
    assert_eq!(
        focus(&hex(901)),
        (2, ids[30].clone().into()),
        "edit of an edit"
    );
    assert_eq!(
        focus(&hex(902)),
        (3, hex(800).into()),
        "edit of an inner id"
    );
    assert_eq!(
        focus(&hex(31_337)),
        (3, serde_json::Value::Null),
        "unknown: no focus, the last page"
    );
    let a = ix.answer(&r, &Selector::Focus(Some(id_of(&ids[30]))));
    assert!(page_ids(&a).contains(&ids[30]));
    assert_eq!(a["first_unread"], serde_json::Value::Null);
}

#[test]
fn after_lands_on_the_first_post_newer_than_the_mark() {
    let c = db();
    // Post k (0-based ordinal) is at 1,000 + k.
    plain_topic(&c, 60);
    let ix = index(&c, C, &hex(1));
    let after = |t: u64| {
        let a = ix.answer(&hex(1), &Selector::After(t));
        (a["page"].as_u64().unwrap(), a["first_unread"].clone())
    };
    assert_eq!(after(0), (1, 0.into()), "before everything: the root");
    assert_eq!(after(999), (1, 0.into()));
    assert_eq!(after(1_000), (1, 1.into()), "at a post: the next one");
    assert_eq!(after(1_023), (1, 24.into()));
    assert_eq!(after(1_024), (2, 25.into()), "the first post of page 2");
    assert_eq!(after(1_058), (3, 59.into()));
    assert_eq!(
        after(1_059),
        (3, serde_json::Value::Null),
        "nothing newer: the last page, no marker"
    );
    assert_eq!(after(u64::MAX), (3, serde_json::Value::Null));
}

#[test]
fn after_falls_between_posts_and_skips_same_second_ties() {
    let c = db();
    let r = hex(1);
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(5), C, &r, 1_010),
            reply(&hex(4), C, &r, 1_010),
            reply(&hex(6), C, &r, 1_020),
        ],
    );
    let ix = index(&c, C, &r);
    assert_eq!(
        post_ids(&ix),
        vec![r.clone(), hex(4), hex(5), hex(6)],
        "ties are ordered by id"
    );
    assert_eq!(ix.answer(&r, &Selector::After(1_005))["first_unread"], 1);
    assert_eq!(ix.answer(&r, &Selector::After(1_010))["first_unread"], 3);
    assert_eq!(ix.answer(&r, &Selector::After(1_015))["first_unread"], 3);
}

#[test]
fn requests_name_a_channel_a_root_and_exactly_one_selector() {
    let (c, r) = (C, hex(0xab));
    let ok = |body: serde_json::Value| requested(&body).map(|q| q.selector);
    assert_eq!(
        ok(serde_json::json!({"channel": c, "root": r, "page": 3})),
        Some(Selector::Page(3))
    );
    assert_eq!(
        ok(serde_json::json!({"channel": c, "root": r, "at": "last"})),
        Some(Selector::Last)
    );
    assert_eq!(
        ok(serde_json::json!({"channel": c, "root": r, "focus": hex(9)})),
        Some(Selector::Focus(Some(id_of(&hex(9)))))
    );
    assert_eq!(
        ok(serde_json::json!({"channel": c, "root": r, "after": 1_764_400_000u64})),
        Some(Selector::After(1_764_400_000))
    );
    // Fields this version does not know are ignored.
    assert_eq!(
        ok(serde_json::json!({"channel": c, "root": r, "page": 1, "hint": true})),
        Some(Selector::Page(1))
    );
    // Ids are accepted in either case and held lowercase.
    let q = requested(&serde_json::json!({
        "channel": c.to_uppercase(), "root": r.to_uppercase(), "focus": "AB".repeat(32)
    }))
    .unwrap();
    assert_eq!((q.channel.as_str(), q.root.as_str()), (c, r.as_str()));
    assert_eq!(q.selector, Selector::Focus(Some(id_of(&"ab".repeat(32)))));
    // A focus that is not an event id is a post that is not there, not a
    // malformed request: the page still opens.
    for miss in [
        serde_json::json!("note1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sprm4zk"),
        serde_json::json!("xyz"),
        serde_json::json!(&hex(9)[..63]),
        serde_json::json!(""),
        serde_json::json!(17),
        serde_json::Value::Null,
    ] {
        assert_eq!(
            ok(serde_json::json!({"channel": c, "root": r, "focus": miss})),
            Some(Selector::Focus(None)),
            "{miss}"
        );
    }
    for bad in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!({"channel": c, "root": r}),
        serde_json::json!({"channel": c, "page": 1}),
        serde_json::json!({"root": r, "page": 1}),
        serde_json::json!({"channel": "nothex", "root": r, "page": 1}),
        serde_json::json!({"channel": c, "root": &r[..63], "page": 1}),
        serde_json::json!({"channel": c, "root": r, "page": 1, "at": "last"}),
        serde_json::json!({"channel": c, "root": r, "focus": hex(9), "after": 5}),
        serde_json::json!({"channel": c, "root": r, "page": -1}),
        serde_json::json!({"channel": c, "root": r, "page": 1.5}),
        serde_json::json!({"channel": c, "root": r, "page": "1"}),
        serde_json::json!({"channel": c, "root": r, "at": "first"}),
        serde_json::json!({"channel": c, "root": r, "after": "now"}),
    ] {
        assert_eq!(requested(&bad), None, "{bad}");
    }
}

#[test]
fn a_focus_that_is_no_event_id_opens_the_last_page() {
    let c = db();
    plain_topic(&c, 60);
    let q =
        requested(&serde_json::json!({"channel": C, "root": hex(1), "focus": "note1abc"})).unwrap();
    let pages = TopicPages::default();
    let a = block_on(pages.serve(&Sqlite::new(&c), &q, NOW)).unwrap();
    assert_eq!(
        (a["page"].clone(), a["focus"].clone()),
        (3.into(), serde_json::Value::Null)
    );
    assert_eq!(a["posts"].as_array().unwrap().len(), 10);
}

// ---------------------------------------------------------------------------
// The cap and the statements' plans
// ---------------------------------------------------------------------------

#[test]
fn references_from_elsewhere_neither_reach_the_walk_nor_trip_the_cap() {
    // More than WALK_CAP posts filed in D name C's root, with as many
    // reactions: none is a row of C's topic, none is fetched, and the topic
    // is not too large for them.
    let c = db();
    let r = hex(1);
    let mut events = vec![root(&r, C, 1_000), reply(&hex(2), C, &r, 1_010)];
    for k in 0..=WALK_CAP {
        events.push(reply(&hex(100_000 + k), D, &r, 2_000 + k));
    }
    for k in 0..1_000u64 {
        events.push(ev(
            &hex(200_000 + k),
            &hex(6),
            3_000 + k,
            7,
            vec![tag(&["e", &r])],
        ));
    }
    store(&c, &events);
    let s = Sqlite::new(&c);
    let Some(Walked::Index(ix)) = block_on(compute(&s, C, &r, NOW)).unwrap() else {
        panic!("the topic is not too large")
    };
    assert_eq!(post_ids(&ix), vec![r.clone(), hex(2)]);
    assert_eq!(
        s.returned("walk"),
        1,
        "only the channel's own row was fetched"
    );
    assert_eq!(
        block_on(s.walk_probe(C, &r)).unwrap(),
        Probe {
            visited: WALK_CAP + 1_002,
            rows: 1,
            bytes: serde_json::to_string(&reply(&hex(2), C, &r, 1_010).tags)
                .unwrap()
                .len() as u64,
        }
    );

    // The channel's own rows do count: one past the cap is too large, from
    // the probe alone.
    let mut more = Vec::new();
    for k in 0..WALK_CAP {
        more.push(reply(&hex(300_000 + k), C, &r, 5_000 + k));
    }
    store(&c, &more);
    let s = Sqlite::new(&c);
    let got = block_on(compute(&s, C, &r, NOW)).unwrap();
    assert_eq!(
        got,
        Some(Walked::TooLarge {
            keys: vec![r.clone()]
        })
    );
    assert_eq!((s.statements("probe"), s.statements("walk")), (1, 0));
    // One row fewer is within the cap.
    delete(&c, &hex(300_000));
    let s = Sqlite::new(&c);
    assert!(matches!(
        block_on(compute(&s, C, &r, NOW)).unwrap(),
        Some(Walked::Index(_))
    ));
}

#[test]
fn a_crafted_row_naming_the_channel_too_is_fetched_but_never_listed() {
    // Filed in D, naming C's root and C itself in unmarked `e` tags: the
    // SQL cannot tell it from a row of C, so it is fetched (within the size
    // bound) and the channel rule drops it.
    let c = db();
    let r = hex(1);
    let crafted = ev(
        &hex(9),
        &hex(6),
        1_500,
        42,
        vec![
            tag(&["e", D, "", "root"]),
            tag(&["e", &r, "", "reply"]),
            tag(&["e", C]),
        ],
    );
    store(
        &c,
        &[root(&r, C, 1_000), reply(&hex(2), C, &r, 1_010), crafted],
    );
    let s = Sqlite::new(&c);
    let Some(Walked::Index(ix)) = block_on(compute(&s, C, &r, NOW)).unwrap() else {
        panic!("a topic")
    };
    assert_eq!(s.returned("walk"), 2);
    assert_eq!(post_ids(&ix), vec![r, hex(2)]);
}

#[test]
fn a_row_with_oversized_tags_is_not_fetched_not_counted_and_is_logged() {
    let c = db();
    let r = hex(1);
    // The bound is ingest's own: the largest tags the relay accepts are
    // fetched, so no post it stores today is skipped.
    let limit = crate::nip11::MAX_TAGS_SIZE;
    assert_eq!(MAX_TAGS_CHARS as usize, limit);
    let largest_accepted = padded_reply(&hex(3), C, &r, 1_020, limit);
    assert!(!super::super::nip_handlers::tags_too_large(
        &largest_accepted
    ));
    assert!(super::super::nip_handlers::tags_too_large(&padded_reply(
        &hex(4),
        C,
        &r,
        1_030,
        limit + 1
    )));
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            largest_accepted,
            padded_reply(&hex(4), C, &r, 1_030, limit + 1),
            padded_reply(&hex(5), C, &r, 1_040, 200_000),
        ],
    );
    let s = Sqlite::new(&c);
    let Some(Walked::Index(ix)) = block_on(compute(&s, C, &r, NOW)).unwrap() else {
        panic!("a topic")
    };
    assert_eq!(
        post_ids(&ix),
        vec![r.clone(), hex(2), hex(3)],
        "a row at the limit is a post; rows past it are not"
    );
    assert_eq!(ix.answer(&r, &Selector::Last)["total"], 3);
    // What came back for the oversized rows is their id, never their tags.
    let rows = block_on(s.walk(C, &r)).unwrap();
    let fetched: usize = rows
        .iter()
        .filter_map(|row| row.tags.as_ref())
        .map(String::len)
        .sum();
    assert!(fetched < 2 * limit, "{fetched} characters fetched");
    assert_eq!(rows.iter().filter(|row| row.tags.is_none()).count(), 2);
    let warnings = s.warnings.borrow().clone();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("2 row(s)") && warnings[0].contains(&hex(4)),
        "{warnings:?}"
    );
    assert_eq!(
        block_on(s.walk_probe(C, &r)).unwrap().rows,
        4,
        "the probe counts them as rows, and none of their length"
    );

    // Saved while the topic is memoised: the same rule, no walk.
    let pages = TopicPages::default();
    ask(&pages, &s, &r, Selector::Last, NOW);
    let big = padded_reply(&hex(6), C, &r, 1_050, limit + 1);
    store(&c, std::slice::from_ref(&big));
    pages.note_saved(&big, Stored::New, NOW);
    let n = s.total_statements();
    assert_eq!(ask(&pages, &s, &r, Selector::Last, NOW)["total"], 3);
    assert_eq!(s.total_statements(), n);

    // An oversized root is not a topic.
    let huge = {
        let mut e = root(&hex(7), C, 900);
        e.tags.push(tag(&["x", &"p".repeat(limit)]));
        e
    };
    store(&c, &[huge]);
    let logged = s.warnings.borrow().len();
    assert!(block_on(compute(&s, C, &hex(7), NOW)).unwrap().is_none());
    let warnings = s.warnings.borrow().clone();
    assert_eq!(warnings.len(), logged + 1, "{warnings:?}");
    assert!(warnings[logged].contains(&hex(7)), "{warnings:?}");
}

/// A topic whose tags add up to more than [`WALK_TAGS_CHARS`], every row
/// within [`MAX_TAGS_CHARS`].
fn heavy_topic(c: &Connection) -> String {
    let r = hex(1);
    let each = MAX_TAGS_CHARS as usize - 100;
    let rows = WALK_TAGS_CHARS / each as u64 + 1;
    let mut events = vec![root(&r, C, 1_000)];
    for k in 0..rows {
        events.push(padded_reply(&hex(10 + k), C, &r, 2_000 + k, each));
    }
    store(c, &events);
    r
}

#[test]
fn a_topic_past_the_byte_budget_is_too_large_before_any_tags_are_fetched() {
    let c = db();
    let r = heavy_topic(&c);
    let s = Sqlite::new(&c);
    let got = block_on(compute(&s, C, &r, NOW)).unwrap();
    assert_eq!(
        got,
        Some(Walked::TooLarge {
            keys: vec![r.clone()]
        })
    );
    assert_eq!((s.statements("probe"), s.statements("walk")), (1, 0));
    // One row fewer fits.
    delete(&c, &hex(10));
    assert!(matches!(
        block_on(compute(&Sqlite::new(&c), C, &r, NOW)).unwrap(),
        Some(Walked::Index(_))
    ));
}

#[test]
fn a_root_named_by_more_index_rows_than_a_walk_visits_is_too_large() {
    // The backstop on rows visited: reactions cost no post row, but a walk
    // does not read an unbounded index either.
    let c = db();
    let r = hex(1);
    let mut events = vec![root(&r, C, 1_000)];
    for k in 0..=WALK_VISIT_CAP {
        events.push(ev(
            &hex(10 + k),
            &hex(6),
            2_000 + k,
            7,
            vec![tag(&["e", &r])],
        ));
    }
    store(&c, &events);
    let s = Sqlite::new(&c);
    let got = block_on(compute(&s, C, &r, NOW)).unwrap();
    assert_eq!(
        got,
        Some(Walked::TooLarge {
            keys: vec![r.clone()]
        })
    );
    assert_eq!(s.statements("walk"), 0);
    delete(&c, &hex(10));
    assert!(matches!(
        block_on(compute(&Sqlite::new(&c), C, &r, NOW)).unwrap(),
        Some(Walked::Index(_))
    ));
}

/// Aliases of the base tables in the statements: a `SCAN` of any of them is
/// a full table scan. (`SCAN w`, `x` and `k` read the bounded walk subquery.)
const TABLE_ALIASES: [&str; 6] = ["events", "event_tags", "r", "t", "s", "c"];

/// The plan's nodes: `(id, parent, detail)`.
fn plan(c: &Connection, sql: &str, params: Vec<Value>) -> Vec<(i64, i64, String)> {
    c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .unwrap()
        .query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn every_statement_uses_the_existing_indexes_and_scans_nothing() {
    let c = db();
    let text = |s: &str| Value::Text(s.into());
    let int = Value::Integer;
    let resolve = plan(
        &c,
        RESOLVE_ROOT_SQL,
        vec![text(C), int(4), int(MAX_TAGS_CHARS as i64)],
    );
    let probe = plan(
        &c,
        WALK_PROBE_SQL,
        vec![text(D), text(C), int(10), int(MAX_TAGS_CHARS as i64)],
    );
    let walk = plan(
        &c,
        WALK_SQL,
        vec![
            text(D),
            text(C),
            int(10),
            int(MAX_TAGS_CHARS as i64),
            int(10),
        ],
    );
    for p in [&resolve, &probe, &walk] {
        for (_, _, line) in p {
            let mut words = line.split_whitespace();
            if words.next() == Some("SCAN") {
                let alias = words.next().unwrap_or("");
                assert!(!TABLE_ALIASES.contains(&alias), "full scan in plan: {p:#?}");
            }
            assert!(!line.contains("TEMP B-TREE"), "a sort in plan: {p:#?}");
            // No statement reads tags in SQL: D1 counts those rows.
            assert!(!line.contains("VIRTUAL TABLE"), "json_each in plan: {p:#?}");
        }
    }
    let uses = |p: &[(i64, i64, String)], what: &str| {
        p.iter().filter(|(_, _, l)| l.contains(what)).count()
    };
    // The key's rows in time order, and the channel lookup, both on
    // covering tag indexes; the post row by primary key.
    assert_eq!(
        uses(&walk, "COVERING INDEX idx_event_tags_time"),
        1,
        "{walk:#?}"
    );
    for p in [&walk, &probe] {
        assert_eq!(uses(p, "COVERING INDEX idx_event_tags_"), 2, "{p:#?}");
        assert_eq!(uses(p, "sqlite_autoindex_events_1"), 1, "{p:#?}");
    }
    assert_eq!(
        uses(&resolve, "sqlite_autoindex_events_1"),
        2,
        "{resolve:#?}"
    );
    // Either tag index serves the `sealed` lookup: both lead with
    // `(name, value)` and cover the event id.
    assert_eq!(
        uses(&resolve, "COVERING INDEX idx_event_tags_"),
        1,
        "{resolve:#?}"
    );
}

#[test]
fn other_topics_and_channels_cost_the_walk_nothing() {
    let cost = |noise: u64| {
        let c = db();
        plain_topic(&c, 200);
        let mut events = vec![root(&hex(2), D, 900)];
        for k in 0..noise {
            events.push(reply(&hex(1_000_000 + k), D, &hex(2), 5_000 + k));
        }
        store(&c, &events);
        let s = Sqlite::new(&c);
        block_on(compute(&s, C, &hex(1), NOW)).unwrap();
        s.steps("walk") + s.steps("probe") + s.steps("resolve")
    };
    let (quiet, busy) = (cost(0), cost(20_000));
    assert!(busy * 10 < quiet * 11, "steps {quiet} -> {busy}");
}

// ---------------------------------------------------------------------------
// Admission and refusals
// ---------------------------------------------------------------------------

/// "members": locked, encrypted; "lobby": public.
fn zones() -> ZoneConfig {
    ZoneConfig::from_json(
        r#"[{"id":"members","required_cohorts":["members"],"visibility":"locked","encrypted":true},
            {"id":"lobby","required_cohorts":[],"visibility":"public"}]"#,
    )
    .with_encryption(true)
}

fn viewer(cohorts: &[&str], authed: bool, admin: bool) -> ViewerContext {
    ViewerContext {
        session_pubkey: authed.then(|| "s".repeat(64)),
        access_pubkey: authed.then(|| "s".repeat(64)),
        is_admin: admin,
        viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
        viewer_is_admin: admin,
        recipient_keys: vec![],
        reads_reports: Default::default(),
    }
}

fn zone_of(d1: Result<Option<String>, ZoneLookupError>) -> Result<Option<String>, ZoneLookupError> {
    block_on(resolve_channel_zone(&zones(), C, || std::future::ready(d1)))
}

#[test]
fn admission_is_the_channel_read_rule() {
    let z = zones();
    let members = zone_of(Ok(Some("members".into())));
    let lobby = zone_of(Ok(Some("lobby".into())));
    let unscoped = zone_of(Ok(None));
    let failed = zone_of(Err(ZoneLookupError));
    let anon = viewer(&[], false, false);
    let outsider = viewer(&["other"], true, false);
    let member = viewer(&["members"], true, false);
    let admin = viewer(&[], true, true);
    let cases = [
        (
            "anonymous, gated",
            &members,
            &anon,
            Admission::Refuse(REFUSE_AUTH),
        ),
        (
            "wrong cohort",
            &members,
            &outsider,
            Admission::Refuse(REFUSE_RESTRICTED),
        ),
        ("member", &members, &member, Admission::Admit),
        ("admin", &members, &admin, Admission::Admit),
        ("public, anonymous", &lobby, &anon, Admission::Admit),
        ("unscoped, anonymous", &unscoped, &anon, Admission::Admit),
        (
            "lookup failed",
            &failed,
            &member,
            Admission::Refuse(REFUSE_RESTRICTED),
        ),
    ];
    for (name, lookup, ctx, want) in cases {
        assert_eq!(admission(lookup, &z, ctx), want, "{name}");
        let delivered = matches!(
            channel_read_decision_for(42, lookup, &z, ctx),
            ReadDecision::Deliver
        );
        assert_eq!(delivered, want == Admission::Admit, "{name}: REQ parity");
    }
}

#[test]
fn not_admitted_no_such_channel_and_a_foreign_root_get_one_refusal() {
    let c = db();
    let r = hex(1);
    store(&c, &[root(&r, C, 1_000), reply(&hex(2), C, &r, 1_010)]);
    let pages = TopicPages::default();
    let ask = |channel: &str, root_id: &str| {
        let q = Request {
            channel: channel.into(),
            root: root_id.into(),
            selector: Selector::Last,
        };
        block_on(pages.serve(&Sqlite::new(&c), &q, NOW))
    };
    let no_channel = ask(&hex(404), &r);
    let foreign_root = ask(D, &r);
    let no_root = ask(C, &hex(405));
    assert_eq!(no_channel, Err(Refusal::Missing));
    assert_eq!(foreign_root, Err(Refusal::Missing));
    assert_eq!(no_root, Err(Refusal::Missing));

    let z = zones();
    let gated = zone_of(Ok(Some("members".into())));
    for ctx in [viewer(&["other"], true, false), viewer(&[], false, false)] {
        let Admission::Refuse(not_admitted) = admission(&gated, &z, &ctx) else {
            panic!("an outsider is refused")
        };
        // The text an admitted reader gets for a topic that is not there is
        // the text this reader gets for a channel they may not read.
        assert_eq!(Refusal::Missing.reason(&ctx), not_admitted);
    }
    let authed = viewer(&["other"], true, false);
    assert_eq!(
        Refusal::Missing.reason(&authed),
        "restricted: topic not readable"
    );
    assert_eq!(
        Refusal::Missing.reason(&viewer(&[], false, false)),
        "auth-required: topic pages need an authenticated reader"
    );
    assert_eq!(
        Refusal::TooLarge.reason(&authed),
        "too-large: topic exceeds the paging cap"
    );
    assert_eq!(
        Refusal::Unavailable("d1".into()).reason(&authed),
        "error: topic pages unavailable, try again"
    );
    assert_eq!(
        REFUSE_INVALID,
        "invalid: expected {channel, root, and one of page, at, focus, after}"
    );
    assert_eq!(REFUSE_RATE, "rate-limited: slow down");
}

#[test]
fn a_database_error_is_unavailable_and_is_not_remembered() {
    let c = db();
    plain_topic(&c, 5);
    let pages = TopicPages::default();
    let q = Request {
        channel: C.into(),
        root: hex(1),
        selector: Selector::Last,
    };
    let s = Sqlite::new(&c);
    s.fail.set(true);
    assert!(matches!(
        block_on(pages.serve(&s, &q, NOW)),
        Err(Refusal::Unavailable(_))
    ));
    s.fail.set(false);
    assert!(block_on(pages.serve(&s, &q, NOW)).is_ok());
}

#[test]
fn topics_opened_together_are_all_answered() {
    use std::future::Future;
    // More topics at once than walk slots: the live failure answered the
    // first two and told every other reader to try again.
    let c = db();
    let topics = 6u64;
    for t in 0..topics {
        store(&c, &[root(&hex(1 + t), C, 1_000 + t)]);
        store(&c, &[reply(&hex(100 + t), C, &hex(1 + t), 2_000 + t)]);
    }
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let requests: Vec<_> = (0..topics)
        .map(|t| Request {
            channel: C.into(),
            root: hex(1 + t),
            selector: Selector::Last,
        })
        .collect();
    let mut running: Vec<_> = requests
        .iter()
        .map(|q| Some(Box::pin(pages.serve(&s, q, NOW))))
        .collect();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..10_000 {
        for (t, slot) in running.iter_mut().enumerate() {
            let Some(f) = slot else { continue };
            if let std::task::Poll::Ready(reply) = f.as_mut().poll(&mut cx) {
                assert_eq!(reply.expect("answered")["total"], 2, "topic {t}");
                *slot = None;
            }
        }
    }
    assert!(running.iter().all(Option::is_none), "none left waiting");
}

#[test]
fn a_busy_relay_refuses_a_missing_topic_like_a_gated_one() {
    let c = db();
    plain_topic(&c, 5);
    let pages = TopicPages::default();
    // Every computation slot is taken by other topics.
    let held: Vec<_> = (0..MAX_CONCURRENT)
        .map(|n| pages.hold_slot(&format!("other-{n}")))
        .collect();
    pages.fill_queue();
    let ask = |root_id: &str| {
        let q = Request {
            channel: C.into(),
            root: root_id.into(),
            selector: Selector::Last,
        };
        block_on(pages.serve(&Sqlite::new(&c), &q, NOW))
    };
    assert!(
        matches!(ask(&hex(1)), Err(Refusal::Unavailable(_))),
        "a topic that exists: try again"
    );
    assert_eq!(
        ask(&hex(404)),
        Err(Refusal::Missing),
        "filling the slots is not an existence oracle"
    );
    drop(held);
    assert!(ask(&hex(1)).is_ok(), "slots released");
}

/// A database whose every statement suspends once first, as D1 does, so
/// requests interleave.
struct Slow<'a>(Sqlite<'a>);

async fn suspend_once() {
    let mut suspended = false;
    std::future::poll_fn(|_| {
        if std::mem::replace(&mut suspended, true) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

impl TopicDb for Slow<'_> {
    async fn resolve_root(&self, id: &str) -> Result<Vec<StoredRow>, String> {
        suspend_once().await;
        self.0.resolve_root(id).await
    }
    async fn walk_probe(&self, channel: &str, key: &str) -> Result<Probe, String> {
        suspend_once().await;
        self.0.walk_probe(channel, key).await
    }
    async fn walk(&self, channel: &str, key: &str) -> Result<Vec<StoredRow>, String> {
        suspend_once().await;
        self.0.walk(channel, key).await
    }
    fn warn(&self, message: &str) {
        self.0.warn(message);
    }
}

/// Both futures, polled in turn until each has finished.
fn join<A, B>(
    a: impl std::future::Future<Output = A>,
    b: impl std::future::Future<Output = B>,
) -> (A, B) {
    let (mut a, mut b) = (std::pin::pin!(a), std::pin::pin!(b));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let (mut ra, mut rb) = (None, None);
    loop {
        if ra.is_none() {
            if let std::task::Poll::Ready(v) = a.as_mut().poll(&mut cx) {
                ra = Some(v);
            }
        }
        if rb.is_none() {
            if let std::task::Poll::Ready(v) = b.as_mut().poll(&mut cx) {
                rb = Some(v);
            }
        }
        match (ra.take(), rb.take()) {
            (Some(x), Some(y)) => return (x, y),
            (x, y) => (ra, rb) = (x, y),
        }
    }
}

#[test]
fn readers_of_one_topic_share_one_walk() {
    let c = db();
    plain_topic(&c, 40);
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let q = |selector| Request {
        channel: C.into(),
        root: hex(1),
        selector,
    };
    // The second request arrives while the first is still walking.
    let (a, b) = (q(Selector::Page(1)), q(Selector::Last));
    let (ra, rb) = join(pages.serve(&s, &a, NOW), pages.serve(&s, &b, NOW));
    let (Ok(pa), Ok(pb)) = (ra, rb) else {
        panic!("both are answered")
    };
    assert_eq!(
        (pa["page"].clone(), pb["page"].clone()),
        (1.into(), 2.into())
    );
    assert_eq!(s.0.statements("walk"), 1, "one walk for both");
    assert_eq!(s.0.total_statements(), 3);
}

#[test]
fn a_waiter_whose_leader_was_overtaken_by_a_write_walks_again() {
    // The leader's walk is in flight when a reply is saved: its index is not
    // remembered, and the request waiting on it (the writer's own follow-up)
    // must still find the new post.
    let c = db();
    plain_topic(&c, 5);
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let mine = reply(&hex(5_000), C, &hex(1), 3_000);
    let lead = Request {
        channel: C.into(),
        root: hex(1),
        selector: Selector::Last,
    };
    let follow = Request {
        channel: C.into(),
        root: hex(1),
        selector: Selector::Focus(Some(id_of(&mine.id))),
    };
    let writer = async {
        // After the leader has begun: the save, the memo told, then the ask.
        suspend_once().await;
        store(&c, std::slice::from_ref(&mine));
        pages.note_saved(&mine, Stored::New, NOW);
        pages.serve(&s, &follow, NOW).await
    };
    let (_, rb) = join(pages.serve(&s, &lead, NOW), writer);
    let Ok(p) = rb else {
        panic!("the follow-up is answered")
    };
    assert_eq!(p["focus"], mine.id);
    assert_eq!(p["total"], 6);
}

// ---------------------------------------------------------------------------
// The memo and its invalidation
// ---------------------------------------------------------------------------

fn ask(
    pages: &TopicPages,
    s: &Sqlite<'_>,
    root_id: &str,
    selector: Selector,
    now: u64,
) -> serde_json::Value {
    let q = Request {
        channel: C.into(),
        root: root_id.into(),
        selector,
    };
    match block_on(pages.serve(s, &q, now)) {
        Ok(p) => p,
        other => panic!("expected a page, got {other:?}"),
    }
}

#[test]
fn a_page_flip_reads_nothing_until_the_memo_expires() {
    let c = db();
    plain_topic(&c, 60);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    ask(&pages, &s, &hex(1), Selector::Page(1), NOW);
    let first = s.total_statements();
    assert_eq!(first, 3, "resolve, probe, walk");
    for k in 1..=3 {
        let a = ask(&pages, &s, &hex(1), Selector::Page(k), NOW + 10);
        assert_eq!(a["page"], k);
    }
    ask(
        &pages,
        &s,
        &hex(1),
        Selector::Focus(Some(id_of(&hex(130)))),
        NOW + MEMO_TTL_SECS - 1,
    );
    assert_eq!(s.total_statements(), first, "served from the memo");
    ask(&pages, &s, &hex(1), Selector::Last, NOW + MEMO_TTL_SECS);
    assert_eq!(
        s.total_statements(),
        first * 2,
        "walked again after the TTL"
    );
}

#[test]
fn either_root_id_reads_the_same_memo() {
    let c = db();
    let (env, inner) = (hex(1), hex(2));
    store(
        &c,
        &[
            sealed(&env, C, &inner, None, 1_000),
            reply(&hex(3), C, &inner, 1_010),
        ],
    );
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    ask(&pages, &s, &env, Selector::Last, NOW);
    let after_first = s.total_statements();
    let a = ask(&pages, &s, &inner, Selector::Last, NOW);
    assert_eq!(s.total_statements(), after_first);
    assert_eq!(a["root"], inner);
}

#[test]
fn a_too_large_topic_is_remembered_too() {
    let c = db();
    let r = heavy_topic(&c);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let q = Request {
        channel: C.into(),
        root: r,
        selector: Selector::Last,
    };
    assert_eq!(block_on(pages.serve(&s, &q, NOW)), Err(Refusal::TooLarge));
    let n = s.total_statements();
    assert_eq!(
        block_on(pages.serve(&s, &q, NOW + 1)),
        Err(Refusal::TooLarge)
    );
    assert_eq!(s.total_statements(), n, "the probe is not repeated");
}

#[test]
fn a_new_reply_is_appended_to_the_memo_in_place() {
    let c = db();
    plain_topic(&c, 25);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let before = ask(&pages, &s, &hex(1), Selector::Last, NOW);
    assert_eq!(
        (before["total"].clone(), before["pages"].clone()),
        (25.into(), 1.into())
    );
    let n = s.total_statements();

    // What `handle_event` does after a successful save, before its OK.
    let mine = reply(&hex(5_000), C, &hex(1), 3_000);
    store(&c, std::slice::from_ref(&mine));
    pages.note_saved(&mine, Stored::New, NOW + 1);

    let a = ask(
        &pages,
        &s,
        &hex(1),
        Selector::Focus(Some(id_of(&mine.id))),
        NOW + 1,
    );
    assert_eq!(s.total_statements(), n, "no walk: the memo grew in place");
    assert_eq!(a["focus"], mine.id, "the writer finds their own post");
    assert_eq!(
        (a["total"].clone(), a["page"].clone()),
        (26.into(), 2.into())
    );
    assert_eq!(a["last"], serde_json::json!([3_000, mine.id]));
    assert_eq!(a["as_of"], NOW + 1);
    // Saved twice (a repeat submission): still one post.
    pages.note_saved(&mine, Stored::New, NOW + 2);
    assert_eq!(
        ask(&pages, &s, &hex(1), Selector::Last, NOW + 2)["total"],
        26
    );
    // The memo equals a fresh walk.
    assert_eq!(
        ask(&pages, &s, &hex(1), Selector::Last, NOW + 2)["posts"],
        index(&c, C, &hex(1)).answer(&hex(1), &Selector::Last)["posts"]
    );
}

#[test]
fn a_repeat_of_a_stored_event_does_not_touch_the_memo() {
    // `save_event` acknowledges an id it already holds without storing
    // anything. Such a repeat must not reach the memo at all.
    let c = db();
    let ids = plain_topic(&c, 30);
    let stored_reply = reply(&ids[12], C, &hex(1), 1_012);

    // Against a settled memo: nothing changes, nothing is walked again.
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let before = ask(&pages, &s, &hex(1), Selector::Page(1), NOW);
    let n = s.total_statements();
    for _ in 0..3 {
        pages.note_saved(&stored_reply, Stored::Known, NOW + 5);
    }
    assert_eq!(ask(&pages, &s, &hex(1), Selector::Page(1), NOW + 5), before);
    assert_eq!(before["as_of"], NOW, "the index is as it was walked");
    assert_eq!(s.total_statements(), n);

    // During a walk: the walk is still remembered, so the next request
    // reads the memo. Resubmitted on every turn, as an attacker would.
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let lead = Request {
        channel: C.into(),
        root: hex(1),
        selector: Selector::Last,
    };
    let replaying = async {
        for _ in 0..8 {
            pages.note_saved(&stored_reply, Stored::Known, NOW);
            suspend_once().await;
        }
    };
    let (answered, ()) = join(pages.serve(&s, &lead, NOW), replaying);
    assert_eq!(answered.unwrap()["total"], 30);
    let n = s.0.total_statements();
    assert_eq!(n, 3, "resolve, probe, walk");
    assert_eq!(
        ask(&pages, &s.0, &hex(1), Selector::Page(1), NOW)["page"],
        1
    );
    assert_eq!(s.0.total_statements(), n, "the walk was remembered");

    // The same event newly stored does overtake a walk of its topic.
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let saving = async {
        suspend_once().await;
        pages.note_saved(&reply(&hex(5_000), C, &hex(1), 3_000), Stored::New, NOW);
    };
    let _ = join(pages.serve(&s, &lead, NOW), saving);
    let n = s.0.total_statements();
    ask(&pages, &s.0, &hex(1), Selector::Page(1), NOW);
    assert!(
        s.0.total_statements() > n,
        "an overtaken walk is not remembered"
    );
}

#[test]
fn a_conflicting_insert_is_a_known_event_and_anything_else_is_new() {
    assert_eq!(Stored::of_insert(Some(0)), Stored::Known);
    assert_eq!(Stored::of_insert(Some(1)), Stored::New);
    // The tag-index trigger's rows may be counted with the event's own.
    assert_eq!(Stored::of_insert(Some(7)), Stored::New);
    // No count reported: treated as new, so no new row is ever missed.
    assert_eq!(Stored::of_insert(None), Stored::New);
    assert!(Stored::Known.is_saved() && Stored::New.is_saved());
    assert!(!Stored::Failed.is_saved());
}

#[test]
fn a_new_edit_joins_the_memo_and_other_events_leave_it_alone() {
    let c = db();
    plain_topic(&c, 5);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    ask(&pages, &s, &hex(1), Selector::Last, NOW);
    let n = s.total_statements();
    let events = [
        edit(&hex(900), C, &hex(1), &hex(102), 5_000),
        // None of these is a post of this topic.
        ev(&hex(901), &hex(6), 5_001, 7, vec![tag(&["e", &hex(1)])]),
        reply(&hex(902), D, &hex(1), 5_002),
        reply(&hex(903), C, &hex(2), 5_003),
        {
            let mut x = reply(&hex(904), C, &hex(1), 5_004);
            x.tags.push(tag(&["expiration", &(NOW - 1).to_string()]));
            x
        },
    ];
    for e in &events {
        pages.note_saved(e, Stored::New, NOW + 1);
    }
    let a = ask(&pages, &s, &hex(1), Selector::Last, NOW + 1);
    assert_eq!(s.total_statements(), n);
    assert_eq!(a["total"], 5);
    assert_eq!(a["edits"], serde_json::json!([[hex(900), hex(102)]]));
}

/// A memoised topic of `n` posts, told of `events` as they are saved; the
/// statements run so far.
fn told(
    c: &Connection,
    pages: &TopicPages,
    s: &Sqlite<'_>,
    root_id: &str,
    events: &[NostrEvent],
) -> usize {
    ask(pages, s, root_id, Selector::Last, NOW);
    let before = s.total_statements();
    for e in events {
        store(c, std::slice::from_ref(e));
        pages.note_saved(e, Stored::New, NOW + 1);
    }
    before
}

/// Every page of the memo's answer equals a fresh walk's, edits and all.
fn assert_memo_is_a_fresh_walk(c: &Connection, pages: &TopicPages, s: &Sqlite<'_>, root_id: &str) {
    let fresh = match block_on(compute(&Sqlite::new(c), C, root_id, NOW + 1)).unwrap() {
        Some(Walked::Index(ix)) => ix,
        other => panic!("no index: {other:?}"),
    };
    let last = fresh.answer(root_id, &Selector::Last)["pages"]
        .as_u64()
        .unwrap();
    for k in 1..=last {
        let sel = Selector::Page(k);
        assert_eq!(
            ask(pages, s, root_id, sel, NOW + 1),
            fresh.answer(root_id, &sel),
            "page {k}"
        );
    }
}

#[test]
fn a_sealed_insert_drops_the_memo() {
    for late in [
        // A migrated envelope: the walk decides whether it shadows.
        sealed(&hex(5_001), C, &hex(5_002), Some(&hex(1)), 9_000),
        // A second envelope of the root changes the topic's keys.
        sealed(&hex(5_003), C, &hex(1), None, 1_000),
    ] {
        let c = db();
        plain_topic(&c, 30);
        let pages = TopicPages::default();
        let s = Sqlite::new(&c);
        let n = told(&c, &pages, &s, &hex(1), std::slice::from_ref(&late));
        assert_memo_is_a_fresh_walk(&c, &pages, &s, &hex(1));
        assert!(s.total_statements() > n, "{}: walked again", late.id);
    }
}

#[test]
fn a_late_dated_reply_takes_its_place_in_the_memo() {
    let c = db();
    plain_topic(&c, 30);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let events = [
        // Between two posts, in the same second as one, and at the end.
        reply(&hex(5_000), C, &hex(1), 1_002),
        reply(&hex(3), C, &hex(1), 1_010),
        quoting(&hex(5_001), C, &hex(1), &hex(105), 1_010),
        reply(&hex(5_002), C, &hex(1), 4_000),
    ];
    let n = told(&c, &pages, &s, &hex(1), &events);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &hex(1));
    assert_eq!(
        s.total_statements(),
        n,
        "no walk: each was placed in the memo"
    );
    let a = ask(&pages, &s, &hex(1), Selector::Page(1), NOW + 1);
    assert_eq!(a["total"], 34);
    assert_eq!(page_ids(&a)[2..4], [hex(102), hex(5_000)]);
}

#[test]
fn a_forward_dated_reply_does_not_cost_later_replies_the_memo() {
    // One reply dated a week ahead sits last; the replies that follow it
    // are still placed without a walk.
    let c = db();
    plain_topic(&c, 5);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let mut events = vec![reply(&hex(9_000), C, &hex(1), NOW + 600_000)];
    for k in 0..20u64 {
        events.push(reply(&hex(5_000 + k), C, &hex(1), 3_000 + k));
    }
    let n = told(&c, &pages, &s, &hex(1), &events);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &hex(1));
    assert_eq!(s.total_statements(), n);
    let a = ask(&pages, &s, &hex(1), Selector::Last, NOW + 1);
    assert_eq!(a["last"], serde_json::json!([NOW + 600_000, hex(9_000)]));
}

#[test]
fn a_reply_dated_before_its_root_drops_the_memo() {
    // A forward-dated root alone in its topic, then a reply dated before
    // it: the clients fetch afresh, so the memo walks afresh too.
    let c = db();
    let r = hex(1);
    store(&c, &[root(&r, C, NOW + 500)]);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let n = told(&c, &pages, &s, &r, &[reply(&hex(2), C, &r, NOW)]);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &r);
    assert!(s.total_statements() > n, "walked again");
    assert_eq!(
        page_ids(&ask(&pages, &s, &r, Selector::Last, NOW + 1)),
        vec![r, hex(2)],
        "the root stays post #1"
    );
}

#[test]
fn the_plaintext_original_of_a_sealed_root_arriving_drops_the_memo() {
    let c = db();
    let (env, inner) = (hex(1), hex(2));
    store(
        &c,
        &[
            sealed(&env, C, &inner, None, 1_000),
            reply(&hex(3), C, &inner, 1_010),
        ],
    );
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let n = told(&c, &pages, &s, &env, &[root(&inner, C, 1_000)]);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &env);
    assert!(s.total_statements() > n, "walked again");
    let a = ask(&pages, &s, &env, Selector::Last, NOW + 1);
    assert_eq!(a["posts"][0], serde_json::json!([inner, 1_000, null, null]));
    assert_eq!(a["keys"], serde_json::json!([inner, env]));
    // The envelope saved again changes nothing.
    let n = s.total_statements();
    pages.note_saved(&sealed(&env, C, &inner, None, 1_000), Stored::New, NOW + 1);
    ask(&pages, &s, &env, Selector::Last, NOW + 1);
    assert_eq!(s.total_statements(), n);
}

#[test]
fn a_plaintext_reply_arriving_after_its_envelope_drops_the_memo() {
    // The envelope is the newest post; its original, in the same second,
    // sorts after it and would otherwise be appended as a second post.
    let c = db();
    let r = hex(1);
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            sealed(&hex(3), C, &hex(4), Some(&r), 1_020),
        ],
    );
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let n = told(&c, &pages, &s, &r, &[reply(&hex(4), C, &r, 1_020)]);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &r);
    assert!(s.total_statements() > n, "walked again");
    assert_eq!(
        page_ids(&ask(&pages, &s, &r, Selector::Last, NOW + 1)),
        vec![r, hex(2), hex(4)]
    );
}

#[test]
fn the_plaintext_of_an_edit_whose_envelope_is_a_post_drops_the_memo() {
    // The module's known exception: a sealed edit is counted as a post,
    // until its plaintext (with the `edit` marker) is stored beside it.
    let c = db();
    let r = hex(1);
    store(
        &c,
        &[
            root(&r, C, 1_000),
            reply(&hex(2), C, &r, 1_010),
            sealed(&hex(3), C, &hex(4), Some(&r), 1_020),
        ],
    );
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    assert_eq!(ask(&pages, &s, &r, Selector::Last, NOW)["total"], 3);
    let n = told(&c, &pages, &s, &r, &[edit(&hex(4), C, &r, &hex(2), 1_020)]);
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &r);
    assert!(s.total_statements() > n, "walked again");
    let a = ask(&pages, &s, &r, Selector::Last, NOW + 1);
    assert_eq!(a["total"], 2);
    assert_eq!(a["edits"], serde_json::json!([[hex(4), hex(2)]]));
}

#[test]
fn a_root_with_many_envelopes_is_walked_under_at_most_three_keys() {
    let c = db();
    let inner = hex(1);
    let mut events = Vec::new();
    for k in 0..5u64 {
        events.push(sealed(&hex(10 + k), C, &inner, None, 1_000));
    }
    // Replies naming the original, the first envelope and the last one.
    events.push(reply(&hex(20), C, &inner, 1_010));
    events.push(reply(&hex(21), C, &hex(10), 1_020));
    events.push(reply(&hex(22), C, &hex(14), 1_030));
    store(&c, &events);
    let by_inner = index(&c, C, &inner);
    let a = by_inner.answer(&inner, &Selector::Last);
    assert_eq!(a["keys"].as_array().unwrap().len(), MAX_KEYS);
    assert_eq!(a["keys"], serde_json::json!([hex(10), inner, hex(11)]));
    assert_eq!(
        page_ids(&a),
        vec![hex(10), hex(20), hex(21)],
        "a reply naming an envelope past the third key is not counted"
    );
    // Asked for by a later envelope: that id is a key, in the third place.
    let by_env = index(&c, C, &hex(13));
    let b = by_env.answer(&hex(13), &Selector::Last);
    assert_eq!(b["keys"], serde_json::json!([hex(10), inner, hex(13)]));
    assert_eq!(page_ids(&b), vec![hex(10), hex(20), hex(21)]);
}

#[test]
fn edits_saved_while_memoised_are_placed_as_a_walk_would_place_them() {
    let c = db();
    plain_topic(&c, 30);
    store(&c, &[sealed(&hex(700), C, &hex(701), Some(&hex(1)), 1_500)]);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    let (r, forger) = (hex(1), hex(66));
    let events = [
        // The author edits post 102 twice, then edits the second edit.
        edit(&hex(900), C, &r, &hex(102), 5_000),
        edit(&hex(901), C, &r, &hex(102), 5_001),
        edit(&hex(902), C, &r, &hex(901), 5_002),
        // An edit of the superseded edit is off the chain.
        edit(&hex(903), C, &r, &hex(900), 5_003),
        // Forged edits of a post and of the root.
        edit_by(&hex(904), C, &r, &hex(102), &forger, 9_000_000),
        edit_by(&hex(905), C, &r, &r, &forger, 9_000_001),
        // The root's author edits the root.
        edit_by(&hex(906), C, &r, &r, &hex(7), 5_004),
        // A chain longer than is listed.
        edit(&hex(910), C, &r, &hex(103), 6_000),
        edit(&hex(911), C, &r, &hex(910), 6_001),
        edit(&hex(912), C, &r, &hex(911), 6_002),
        edit(&hex(913), C, &r, &hex(912), 6_003),
        // A sealed post: each signer's newest edit of the post itself.
        edit_by(&hex(920), C, &r, &hex(701), &forger, 7_000),
        edit(&hex(921), C, &r, &hex(701), 7_001),
        edit_by(&hex(922), C, &r, &hex(920), &forger, 7_002),
        edit(&hex(923), C, &r, &hex(701), 7_003),
        edit(&hex(924), C, &r, &hex(701), 6_999),
        // An edit saved twice.
        edit(&hex(923), C, &r, &hex(701), 7_003),
    ];
    ask(&pages, &s, &r, Selector::Last, NOW);
    let n = s.total_statements();
    for e in &events {
        let _ = c.execute(
            "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig) \
             VALUES (?1, ?2, ?3, 42, ?4, '', '')",
            rusqlite::params![
                e.id,
                e.pubkey,
                e.created_at as i64,
                serde_json::to_string(&e.tags).unwrap()
            ],
        );
        pages.note_saved(e, Stored::New, NOW + 1);
    }
    assert_memo_is_a_fresh_walk(&c, &pages, &s, &r);
    assert_eq!(
        s.total_statements(),
        n,
        "no walk: every edit was placed in the memo"
    );
    let first = ask(&pages, &s, &r, Selector::Page(1), NOW + 1);
    assert_eq!(
        first["edits"],
        serde_json::json!([
            [hex(901), hex(102)],
            [hex(902), hex(901)],
            [hex(906), r],
            [hex(910), hex(103)],
            [hex(911), hex(910)],
            [hex(912), hex(911)]
        ])
    );
    let second = ask(&pages, &s, &r, Selector::Page(2), NOW + 1);
    assert_eq!(
        second["edits"],
        serde_json::json!([[hex(906), r], [hex(920), hex(701)], [hex(923), hex(701)]])
    );
}

#[test]
fn a_deletion_drops_the_memo_of_the_topic_holding_it() {
    let c = db();
    let ids = plain_topic(&c, 30);
    store(
        &c,
        &[
            root(&hex(2), C, 900),
            reply(&hex(3), C, &hex(2), 950),
            sealed(&hex(700), C, &hex(701), Some(&hex(1)), 4_000),
            edit(&hex(702), C, &hex(1), &ids[4], 4_001),
        ],
    );
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    for (gone, what) in [
        (ids[10].clone(), "a post"),
        (hex(701), "a sealed original, whose envelope goes with it"),
        (hex(702), "an edit"),
    ] {
        ask(&pages, &s, &hex(1), Selector::Last, NOW);
        ask(&pages, &s, &hex(2), Selector::Last, NOW);
        let n = s.total_statements();
        // The honoured kind-5 path: the rows go, then the memo is told.
        delete(&c, &gone);
        if gone == hex(701) {
            delete(&c, &hex(700));
        }
        pages.note_deleted([gone.as_str()]);
        ask(&pages, &s, &hex(2), Selector::Last, NOW);
        assert_eq!(
            s.total_statements(),
            n,
            "{what}: the other topic keeps its memo"
        );
        let a = ask(&pages, &s, &hex(1), Selector::Page(1), NOW);
        assert!(s.total_statements() > n, "{what}: walked again");
        assert!(
            !a.to_string().contains(&gone),
            "{what}: gone from the answer"
        );
    }
    // Deleting the root: the topic is no longer there.
    ask(&pages, &s, &hex(1), Selector::Last, NOW);
    delete(&c, &hex(1));
    pages.note_deleted([hex(1).as_str()]);
    let q = Request {
        channel: C.into(),
        root: hex(1),
        selector: Selector::Last,
    };
    assert_eq!(block_on(pages.serve(&s, &q, NOW)), Err(Refusal::Missing));
}

#[test]
fn only_a_write_to_its_own_topic_keeps_a_walk_from_being_remembered() {
    // A save or a deletion that lands while a walk is in flight: the walk
    // may have read the old rows, so its result must not outlive the
    // request. A write to anything else leaves it alone.
    let c = db();
    let ids = plain_topic(&c, 10);
    store(
        &c,
        &[root(&hex(2), C, 900), reply(&hex(3), C, &hex(2), 950)],
    );
    let memo = TopicIndexMemo::default();
    let walk = || {
        block_on(compute(&Sqlite::new(&c), C, &hex(1), NOW))
            .unwrap()
            .unwrap()
    };
    let held = |memo: &TopicIndexMemo| memo.get(C, &hex(1), NOW, |_| ()).is_some();

    // Unrelated: another topic's reply and edit, another channel's reply
    // naming this root, a reaction to this root, deletions elsewhere.
    let ticket = memo.begin_walk(C, &hex(1));
    memo.note_saved(&reply(&hex(5_000), C, &hex(2), 3_000), NOW);
    memo.note_saved(&edit(&hex(5_001), C, &hex(2), &hex(3), 3_001), NOW);
    memo.note_saved(&reply(&hex(5_002), D, &hex(1), 3_002), NOW);
    memo.note_saved(
        &ev(&hex(5_003), &hex(6), 3_003, 7, vec![tag(&["e", &hex(1)])]),
        NOW,
    );
    memo.note_deleted([hex(3).as_str(), hex(2).as_str(), hex(77).as_str()]);
    assert!(memo.insert(&ticket, walk(), NOW));
    assert!(held(&memo));
    drop(ticket);

    // A reply to this topic.
    let ticket = memo.begin_walk(C, &hex(1));
    let walked = walk();
    memo.note_saved(&reply(&hex(5_004), C, &hex(1), 3_004), NOW);
    assert!(!memo.insert(&ticket, walked, NOW));
    drop(ticket);

    // A deletion of a post the walk lists.
    memo.note_deleted([hex(1).as_str()]);
    assert!(!held(&memo));
    let ticket = memo.begin_walk(C, &hex(1));
    let walked = walk();
    memo.note_deleted([ids[3].as_str()]);
    assert!(!memo.insert(&ticket, walked, NOW));
    assert!(!held(&memo));
    drop(ticket);

    // A reply naming a key the walk learnt only on resolving the root.
    let c2 = db();
    store(&c2, &[sealed(&hex(1), C, &hex(8), None, 1_000)]);
    let s2 = Sqlite::new(&c2);
    let ticket = memo.begin_walk(C, &hex(1));
    let walked = block_on(compute_noting(&s2, C, &hex(1), NOW, |keys| {
        ticket.keys_known(keys)
    }))
    .unwrap()
    .unwrap();
    memo.note_saved(&reply(&hex(5_005), C, &hex(8), 3_005), NOW);
    assert!(!memo.insert(&ticket, walked, NOW));
}

#[test]
fn writes_elsewhere_during_a_walk_do_not_send_its_waiters_away() {
    // The leader walks while posts land in other topics and channels, and
    // posts elsewhere are deleted. The request waiting on it must be
    // answered from that one walk, not told to try again.
    let c = db();
    plain_topic(&c, 40);
    let pages = TopicPages::default();
    let s = Slow(Sqlite::new(&c));
    let q = |selector| Request {
        channel: C.into(),
        root: hex(1),
        selector,
    };
    let (lead, wait) = (q(Selector::Page(1)), q(Selector::Last));
    let waiter = async {
        use std::future::Future;
        let mut n = 0u64;
        let mut waiting = std::pin::pin!(pages.serve(&s, &wait, NOW));
        std::future::poll_fn(|cx| {
            // A burst of unrelated writes on every turn of the loop.
            for _ in 0..5 {
                n += 1;
                pages.note_saved(
                    &reply(&hex(50_000 + n), C, &hex(2), 3_000 + n),
                    Stored::New,
                    NOW,
                );
                pages.note_saved(
                    &reply(&hex(60_000 + n), D, &hex(1), 3_000 + n),
                    Stored::New,
                    NOW,
                );
                pages.note_deleted([hex(70_000 + n).as_str()]);
            }
            waiting.as_mut().poll(cx)
        })
        .await
    };
    let (ra, rb) = join(pages.serve(&s, &lead, NOW), waiter);
    assert_eq!(ra.unwrap()["page"], 1);
    assert_eq!(rb.expect("the waiter is answered")["page"], 2);
    assert_eq!(s.0.statements("walk"), 1, "one walk for both");
}

#[test]
fn a_key_takes_a_bounded_number_of_waiters() {
    use super::super::single_flight::{Role, SingleFlight, MAX_WAITERS};
    let sf: SingleFlight<u8, 2> = SingleFlight::default();
    let Role::Lead(lead) = sf.begin("a") else {
        panic!("first is the leader")
    };
    let waiters: Vec<_> = (0..MAX_WAITERS)
        .map(|n| match sf.begin("a") {
            Role::Wait(slot) => slot,
            _ => panic!("waiter {n} is admitted"),
        })
        .collect();
    assert!(
        matches!(sf.begin("a"), Role::Busy),
        "one past the cap is refused busy"
    );
    lead.finish(Ok(7));
    for w in &waiters {
        assert_eq!(block_on(w.wait()), Ok(7));
    }
    assert!(
        matches!(sf.begin("a"), Role::Lead(_)),
        "and the key is free again"
    );
}

#[test]
fn the_memo_keeps_to_its_row_budget_by_dropping_the_least_recently_read() {
    let memo = TopicIndexMemo::default();
    let per_topic = 20_000u64;
    let topics = (MEMO_MAX_ROWS as u64 / per_topic) + 1;
    for t in 0..topics {
        let ix = TopicIndex::synthetic(C, &hex(1 + t), per_topic as usize, NOW);
        let ticket = memo.begin_walk(C, &hex(1 + t));
        assert!(memo.insert(&ticket, Walked::Index(ix), NOW));
        // Topic 0 is read after each insert: it is never the least recent.
        assert_eq!(memo.get(C, &hex(1), NOW, |_| ()), Some(()));
    }
    assert!(memo.rows() <= MEMO_MAX_ROWS, "{} rows", memo.rows());
    assert_eq!(
        memo.get(C, &hex(1), NOW, |_| ()),
        Some(()),
        "recently read: kept"
    );
    assert_eq!(
        memo.get(C, &hex(2), NOW, |_| ()),
        None,
        "least recently read: dropped"
    );
    assert_eq!(
        memo.get(C, &hex(topics), NOW, |_| ()),
        Some(()),
        "the newest: kept"
    );
}

/// The text of `handle_event` from the save to the end of the function,
/// with all whitespace removed (so rustfmt's line breaks do not matter).
fn after_the_save() -> String {
    let src = include_str!("nip_handlers.rs");
    let start = src
        .find("None => self.save_event(&event, treatment).await,")
        .expect("handle_event saves the event");
    let end = src[start..]
        .find("fn validate_event")
        .expect("validate_event follows handle_event");
    src[start..start + end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

#[test]
fn the_memo_hears_of_a_save_before_the_writer_gets_ok() {
    let body = after_the_save();
    let noted = body
        .find("self.topic_pages.note_saved(&event,stored,")
        .expect("handle_event tells the memo");
    let ok = body
        .find("Self::send_ok(ws,&event.id,true,\"\")")
        .expect("handle_event answers OK");
    assert!(noted < ok, "note_saved must come before the OK");
}

#[test]
fn the_memo_hears_of_a_deletion_before_its_ok_and_again_once_the_rows_are_gone() {
    let body = after_the_save();
    let ok = body
        .find("Self::send_ok(ws,&event.id,true,\"\")")
        .expect("handle_event answers OK");
    let processed = body
        .find("self.process_deletion(&event,can_delete_any,&sealed_copies).await;")
        .expect("handle_event processes the deletion");
    let told: Vec<usize> = body
        .match_indices("self.topic_pages.note_deleted(")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        told.len(),
        2,
        "before the OK, and after the rows are deleted"
    );
    assert!(told[0] < ok, "the memo is dropped before the kind-5's OK");
    assert!(
        ok < processed,
        "this test assumes the OK precedes the deletes"
    );
    assert!(
        processed < told[1],
        "and dropped again once the rows are gone"
    );
}

#[test]
fn a_page_asked_for_between_a_deletions_ok_and_its_deletes_is_not_remembered() {
    // The kind-5 is saved and the memo told (before the OK); the rows are
    // deleted only afterwards. A page asked for in between reads the rows
    // still there, as a REQ would, but must not be served again once the
    // deletes have run.
    let c = db();
    let ids = plain_topic(&c, 10);
    let pages = TopicPages::default();
    let s = Sqlite::new(&c);
    ask(&pages, &s, &hex(1), Selector::Last, NOW);
    let gone = ids[4].as_str();

    pages.note_deleted([gone]); // before the OK
    let between = ask(&pages, &s, &hex(1), Selector::Last, NOW);
    assert_eq!(between["total"], 10, "the row is still stored");
    delete(&c, gone); // process_deletion
    pages.note_deleted([gone]); // after the deletes

    let after = ask(&pages, &s, &hex(1), Selector::Last, NOW);
    assert_eq!(after["total"], 9);
    assert!(!page_ids(&after).contains(&gone.to_string()));
}

#[test]
fn nip11_advertises_the_verb_and_caps() {
    assert_eq!(
        super::super::topic_page_advert(),
        serde_json::json!({
            "verb": "TOPIC-PAGE",
            "version": 1,
            "per_page": 25,
            "walk_cap": 30_000,
            "memo_secs": 30,
        })
    );
}

// ---------------------------------------------------------------------------
// Cost
// ---------------------------------------------------------------------------

/// A topic of `posts` posts in `C` with one edit per ten posts and one
/// reaction to the root per twenty, and a 20,000-reply topic in `D`.
fn seed_for_cost(c: &Connection, posts: u64) -> u64 {
    let r = hex(1);
    let mut events = vec![root(&r, C, 1_000)];
    let mut n = 10_000_000u64;
    let mut id = || {
        n += 1;
        hex(n)
    };
    for k in 1..posts {
        let rid = id();
        events.push(reply(&rid, C, &r, 1_000 + k));
        if k % 10 == 0 {
            events.push(edit(&id(), C, &r, &rid, 900_000 + k));
        }
        if k % 20 == 0 {
            events.push(ev(&id(), &hex(6), 950_000 + k, 7, vec![tag(&["e", &r])]));
        }
    }
    let noise_root = hex(2);
    events.push(root(&noise_root, D, 900));
    for k in 0..20_000u64 {
        events.push(reply(&id(), D, &noise_root, 5_000 + k));
    }
    let index_rows = (posts - 1) + (posts - 1) / 10 + (posts - 1) / 20;
    store(c, &events);
    index_rows
}

/// Measurement for ADR-2039 (not a gate; run with `--ignored --nocapture`):
/// statement VM steps and native wall time for one uncached answer and one
/// memoised answer, with another channel's 20,000-row topic on the relay.
/// SQLite here, not D1.
#[test]
#[ignore = "measurement, seconds of seeding; run by hand"]
fn measure_topic_page_cost() {
    for posts in [500u64, 5_000, 25_000] {
        let c = db();
        let index_rows = seed_for_cost(&c, posts);
        let pages = TopicPages::default();
        let s = Sqlite::new(&c);
        let t0 = std::time::Instant::now();
        let a = ask(&pages, &s, &hex(1), Selector::Last, NOW);
        let cold = t0.elapsed();
        let statements = s.total_statements();
        let t1 = std::time::Instant::now();
        let b = ask(&pages, &s, &hex(1), Selector::Page(1), NOW + 1);
        let warm = t1.elapsed();
        assert_eq!(a["total"], posts);
        assert_eq!(b["page"], 1);
        println!(
            "posts {posts:>6} (index rows naming the root {index_rows:>6}): total {:>6} pages {:>5} | \
             statements {statements} | VM steps resolve {:>5} probe {:>7} walk {:>9} | \
             uncached {:>7.2} ms | memoised: statements {} {:>6.3} ms | memo rows {}",
            a["total"],
            a["pages"],
            s.steps("resolve"),
            s.steps("probe"),
            s.steps("walk"),
            cold.as_secs_f64() * 1_000.0,
            s.total_statements() - statements,
            warm.as_secs_f64() * 1_000.0,
            pages.memo_rows(),
        );
    }
}

/// Emit the statements, the 500- and 5,000-post seeds and SQLite's own
/// results to the directory in `TOPIC_PAGE_D1_DIR`, so the same SQL can be
/// run on a local D1 (`wrangler d1 execute --local`) and its
/// `meta.rows_read` recorded (not a gate).
#[test]
#[ignore = "emits files for a local D1 check; run by hand"]
fn emit_local_d1_check() {
    let Ok(dir) = std::env::var("TOPIC_PAGE_D1_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut schema = String::new();
    for s in [crate::EVENTS_CREATE_SQL, MIGRATION_0004] {
        schema.push_str(s.trim_end().trim_end_matches(';'));
        schema.push_str(";\n");
    }
    for s in crate::PROBE_BLIND_STMTS
        .iter()
        .chain(&crate::PAGING_INDEX_STMTS)
    {
        schema.push_str(s);
        schema.push_str(";\n");
    }
    std::fs::write(dir.join("00-schema.sql"), schema).unwrap();
    for posts in [500u64, 5_000] {
        let c = db();
        seed_for_cost(&c, posts);
        let mut seed = String::new();
        let mut s = c
            .prepare("SELECT id, pubkey, created_at, kind, tags, content, sig FROM events")
            .unwrap();
        let mut rows = s.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let text = |i: usize| quote(&r.get::<_, String>(i).unwrap());
            seed.push_str(&format!(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES ({}, {}, {}, {}, {}, {}, {});\n",
                text(0),
                text(1),
                r.get::<_, i64>(2).unwrap(),
                r.get::<_, i64>(3).unwrap(),
                text(4),
                text(5),
                text(6)
            ));
        }
        std::fs::write(dir.join(format!("01-seed-{posts}.sql")), seed).unwrap();
        let inline = |sql: &str, params: &[String]| {
            let mut out = sql.to_string();
            for (i, p) in params.iter().enumerate().rev() {
                out = out.replace(&format!("?{}", i + 1), p);
            }
            format!("{out};\n")
        };
        let key = quote(&hex(1));
        let (visit, chars) = (WALK_VISIT_CAP.to_string(), MAX_TAGS_CHARS.to_string());
        let stmts = [
            (
                "resolve",
                inline(
                    RESOLVE_ROOT_SQL,
                    &[key.clone(), RESOLVE_LIMIT.to_string(), chars.clone()],
                ),
            ),
            (
                "probe",
                inline(
                    WALK_PROBE_SQL,
                    &[
                        key.clone(),
                        quote(C),
                        (WALK_VISIT_CAP + 1).to_string(),
                        chars.clone(),
                    ],
                ),
            ),
            (
                "walk",
                inline(
                    WALK_SQL,
                    &[key.clone(), quote(C), visit, chars, WALK_CAP.to_string()],
                ),
            ),
        ];
        let mut expected = serde_json::Map::new();
        for (name, sql) in &stmts {
            std::fs::write(dir.join(format!("q-{posts}-{name}.sql")), sql).unwrap();
            let n: i64 = c
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM ({})",
                        sql.trim_end().trim_end_matches(';')
                    ),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            expected.insert(name.to_string(), serde_json::json!(n));
        }
        let ix = index(&c, C, &hex(1));
        expected.insert("total".into(), serde_json::json!(ix.posts().len()));
        std::fs::write(
            dir.join(format!("expected-{posts}.json")),
            serde_json::Value::Object(expected).to_string(),
        )
        .unwrap();
    }
}

#[test]
fn merged_pages_keep_originals_sort_replies_and_preserve_focus() {
    let c = db();
    let ids = plain_topic(&c, 26);
    store(
        &c,
        &[
            root(&hex(2), C, 800),
            reply(&hex(3), C, &hex(2), 1004),
            edit(&hex(4), C, &hex(2), &hex(3), 1040),
        ],
    );
    let make = |selector| {
        combined(
            vec![index(&c, C, &hex(1)), index(&c, C, &hex(2))],
            &Request {
                channel: C.into(),
                root: hex(1),
                selector,
            },
            false,
        )
        .unwrap()
    };
    let first = make(Selector::Page(1));
    assert_eq!(first["total"], 28);
    assert_eq!(page_ids(&first)[..2], [hex(1), hex(2)]);
    assert_eq!(first["merged"][1][1], 1004);
    assert_eq!(first["edits"][0][0], hex(4));
    let last = make(Selector::Focus(Id::parse(&ids[25])));
    assert_eq!(last["page"], 2);
    assert_eq!(last["merged"][1][1], serde_json::Value::Null);
    assert_eq!(page_ids(&last), ids[23..]);
    assert_eq!(
        page_ids(&index(&c, C, &hex(1)).answer(&hex(1), &Selector::Page(1))),
        ids[..25]
    );
}

#[test]
fn chronological_groups_keep_order_across_primaries_pages_and_edits() {
    let c = db();
    let ids = plain_topic(&c, 26);
    store(
        &c,
        &[
            root(&hex(2), C, 1024),
            reply(&hex(3), C, &hex(2), 1026),
            edit_by(&hex(4), C, &hex(2), &hex(2), &hex(7), 1040),
        ],
    );
    let make = |a, b, selector| {
        combined(
            vec![index(&c, C, &hex(a)), index(&c, C, &hex(b))],
            &Request {
                channel: C.into(),
                root: hex(a),
                selector,
            },
            true,
        )
        .unwrap()
    };
    let first = make(2, 1, Selector::Page(1));
    assert_eq!(first["total"], 28);
    assert_eq!(first["merged"][0][1], 1024);
    assert_eq!(first["merged"][1][1], 1023);
    assert_eq!(first["posts"], make(1, 2, Selector::Page(1))["posts"]);
    assert_eq!(page_ids(&first)[..24], ids[..24]);
    assert_eq!(page_ids(&first)[24], hex(2));
    let last = make(2, 1, Selector::After(1024));
    assert_eq!(last["page"], 2);
    assert_eq!(last["edits"][0][0], hex(4));
    assert_eq!(page_ids(&last), [ids[24].clone(), ids[25].clone(), hex(3)]);
    assert_eq!(last["posts"], make(1, 2, Selector::Page(2))["posts"]);
    assert_eq!(
        make(2, 1, Selector::Focus(Id::parse(&hex(4))))["focus"],
        hex(2)
    );
}
