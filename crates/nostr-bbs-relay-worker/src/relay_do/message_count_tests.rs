//! The statements of `message_count` against SQLite with the relay's schema, each
//! count checked against the events themselves, and the allowance.

use super::super::filter::{channel_tag, tag_value};
use super::*;
use rusqlite::{types::Value, Connection};
use std::rc::Rc;

const LATE: u64 = 1 << 53;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn hex(n: u64) -> String {
    format!("{n:064x}")
}

fn tags(all: &[&[&str]]) -> Vec<Vec<String>> {
    let tag = |t: &&[&str]| t.iter().map(|v| v.to_string()).collect();
    all.iter().map(tag).collect()
}

fn ev(id: u64, kind: u64, created_at: u64, tags: Vec<Vec<String>>) -> NostrEvent {
    NostrEvent {
        id: hex(id),
        pubkey: hex(7),
        created_at,
        kind,
        tags,
        content: String::new(),
        sig: String::new(),
    }
}

fn db(events: &[NostrEvent]) -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
    c.execute_batch(include_str!("../../migrations/0004_event_tags.sql"))
        .unwrap();
    let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
    for s in crate::PROBE_BLIND_STMTS
        .iter()
        .chain(&crate::PAGING_INDEX_STMTS)
    {
        c.execute_batch(s).unwrap();
    }
    c.execute_batch("CREATE TABLE channel_zones (channel_id TEXT PRIMARY KEY, zone TEXT)")
        .unwrap();
    let tx = c.unchecked_transaction().unwrap();
    for e in events {
        tx.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
             VALUES (?1, ?2, ?3, ?4, ?5, '', '')",
            rusqlite::params![
                e.id,
                e.pubkey,
                e.created_at as i64,
                e.kind as i64,
                serde_json::to_string(&e.tags).unwrap()
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    c
}

struct Sqlite<'a> {
    c: &'a Connection,
    posts: u64,
    /// What a statement of so many VM steps is reported to have read.
    says: fn(u64) -> Option<u64>,
    /// The steps of each statement, and what it was reckoned at.
    steps: RefCell<Vec<(&'static str, u64)>>,
    costs: RefCell<Vec<u64>>,
}

impl<'a> Sqlite<'a> {
    fn new(c: &'a Connection) -> Self {
        Self {
            c,
            posts: PAGE_POSTS,
            says: |_| None,
            steps: RefCell::default(),
            costs: RefCell::default(),
        }
    }

    fn run<T>(
        &self,
        label: &'static str,
        sql: &str,
        params: Vec<Value>,
        row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Read<T> {
        let mut s = self.c.prepare(sql).map_err(|e| e.to_string())?;
        let rows = s
            .query_map(rusqlite::params_from_iter(params), row)
            .unwrap();
        let rows = rows.map(Result::unwrap).collect();
        let steps = s.get_status(rusqlite::StatementStatus::VmStep) as u64;
        self.steps.borrow_mut().push((label, steps));
        Ok((rows, (self.says)(steps)))
    }

    fn query<T>(
        &self,
        label: &'static str,
        q: &FilterQuery,
        row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Read<T> {
        let params = q.params.iter().map(|p| match p {
            filter::SqlParam::Text(s) => Value::Text(s.clone()),
            filter::SqlParam::Int(n) => Value::Integer(*n),
        });
        self.run(label, &q.sql, params.collect(), row)
    }
}

impl CountDb for Sqlite<'_> {
    fn posts(&self) -> u64 {
        self.posts
    }

    async fn plan(&self, value: &str, after: &Key, hi: u64, cost: u64) -> Read<PlanRow> {
        let params = vec![
            Value::Text(value.into()),
            Value::Integer(after.0 as i64),
            Value::Text(after.1.clone()),
            Value::Integer(hi as i64),
            Value::Integer(self.posts as i64),
            Value::Integer(cost as i64),
        ];
        let number = |r: &rusqlite::Row<'_>, name: &str| -> rusqlite::Result<Option<f64>> {
            Ok(r.get::<_, Option<i64>>(name)?.map(|n| n as f64))
        };
        let read = self.run("plan", &plan_sql(), params, |r| {
            Ok(PlanRow {
                c: number(r, "c")?,
                i: r.get("i")?,
                k: number(r, "k")?,
                x: number(r, "x")?,
                n: number(r, "n")?,
                seen: number(r, "seen")?,
            })
        })?;
        let cost = read.0.first().and_then(|row| row.k).unwrap_or(0.0);
        self.costs.borrow_mut().push(cost as u64);
        Ok(read)
    }

    async fn groups(&self, q: &FilterQuery) -> Read<GroupRow> {
        self.query("count", q, |r| {
            Ok(GroupRow {
                ch: r.get(0)?,
                n: r.get::<_, i64>(1)? as f64,
            })
        })
    }

    async fn events(&self, q: &FilterQuery) -> Read<NostrEvent> {
        self.query("count", q, |r| {
            Ok(NostrEvent {
                id: r.get("id")?,
                pubkey: r.get("pubkey")?,
                created_at: r.get::<_, i64>("created_at")? as u64,
                kind: r.get::<_, i64>("kind")? as u64,
                tags: serde_json::from_str(&r.get::<_, String>("tags")?).unwrap(),
                content: r.get("content")?,
                sig: r.get("sig")?,
            })
        })
    }
}

fn clock() -> (Rc<Cell<f64>>, Allowance) {
    let at = Rc::new(Cell::new(0.0));
    let read = at.clone();
    (at, Allowance::new(move || read.get()))
}

/// Messages written in every way that tells where one is filed, many of them in the
/// same second.
fn mixed() -> Vec<NostrEvent> {
    let (a, b, t) = (hex(0xa), hex(0xb), hex(0xc));
    let (a, b, t) = (a.as_str(), b.as_str(), t.as_str());
    let many: Vec<String> = (0..60).map(|n| hex(0x9000 + n)).collect();
    let forms: Vec<Vec<Vec<String>>> = vec![
        tags(&[&["e", a, "", "root"], &["e", t, "", "reply"]]),
        tags(&[&["e", t, "", "reply"], &["e", a, "", "root"]]),
        tags(&[&["e", t], &["e", b]]),
        tags(&[&["p", a], &["e", b], &["e", t]]),
        tags(&[&["p", "root"], &["e", t], &["e", a]]),
        tags(&[&["e"], &["e", t]]),
        tags(&[&["e", t, "root"], &["e", b, "", "root"]]),
        tags(&[&["e", t, "", "root"], &["e", t, "", "reply"]]),
        tags(&[&["e", b, "", "root"], &["e", t], &["expiration", "99"]]),
        tags(&[&["e", b, "", "root"], &["e", t], &["t", "expiration"]]),
        many.iter()
            .map(|id| vec!["e".to_string(), id.clone()])
            .chain(tags(&[&["e", t], &["e", a, "", "root"]]))
            .collect(),
    ];
    let mut events = Vec::new();
    for n in 0..400u64 {
        let form = forms[(n * 7 % forms.len() as u64) as usize].clone();
        let kind = if n % 13 == 0 { 1 } else { 42 };
        events.push(ev(0x1_0000 + n * 31 % 401, kind, 100 + n / 90, form));
    }
    events
}

fn sorted(mut groups: Vec<(String, u64)>) -> Vec<(String, u64)> {
    groups.sort();
    groups
}

/// Whatever the size of a piece, all pieces together are what is stored.
#[test]
fn a_count_in_pieces_is_the_count() {
    let events = mixed();
    let c = db(&events);
    let topic = hex(0xc);
    for (lo, hi) in [(0, LATE), (101, 102), (103, LATE), (0, 99)] {
        let named = events.iter().filter(|e| {
            let names = |t: &Vec<String>| t.len() > 1 && t[0] == "e" && t[1] == topic;
            e.kind == 42 && (lo..=hi).contains(&e.created_at) && e.tags.iter().any(names)
        });
        let (expiring, lasting): (Vec<_>, Vec<_>) =
            named.partition(|e| tag_value(e, "expiration").is_some());
        let mut want: HashMap<String, u64> = HashMap::new();
        for e in &lasting {
            *want.entry(channel_tag(e).unwrap()).or_default() += 1;
        }
        let want = sorted(want.into_iter().collect());
        for posts in [1, 3, 64, PAGE_POSTS] {
            let (_, allowance) = clock();
            let tab = allowance.tab("ip").unwrap();
            tab.close();
            let db = Sqlite {
                posts,
                ..Sqlite::new(&c)
            };
            let got = block_on(count_range(&db, &tab, &topic, lo, hi)).unwrap();
            assert_eq!(sorted(got.0), want, "{posts} from {lo} to {hi}");
            let ids = |all: Vec<&NostrEvent>| {
                let mut ids: Vec<String> = all.iter().map(|e| e.id.clone()).collect();
                ids.sort();
                ids
            };
            assert_eq!(ids(got.1.iter().collect()), ids(expiring.clone()));
        }
    }
}

/// `n` messages naming `topics`, `crowd` other tags in each, the channel last.
fn crowded(n: u64, topics: &[String], crowd: usize) -> Vec<NostrEvent> {
    let one = |i: u64| {
        let mut all: Vec<Vec<String>> =
            topics.iter().map(|t| vec!["e".into(), t.clone()]).collect();
        all.extend((0..crowd).map(|_| vec!["t".to_string(), "expiration".into()]));
        all.push(vec!["e".into(), hex(0xa), String::new(), "root".into()]);
        ev(0x10_0000 + i, 42, 500, all)
    };
    (0..n).map(one).collect()
}

/// SQLite does not say what it read, so this looks at the steps it took: a row takes
/// fewer than this many of them here.
const STEPS: u64 = 60;

/// However many messages there are, of one second too, and however they are written:
/// no statement does more than a piece may cost, nor more than it was planned at.
#[test]
fn no_piece_does_more_than_it_is_planned_at() {
    let topic = hex(0xc);
    let ordinary = (0..5_000).map(|i| {
        let form = tags(&[&["e", &hex(0xa), "", "root"], &["e", &topic, "", "reply"]]);
        ev(0x20_0000 + i, 42, 400, form)
    });
    for (events, pieces) in [
        (crowded(600, std::slice::from_ref(&topic), 700), 4),
        (ordinary.collect(), 3),
    ] {
        let n = events.len() as u64;
        let c = db(&events);
        let db = Sqlite::new(&c);
        let (_, allowance) = clock();
        let tab = allowance.tab("ip").unwrap();
        tab.close();
        let (groups, _) = block_on(count_range(&db, &tab, &topic, 0, LATE)).unwrap();
        assert_eq!(groups, [(hex(0xa), n)]);
        let costs = db.costs.borrow();
        assert!(costs.len() >= pieces, "{costs:?}");
        assert!(costs.iter().all(|cost| *cost <= PAGE_COST), "{costs:?}");
        let mut planned = costs.iter();
        let mut cost = 0;
        for (label, steps) in db.steps.borrow().iter() {
            let most = if *label == "plan" {
                cost = *planned.next().unwrap();
                PLAN_ROWS
            } else {
                cost
            };
            assert!(*steps <= most * STEPS, "{label}: {steps} steps for {most}");
        }
    }
}

/// What a client asks on its own about the topics of a section, all at once and with
/// a database that never says what it read, stops at the ceiling, and goes on a
/// minute later. In the end each topic has its count, whatever the section.
#[test]
fn a_minute_of_follow_ups_reads_no_more_than_the_ceiling() {
    let topics: Vec<String> = (0..60).map(|t| hex(0x100 + t)).collect();
    let mut sections = super::super::section_stats::tests::dear_sections();
    sections.push(("crowded", crowded(300, &topics, 60), topics));
    let mut used_up = 0;
    for (name, events, topics) in sections {
        let c = db(&events);
        let db = Sqlite::new(&c);
        let (at, allowance) = clock();
        let mut left = topics;
        let mut minute = 0;
        while !left.is_empty() {
            at.set(f64::from(minute) * 60_000.0);
            minute += 1;
            let before = left.len();
            left.retain(|topic| {
                let Ok(tab) = allowance.tab("ip") else {
                    return true;
                };
                let Ok((groups, _)) = block_on(count_range(&db, &tab, topic, 0, LATE)) else {
                    return true;
                };
                let names = |t: &Vec<String>| t.len() > 1 && t[0] == "e" && t[1] == *topic;
                let named = |e: &&NostrEvent| e.kind == 42 && e.tags.iter().any(names);
                let n: u64 = groups.iter().map(|(_, n)| n).sum();
                assert_eq!(n, events.iter().filter(named).count() as u64, "{name}");
                false
            });
            let spent = allowance.spent("ip");
            assert!(spent <= ALLOWANCE_CEILING, "{name}: {spent}");
            assert!(left.len() < before, "{name}: no answer in minute {minute}");
            assert!(allowance.tab("another").is_ok(), "one address alone");
        }
        used_up += u32::from(minute > 1);
    }
    assert!(used_up >= 3, "{used_up} sections used the allowance up");
}

/// All a client can ask about the largest section that is listed, one of ordinary
/// topics, is answered at once.
#[test]
fn an_ordinary_section_does_not_use_the_allowance_up() {
    let topic = hex(0xc);
    let ordinary = (0..20).map(|i| {
        let form = tags(&[&["e", &hex(0xa), "", "root"], &["e", &topic, "", "reply"]]);
        ev(0x20_0000 + i, 42, 400 + i, form)
    });
    let c = db(&ordinary.collect::<Vec<_>>());
    let db = Sqlite {
        // More than D1 reports for these.
        says: |_| Some(100),
        ..Sqlite::new(&c)
    };
    let (_, allowance) = clock();
    for n in 0..super::super::section_stats::MAX_TOPICS {
        let tab = allowance.tab("ip").unwrap();
        let (groups, _) = block_on(count_range(&db, &tab, &topic, 0, LATE)).unwrap();
        assert_eq!(groups, [(hex(0xa), 20)]);
        if n % 5 == 0 {
            let newest = allowance.tab("ip").unwrap();
            newest.reserve(5 * NEWEST_ROWS).unwrap();
            newest.settle(5 * NEWEST_ROWS, Some(40));
        }
    }
}

/// Questions that run at the same time are held to the allowance together.
#[test]
fn questions_at_the_same_time_share_the_allowance() {
    let (at, allowance) = clock();
    let tabs: Vec<_> = (0..5).map(|_| allowance.tab("ip").unwrap()).collect();
    let run = tabs.iter().filter(|t| t.reserve(PAGE_COST).is_ok()).count();
    assert_eq!(run, 3);
    assert!(allowance.spent("ip") <= ALLOWANCE_CEILING);
    // What the statements did not read is there again.
    for tab in &tabs[..3] {
        tab.settle(PAGE_COST, Some(100));
    }
    assert_eq!(allowance.spent("ip"), 5 * CHARGE_STEP);
    assert!(tabs[4].reserve(PAGE_COST).is_ok());
    // It ends a minute after what was read, not after the question began.
    at.set(50_000.0);
    tabs[4].settle(PAGE_COST, Some(PAGE_COST));
    at.set(100_000.0);
    assert_eq!(allowance.spent("ip"), PAGE_COST);
    at.set(110_000.0);
    assert_eq!(allowance.spent("ip"), 0);
}

/// A charge does not tell whoever may not read a topic how much there is, and hardly
/// anybody else.
#[test]
fn a_closed_topic_is_charged_the_same_whatever_is_in_it() {
    let topic = hex(0xc);
    let charged = |n: u64, closed: bool| {
        let c = db(&crowded(n, std::slice::from_ref(&topic), 3));
        let (_, allowance) = clock();
        let tab = allowance.tab("ip").unwrap();
        if closed {
            tab.close();
        }
        block_on(count_range(&Sqlite::new(&c), &tab, &topic, 0, LATE)).unwrap();
        allowance.spent("ip")
    };
    assert_eq!(charged(0, true), CLOSED_TOPIC_ROWS);
    assert_eq!(charged(3_000, true), CLOSED_TOPIC_ROWS);
    assert!(charged(3_000, false) > charged(0, false));
    assert_eq!(charged(3_000, false) % CHARGE_STEP, 0);
}

/// The count of what a viewer may read goes over all pieces, stops at its most, and
/// leaves out a message whose many tags would have to be gone through.
#[test]
fn a_readable_count_goes_over_all_pieces() {
    let topic = hex(0xc);
    let viewer = super::super::readable::Readable::default();
    let mut events = crowded(40, std::slice::from_ref(&topic), 3);
    let kept = events.len() as u64;
    events.extend(
        crowded(5, std::slice::from_ref(&topic), 30)
            .into_iter()
            .map(|e| NostrEvent {
                id: hex(0x50_0000 + u64::from_str_radix(&e.id[40..], 16).unwrap()),
                ..e
            }),
    );
    let c = db(&events);
    for posts in [1, 7, PAGE_POSTS] {
        let db = Sqlite {
            posts,
            ..Sqlite::new(&c)
        };
        let (_, allowance) = clock();
        let tab = allowance.tab("ip").unwrap();
        tab.close();
        let query =
            |after: &Key, to: &Key| filter::build_readable_count(&topic, after, to, 1_000, &viewer);
        let n = block_on(count_readable(&db, &tab, &topic, (0, LATE), query)).unwrap();
        assert_eq!(n, (kept, false), "{posts}");
    }
}
