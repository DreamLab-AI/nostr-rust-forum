//! The rule itself, over random stores, viewers and filters: what a statement
//! returns for a viewer is what it returns, for anybody, from a store without the
//! events the read gate keeps from that viewer.

use nostr_bbs_core::event::NostrEvent;
use rusqlite::{types::Value, Connection};
use serde_json::json;

use super::super::filter::{self, build_filter_query, build_readable_count, NostrFilter, SqlParam};
use super::super::message_count::{end_of, start_of};
use super::super::nip42::{protected_read_permitted_with_keys, AuthMode, PROTECTED_READ_KINDS};
use super::super::nip_handlers::{
    channel_read_decision_for, gift_wrap_readable_by, gift_wrap_readable_by_any, readable_by,
    ReadDecision, ViewerContext,
};
use super::super::NostrRelayDO;
use crate::zone_config::{ChannelPin, ZoneConfig};

/// A small generator: the same stores on every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
    fn of<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }
    fn some<T: Clone>(&mut self, all: &[T], most: usize) -> Vec<T> {
        (0..=self.below(most)).map(|_| self.of(all)).collect()
    }
}

fn key(c: char) -> String {
    c.to_string().repeat(64)
}

/// Every channel an event may name.
const CHANNELS: [char; 11] = ['1', '2', '3', '4', 'b', 'c', 'd', 'e', 'f', '8', '9'];

const ROWS: [(char, &str); 6] = [
    ('1', "open"),
    ('2', "locked"),
    ('3', "hidden"),
    ('4', "not-configured"),
    ('b', "hidden"),
    ('9', "open"),
];

/// Channels c, d and f are pinned, e is pinned twice, 8 is in no zone. Channel 9 is
/// named by pins that cannot be read, so nobody reads it whatever its row says.
/// Channel c has a row too, which the pin overrules. A pin holds in any case, a row
/// in its own.
fn zones() -> ZoneConfig {
    let raw = json!([
        {"id": "open", "visibility": "public", "required_cohorts": [], "channels": [key('d'), key('e')]},
        {"id": "locked", "visibility": "locked", "required_cohorts": ["a"], "channels": [key('e'), key('f')]},
        {"id": "hidden", "visibility": "hidden", "required_cohorts": ["b"], "channels": [key('c')]},
        {"id": "broken", "visibility": "public", "required_cohorts": [], "channels": [key('9'), 9]},
    ]);
    ZoneConfig::from_json(&raw.to_string())
}

fn db(events: &[NostrEvent]) -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
    c.execute_batch(include_str!("../../migrations/0004_event_tags.sql"))
        .unwrap();
    let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
    let tags = crate::PROBE_BLIND_STMTS.iter();
    for s in tags.chain(&crate::PAGING_INDEX_STMTS) {
        c.execute_batch(s).unwrap();
    }
    for index in ["created", "kind", "pubkey", "replaceable"] {
        let name = format!("EXISTS idx_events_{index} ON");
        let made = crate::ENSURE_INDEX_STMTS.iter().find(|s| s.contains(&name));
        c.execute_batch(made.unwrap()).unwrap();
    }
    let zones = crate::ENSURE_CREATE_STMTS
        .iter()
        .find(|s| s.contains("EXISTS channel_zones"));
    c.execute_batch(zones.unwrap()).unwrap();
    for (channel, zone) in ROWS.into_iter().chain([('c', "open")]) {
        let row = [key(channel), zone.to_string()];
        c.execute(
            "INSERT INTO channel_zones (channel_id, zone) VALUES (?1, ?2)",
            row,
        )
        .unwrap();
    }
    for e in events {
        c.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '')",
            rusqlite::params![
                e.id,
                e.pubkey,
                e.created_at as i64,
                e.kind as i64,
                serde_json::to_string(&e.tags).unwrap(),
                e.content
            ],
        )
        .unwrap();
    }
    c
}

fn bind(params: &[SqlParam]) -> Vec<Value> {
    let value = |p: &SqlParam| match p {
        SqlParam::Text(s) => Value::Text(s.clone()),
        SqlParam::Int(n) => Value::Integer(*n),
    };
    params.iter().map(value).collect()
}

fn ids(c: &Connection, q: &filter::FilterQuery) -> Vec<String> {
    let mut statement = c.prepare(&q.sql).unwrap();
    let rows = statement.query_map(rusqlite::params_from_iter(bind(&q.params)), |r| r.get("id"));
    rows.unwrap().map(Result::unwrap).collect()
}

/// The number a count's statement gives.
fn first_n(c: &Connection, q: &filter::FilterQuery) -> usize {
    let binds = rusqlite::params_from_iter(bind(&q.params));
    c.query_row(&q.sql, binds, |r| r.get::<_, i64>("n"))
        .unwrap() as usize
}

struct Viewer {
    ctx: ViewerContext,
    read_set: Option<Vec<String>>,
    mode: AuthMode,
    reads_reports: bool,
}

impl Viewer {
    fn readable(&self) -> super::Readable {
        let set = self.read_set.as_deref();
        readable_by(&self.ctx, &zones(), set, self.mode, self.reads_reports)
    }

    /// The read gate, for the reasons a statement knows.
    fn reads(&self, e: &NostrEvent) -> bool {
        let session = self.ctx.session_pubkey.as_deref();
        let wrap = match &self.read_set {
            Some(set) => gift_wrap_readable_by_any(e, set),
            None => gift_wrap_readable_by(e, session),
        };
        let named = e.tags.iter().filter(|t| t.len() >= 2 && t[0] == "p");
        let named: Vec<String> = named.map(|t| t[1].clone()).collect();
        let keys = &self.ctx.recipient_keys;
        if !wrap
            || !protected_read_permitted_with_keys(
                e.kind, &e.pubkey, &named, session, keys, self.mode,
            )
        {
            return false;
        }
        if e.kind == 1984 {
            let keys = [&self.ctx.session_pubkey, &self.ctx.access_pubkey];
            return self.reads_reports || keys.into_iter().flatten().any(|k| *k == e.pubkey);
        }
        let Some(channel) = filter::zone_channel_id(e) else {
            return true;
        };
        let config = zones();
        let zone = match config.pinned_zone(&channel) {
            ChannelPin::Pinned(zone) => Ok(Some(zone.to_string())),
            ChannelPin::Conflict => Err(crate::trust::ZoneLookupError),
            ChannelPin::Unpinned => Ok(ROWS
                .iter()
                .find(|(c, _)| key(*c) == channel)
                .map(|(_, z)| z.to_string())),
        };
        let decision = channel_read_decision_for(e.kind, &zone, &config, &self.ctx);
        matches!(decision, ReadDecision::Deliver)
    }
}

fn viewers() -> Vec<Viewer> {
    let viewer = |session: Option<char>, access: Option<char>, cohorts: &[&str], admin: bool| {
        let inbox = session.map(|_| key('c')).into_iter().collect::<Vec<_>>();
        Viewer {
            ctx: ViewerContext {
                session_pubkey: session.map(key),
                access_pubkey: access.map(key),
                is_admin: admin,
                viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
                viewer_is_admin: admin,
                recipient_keys: Vec::new(),
                reads_reports: Default::default(),
            },
            read_set: None,
            mode: AuthMode::Nip42,
            reads_reports: false,
        }
        .with(inbox, false)
    };
    let mut all = vec![
        viewer(None, None, &[], false),
        viewer(Some('a'), Some('a'), &[], false),
        viewer(Some('a'), Some('a'), &["a"], false),
        viewer(Some('b'), Some('b'), &["a", "b"], false),
        // A device key, acting for its owner.
        viewer(Some('d'), Some('a'), &["b"], false),
        viewer(Some('b'), Some('b'), &[], true),
    ];
    // The admin in good standing, the inbox-key feature on, and the older mode.
    let mut good = viewer(Some('b'), Some('b'), &[], true);
    good.reads_reports = true;
    all.push(good);
    all.push(viewer(Some('a'), Some('a'), &["a"], false).with(vec![key('c')], true));
    // An inbox key that is not among those whose wraps are read, revoked for
    // instance, with the feature on and off.
    for read_set in [Some(crate::recipient_keys::read_set(&key('a'), &[])), None] {
        let mut left = viewer(Some('a'), Some('a'), &["a"], false).with(vec![key('c')], true);
        left.read_set = read_set;
        all.push(left);
    }
    let mut older = viewer(None, None, &[], false);
    older.mode = AuthMode::Allowlist;
    all.push(older);
    all
}

impl Viewer {
    /// With the inbox-key feature on when `on`, and then with these `keys`.
    fn with(mut self, keys: Vec<String>, on: bool) -> Self {
        if let (true, Some(me)) = (on, &self.ctx.session_pubkey) {
            self.read_set = Some(crate::recipient_keys::read_set(me, &keys));
            self.ctx.recipient_keys = keys;
        }
        self
    }
}

fn store(dice: &mut Dice) -> Vec<NostrEvent> {
    let people = ['a', 'b', 'c', 'd', 'e'].map(key);
    let channels = CHANNELS.map(key);
    let mut kinds = vec![1, 7, 40, 41, 42, 42, 42, 1059, 1984, 1984];
    kinds.extend(PROTECTED_READ_KINDS);
    (0..60)
        .map(|n| {
            let kind = dice.of(&kinds);
            let mut tags: Vec<Vec<String>> = Vec::new();
            for _ in 0..dice.below(4) {
                let mut channel = dice.of(&channels);
                if dice.below(6) == 0 {
                    channel = channel.to_uppercase();
                }
                let mut tag = vec!["e".to_string(), channel];
                if dice.below(3) == 0 {
                    tag.extend(["".into(), dice.of(&["root", "reply"]).to_string()]);
                }
                tags.push(tag);
            }
            for _ in 0..dice.below(3) {
                let who = dice.of(&people);
                let upper = dice.below(6) == 0;
                tags.push(vec![
                    "p".into(),
                    if upper { who.to_uppercase() } else { who },
                ]);
            }
            if dice.below(5) == 0 {
                tags.insert(0, vec![dice.of(&["e", "p"]).to_string()]);
            }
            // A definition is its channel.
            let id = match (kind, n) {
                (40, 0..=9) => channels[n].clone(),
                _ => format!("{n:064x}"),
            };
            NostrEvent {
                id,
                pubkey: dice.of(&people),
                // Some in the same second.
                created_at: 1000 + n as u64 / 2,
                kind,
                tags,
                content: dice.of(&["red", "green red", "blue"]).to_string(),
                sig: String::new(),
            }
        })
        .collect()
}

fn asked(dice: &mut Dice, events: &[NostrEvent]) -> NostrFilter {
    let people = ['a', 'b', 'c', 'd', 'e'].map(key);
    let channels = CHANNELS.map(key);
    let mut f = serde_json::Map::new();
    let all: Vec<String> = events.iter().map(|e| e.id.clone()).collect();
    if dice.below(5) == 0 {
        f.insert("ids".into(), json!(dice.some(&all, 20)));
    }
    if dice.below(3) == 0 {
        f.insert("authors".into(), json!(dice.some(&people, 2)));
    }
    if dice.below(2) == 0 {
        let kinds = [1, 4, 7, 13, 40, 41, 42, 1059, 1984, 30910, 30916];
        f.insert("kinds".into(), json!(dice.some(&kinds, 3)));
    }
    if dice.below(3) == 0 {
        f.insert("#p".into(), json!(dice.some(&people, 7)));
    }
    if dice.below(3) == 0 {
        f.insert("#e".into(), json!(dice.some(&channels, 7)));
    }
    if dice.below(4) == 0 {
        f.insert("search".into(), json!(dice.of(&["red", "green"])));
    }
    if dice.below(4) == 0 {
        f.insert("since".into(), json!(1000 + dice.below(30)));
    }
    if dice.below(4) == 0 {
        f.insert("until".into(), json!(1000 + dice.below(30)));
    }
    serde_json::from_value(f.into()).unwrap()
}

#[test]
fn an_answer_is_that_of_a_store_without_what_the_viewer_may_not_read() {
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    let (mut shorter, mut found, mut counted) = (0, 0, 0);
    for _ in 0..25 {
        let events = store(&mut dice);
        let full = db(&events);
        let times = |found: &[String]| -> Vec<u64> {
            let at = |id: &String| events.iter().find(|e| e.id == *id).unwrap().created_at;
            found.iter().map(at).collect()
        };
        for viewer in viewers() {
            let kept: Vec<NostrEvent> =
                events.iter().filter(|e| viewer.reads(e)).cloned().collect();
            let without = db(&kept);
            for _ in 0..60 {
                let f = asked(&mut dice, &events);
                // As REQ and COUNT hand it on: a filter naming gift wraps is bound to
                // the reader's keys, and refused to whoever has not signed in.
                let (session, set) = (&viewer.ctx.session_pubkey, viewer.read_set.as_deref());
                let gated = NostrRelayDO::gate_kind_1059_filters_with(vec![f], session, set);
                let Some(f) = gated.and_then(|mut f| f.pop()) else {
                    assert!(session.is_none());
                    continue;
                };
                let limit = dice.of(&[1, 2, 5, 500]);
                let answer = ids(
                    &full,
                    &build_filter_query(&f, limit, Some(&viewer.readable())),
                );
                let same = build_filter_query(&f, limit, Some(&viewer.readable()));
                assert_eq!(
                    answer,
                    ids(&without, &same),
                    "{f:?} for {:?}",
                    viewer.ctx.session_pubkey
                );
                // And nothing they may read is missing: by time, since another
                // statement may order one second's events differently.
                let anybody = ids(&without, &build_filter_query(&f, limit, None));
                assert_eq!(times(&answer), times(&anybody), "{f:?}");
                assert!(answer.iter().all(|id| kept.iter().any(|e| e.id == *id)));
                found += answer.len();
                let gated = ids(&full, &build_filter_query(&f, limit, None));
                let read = gated.iter().filter(|id| kept.iter().any(|e| e.id == **id));
                shorter += usize::from(read.count() < answer.len());
            }
            // A count over many channels, against the filter's own answer.
            for channel in CHANNELS.map(key) {
                let since = 1000 + dice.below(30) as u64;
                let f = json!({"kinds": [42], "#e": [channel], "since": since});
                let f: NostrFilter = serde_json::from_value(f).unwrap();
                let expected = ids(&without, &build_filter_query(&f, 500, None)).len();
                let viewer = viewer.readable();
                let all = (start_of(since), end_of(1 << 53));
                let q = build_readable_count(&channel, &all.0, &all.1, 5000, &viewer);
                assert_eq!(first_n(&full, &q), expected, "{channel}");
                counted += expected;
            }
        }
    }
    // The stores do tell a limit before the gate from one after it.
    let told = shorter > 1000 && found > 10_000 && counted > 500;
    assert!(told, "{shorter} {found} {counted}");
}

/// For these filters, the walk over the events and its order are those of the same
/// filter without a viewer: the condition is applied to the rows found.
#[test]
fn the_condition_changes_no_index() {
    let c = db(&store(&mut Dice(7)));
    let plan = |f: &serde_json::Value, viewer: Option<&super::Readable>| -> Vec<String> {
        let f: NostrFilter = serde_json::from_value(f.clone()).unwrap();
        let q = build_filter_query(&f, 100, viewer);
        let sql = format!("EXPLAIN QUERY PLAN {}", q.sql);
        let mut statement = c.prepare(&sql).unwrap();
        let rows = statement.query_map(rusqlite::params_from_iter(bind(&q.params)), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(3)?))
        });
        // Without what is looked up for one row, and all below it.
        let mut of_a_row: Vec<i64> = Vec::new();
        let mut walks = Vec::new();
        for (id, parent, line) in rows.unwrap().map(Result::unwrap) {
            let line: String = line;
            let lookup = line.contains("SCALAR SUBQUERY") || line.starts_with("LIST SUBQUERY");
            if lookup || of_a_row.contains(&parent) {
                of_a_row.push(id);
            } else {
                walks.push(line.replace(|c: char| c.is_ascii_digit(), ""));
            }
        }
        walks
    };
    let many: Vec<String> = (0..12).map(|n| format!("{n:064x}")).collect();
    for (f, index) in [
        (json!({"kinds": [42]}), "idx_events_kind_time"),
        (json!({}), "idx_events_created"),
        (json!({"kinds": [40, 41]}), "idx_events_"),
        (
            json!({"kinds": [42], "#e": [key('1')]}),
            "idx_event_tags_time",
        ),
        (json!({"kinds": [5, 7, 42], "#e": many}), "idx_event_tags_"),
        (
            json!({"kinds": [42], "#t": ["topic"], "#e": [key('1')]}),
            "idx_event_tags_time",
        ),
        (
            json!({"kinds": [1059], "#p": [key('a')]}),
            "idx_event_tags_time",
        ),
        (json!({"kinds": [4], "authors": [key('a')]}), "idx_events_"),
        (json!({"ids": many}), "sqlite_autoindex_events_1"),
        (
            json!({"kinds": [42], "search": "red"}),
            "idx_events_kind_time",
        ),
        (json!({"kinds": [30301, 30302]}), "idx_events_"),
    ] {
        let without = plan(&f, None);
        assert!(
            without
                .iter()
                .any(|l| l.contains(index.trim_end_matches("_1"))),
            "{f}: {without:?}"
        );
        for viewer in viewers() {
            assert_eq!(plan(&f, Some(&viewer.readable())), without, "{f}");
        }
    }
}

/// [`super::is_in`] says what the plain comparison says, of nothing too, and of a
/// list that holds nothing or a NULL.
#[test]
fn being_in_a_list_is_never_unknown() {
    let c = Connection::open_in_memory().unwrap();
    let value = |sql: &str| -> Option<i64> { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    for x in ["'a'", "'b'", "NULL"] {
        for list in ["('a')", "('a', NULL)", "(NULL)", "(SELECT 1 WHERE 0)"] {
            let plain = value(&format!("SELECT {x} IN {list}"));
            let is_in = |answers| value(&format!("SELECT {}", super::is_in(x, list, answers)));
            // Closed, as `IS NOT TRUE` has it, and open, as a WHERE takes it.
            let closed = value(&format!("SELECT ({x} IN {list}) IS NOT TRUE"));
            assert_eq!(is_in(["0", "1"]), closed, "{x} {list}");
            assert_eq!(is_in(["1", "0"]), Some(plain.unwrap_or(0)), "{x} {list}");
        }
    }
}

#[test]
fn every_protected_kind_has_its_rule() {
    let nobody = &viewers()[0];
    for kind in PROTECTED_READ_KINDS.iter().chain(&[1984, 40, 41, 42]) {
        let named = nobody
            .readable()
            .condition(Some(&[*kind]), "?1", super::ZoneLookup::Once);
        assert!(named.is_some(), "{kind}");
    }
    assert!(nobody
        .readable()
        .condition(Some(&[0, 1, 5, 7]), "?1", super::ZoneLookup::Once)
        .is_none());
}

/// A text match never runs on a row the viewer may not read.
#[test]
fn the_text_is_matched_after_the_condition() {
    let nobody = &viewers()[0];
    let f: NostrFilter = serde_json::from_value(json!({"search": "red"})).unwrap();
    let q = build_filter_query(&f, 5, Some(&nobody.readable()));
    let text = "THEN events.content LIKE ?1 ESCAPE '\\' ELSE 0 END";
    assert!(q.sql.contains(text), "{}", q.sql);
    assert_eq!(q.sql.matches("LIKE").count(), 1);

    // The same steps, whatever text such a row holds.
    let report = |content: &str| NostrEvent {
        id: key('9'),
        pubkey: key('e'),
        created_at: 1,
        kind: 1984,
        tags: Vec::new(),
        content: content.repeat(500),
        sig: String::new(),
    };
    let steps = |content: &str| {
        let c = db(&[report(content)]);
        let mut statement = c.prepare(&q.sql).unwrap();
        let rows = statement.query_map(rusqlite::params_from_iter(bind(&q.params)), |_| Ok(()));
        assert_eq!(rows.unwrap().count(), 0);
        statement.get_status(rusqlite::StatementStatus::VmStep)
    };
    assert_eq!(steps("red"), steps("xyz"));
}

/// D1 takes 100 bound values and five terms in one compound statement.
#[test]
fn a_filter_that_fits_still_does() {
    let nobody = &viewers()[0];
    // Two for `since` and `until`, one for the limit.
    let authors: Vec<String> = (0..97).map(|n| format!("{n:064x}")).collect();
    let f = json!({"authors": authors, "since": 1, "until": 2});
    let f: NostrFilter = serde_json::from_value(f).unwrap();
    let c = db(&[]);
    for viewer in [None, Some(nobody.readable())] {
        let q = build_filter_query(&f, 5, viewer.as_ref());
        assert_eq!(q.params.len(), 100);
        assert!(ids(&c, &q).is_empty());
    }
    let f = json!({"#p": ["a", "b", "c", "d", "e"], "#e": ["a", "b"]});
    let f: NostrFilter = serde_json::from_value(f).unwrap();
    let q = build_filter_query(&f, 5, Some(&nobody.readable()));
    assert_eq!(q.sql.matches("UNION ALL").count(), 4);
    assert!(ids(&c, &q).is_empty());
}
