//! The `d` tag an event is stored under and the one every reader takes from it
//! are the same. When they differed, a card move sent with a bare `["d"]`
//! before its real `d` was stored where the approval gate does not look, and
//! still read as a move of that card.

use nostr_bbs_core::event::{NostrEvent, UnsignedEvent};
use nostr_bbs_core::kanban::{KanbanBoard, KanbanCard, KIND_KANBAN_BOARD, KIND_KANBAN_CARD};
use nostr_bbs_core::{governance, moderation_events};

use super::filter::d_tag_value;
use super::governance_harness::tag;
use super::receipts;

fn event(kind: u64, tags: Vec<Vec<String>>) -> NostrEvent {
    NostrEvent {
        id: "1".repeat(64),
        pubkey: "ab".repeat(32),
        created_at: 1,
        kind,
        tags,
        content: String::new(),
        sig: String::new(),
    }
}

/// Every list of up to four of these tags, in every order, repeats included.
fn tag_lists() -> Vec<Vec<Vec<String>>> {
    let parts: [Vec<String>; 8] = [
        vec![],
        tag(&["d"]),
        tag(&["d", ""]),
        tag(&["d", " "]),
        tag(&["d", "card1"]),
        tag(&["d", "Card1", "more"]),
        tag(&["D", "card1"]),
        tag(&["e", "card1"]),
    ];
    let mut lists = vec![vec![]];
    let mut last = lists.clone();
    for _ in 0..4 {
        last = last
            .iter()
            .flat_map(|l| {
                parts
                    .iter()
                    .map(move |p| [l.clone(), vec![p.clone()]].concat())
            })
            .collect();
        lists.extend(last.clone());
    }
    lists
}

#[test]
fn every_reader_takes_the_d_tag_the_event_is_stored_under() {
    let board = format!("30301:{}:b", "ab".repeat(32));
    let kinds = [
        KIND_KANBAN_CARD,
        KIND_KANBAN_BOARD,
        governance::KIND_ACTION_RESPONSE,
    ];
    let mut named = 0;
    for tags in tag_lists() {
        let mut all = tags.clone();
        all.extend([
            tag(&["a", &board]),
            tag(&["s", "todo"]),
            tag(&["title", "T"]),
            tag(&["col", "todo", "To do", "0"]),
        ]);
        let [card, board, decision] = kinds.map(|k| event(k, all.clone()));
        let stored = d_tag_value(&card);
        // Stored with no name, it is no card and no board.
        let expected = Some(stored.clone()).filter(|d| !d.is_empty());
        named += usize::from(expected.is_some());
        assert_eq!(
            KanbanCard::from_event(&card).map(|c| c.d_tag),
            expected,
            "{tags:?}"
        );
        assert_eq!(
            KanbanBoard::from_event(&board).map(|b| b.d_tag),
            expected,
            "{tags:?}"
        );

        assert_eq!(governance::extract_d_tag(&all).unwrap_or_default(), stored);
        let case = receipts::correlate(&decision).map(|c| c.case_id);
        assert_eq!(case.unwrap_or_default(), stored, "{tags:?}");
        let unsigned = UnsignedEvent {
            pubkey: card.pubkey.clone(),
            created_at: 1,
            kind: moderation_events::KIND_BAN,
            tags: all,
            content: String::new(),
        };
        let moderation = moderation_events::d_tag_of(&unsigned);
        assert_eq!(moderation.unwrap_or_default(), stored, "{tags:?}");
    }
    assert!(named > 1000, "{named}");
}

/// No reader of a `d` tag outside the one function: any other way to find it is
/// one more chance to disagree with storage.
#[test]
fn no_source_reads_a_d_tag_its_own_way() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut dirs: Vec<_> = std::fs::read_dir(crates)
        .unwrap()
        .map(|c| c.unwrap().path().join("src"))
        .filter(|p| p.is_dir())
        .collect();
    let mut found = Vec::new();
    let mut read = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("d_tag_tests.rs") {
                continue;
            }
            read += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            // Test modules come last in this workspace's files.
            let code = text.split("\nmod tests {").next().unwrap();
            let compact: String = code.split_whitespace().collect();
            for way in [
                r#"=="d""#,
                r#"==Some("d")"#,
                r#"tag_value(event,"d")"#,
                r#"(ev,"d")"#,
                r#"(&ev,"d")"#,
                r#"(event,"d")"#,
            ] {
                for _ in compact.matches(way) {
                    found.push(format!(
                        "{}: {way}",
                        path.file_name().unwrap().to_string_lossy()
                    ));
                }
            }
        }
    }
    assert!(read > 100);
    // `governance::extract_d_tag` itself.
    assert_eq!(found, [r#"governance.rs: ==Some("d")"#]);
}

/// A kind whose events are named by their `d` is refused without a name.
#[test]
fn an_event_whose_kind_needs_a_name_is_refused_without_one() {
    use super::nip_handlers::unnamed_event_refusal;
    const REFUSED: Option<&str> =
        Some("invalid: event_unnamed (the first d tag of this kind must hold a name)");
    let named: Vec<u64> = [30078, 30301, 30302]
        .into_iter()
        .chain(30910..=30916)
        .chain(31400..=31405)
        .chain(31922..=31925)
        .collect();
    // The runbook's query for those already stored asks about the same kinds.
    let runbook = include_str!("../../../../docs/runbooks/normalising-mixed-case-pubkeys.md");
    let list: Vec<String> = named.iter().map(u64::to_string).collect();
    let query = format!("d_tag = '' AND kind IN ({})", list.join(","));
    assert!(runbook.contains(&query), "{query}");
    for kind in named {
        for tags in [
            vec![],
            vec![tag(&["d"])],
            vec![tag(&["d", ""])],
            vec![tag(&["d"]), tag(&["d", "card1"])],
            vec![tag(&["d", ""]), tag(&["d", "card1"])],
        ] {
            assert_eq!(unnamed_event_refusal(&event(kind, tags)), REFUSED, "{kind}");
        }
        for tags in [
            vec![tag(&["d", "card1"])],
            vec![tag(&["e", "x"]), tag(&["d", "card1"]), tag(&["d", ""])],
        ] {
            assert_eq!(unnamed_event_refusal(&event(kind, tags)), None, "{kind}");
        }
    }
    // NIP-01 allows an empty name, and other kinds have none.
    for kind in [0, 1, 5, 42, 1059, 10002, 30023, 30050, 39000] {
        assert_eq!(
            unnamed_event_refusal(&event(kind, vec![tag(&["d"])])),
            None,
            "{kind}"
        );
    }
    // The handler asks before it stores anything.
    let handler = include_str!("nip_handlers.rs");
    let asked = handler.find("unnamed_event_refusal(&event)").unwrap();
    assert!(asked < handler.find("self.save_event(").unwrap());
}
