//! The vectors under `contracts/kanban/v1/`, read against this crate's parsers.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::kanban::{
    agent_column, card_to_approve, check_before_move, check_before_pending_move,
    check_request_form, decision_request_link, evaluate_pending_move, parse_agent_intent,
    parse_approval_decision, read_card_result, read_signer_note, request_decision,
    requests_answering_card, validate_agent_columns, CardInput, KanbanBoard, KanbanCard,
    PendingMoveState, PinnedRef, RunRef,
};
use serde_json::Value;

fn vectors(section: &str) -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/kanban/v1/agent-column-vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("vectors file");
    let all: Value = serde_json::from_str(&text).expect("vectors are JSON");
    let rows = all[section].as_array().expect("section").clone();
    assert!(!rows.is_empty(), "{section} is empty");
    rows
}

fn event(v: &Value) -> NostrEvent {
    serde_json::from_value(v["event"].clone()).expect("event")
}

fn name(v: &Value) -> &str {
    v["name"].as_str().expect("name")
}

#[test]
fn board_vectors() {
    for v in vectors("boards") {
        let registered: Vec<&str> = v["registered"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let got = agent_column(
            &event(&v),
            v["column"].as_str().unwrap(),
            v["enabled"].as_bool().unwrap(),
            |pk| registered.contains(&pk),
            admins(&v),
        );
        match (got, v["refusal"].as_str()) {
            (Err(e), Some(want)) => assert_eq!(e.token(), want, "{}", name(&v)),
            (Ok(Some(c)), None) => {
                let want = &v["agent_column"];
                assert_eq!(want["agent"], c.agent.as_str(), "{}", name(&v));
                assert_eq!(want["prompt"], c.prompt.to_string(), "{}", name(&v));
                assert_eq!(
                    want["approval_column"],
                    c.approval_column.as_str(),
                    "{}",
                    name(&v)
                );
            }
            (Ok(None), None) => assert!(v["agent_column"].is_null(), "{}", name(&v)),
            (got, want) => panic!("{}: got {got:?}, want refusal {want:?}", name(&v)),
        }
    }
}

/// A board without `agent_col` reads as it always has, and adding the tag
/// changes nothing about the board itself.
#[test]
fn a_board_without_the_tag_is_unchanged() {
    let rows = vectors("boards");
    let by_name = |n: &str| event(rows.iter().find(|v| name(v) == n).expect("vector"));
    let plain = by_name("board-without-agent-tag");
    let tagged = by_name("agent-column");

    let board = KanbanBoard::from_event(&plain).expect("board");
    let ids: Vec<&str> = board.columns.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["todo", "triage", "review", "done"]);
    assert_eq!(board.approval_columns, ["review"]);
    assert_eq!(Some(&board), KanbanBoard::from_event(&tagged).as_ref());
    assert_eq!(
        validate_agent_columns(&plain, |_| false, |_| None),
        Ok(Vec::new())
    );
    for id in ids {
        assert_eq!(agent_column(&plain, id, true, |_| true, |_| None), Ok(None));
    }
}

#[test]
fn board_validation_refuses_what_dispatch_refuses() {
    for v in vectors("boards") {
        // Save-time validation has no feature switch and looks at every column.
        if !v["enabled"].as_bool().unwrap() {
            continue;
        }
        let registered = v["registered"].as_array().unwrap().clone();
        let got = validate_agent_columns(
            &event(&v),
            |pk| registered.iter().any(|r| r == pk),
            admins(&v),
        );
        let tag_without_column = name(&v) == "tag-without-a-column-disables-nothing";
        assert_eq!(
            got.is_err(),
            v["refusal"].is_string() || tag_without_column,
            "{}: {got:?}",
            name(&v)
        );
    }
}

#[test]
fn reference_vectors() {
    for v in vectors("references") {
        let value = v["value"].as_str().unwrap();
        let pinned = PinnedRef::parse(value);
        assert_eq!(
            pinned.is_ok(),
            v["pinned"].as_bool().unwrap(),
            "{}: {pinned:?}",
            name(&v)
        );
        if let Ok(p) = pinned {
            assert_eq!(p.to_string(), value, "{}", name(&v));
        }
        assert_eq!(
            RunRef::parse(value).is_ok(),
            v["run"].as_bool().unwrap(),
            "{} as a run reference",
            name(&v)
        );
    }
}

#[test]
fn intent_vectors() {
    for v in vectors("intents") {
        match (parse_agent_intent(&event(&v)), v["refusal"].as_str()) {
            (Err(e), Some(want)) => assert_eq!(e.token(), want, "{}", name(&v)),
            (Ok(intent), None) => {
                let has_d = event(&v).tags.iter().any(|t| t[0] == "d");
                assert_eq!(intent.d_tag.is_some(), has_d, "{}", name(&v));
            }
            (got, want) => panic!("{}: got {got:?}, want refusal {want:?}", name(&v)),
        }
    }
}

#[test]
fn result_request_vectors() {
    for v in vectors("result_requests") {
        match (read_card_result(&event(&v)), v["refusal"].as_str()) {
            (Err(e), Some(want)) => assert_eq!(e.token(), want, "{}", name(&v)),
            (Ok(Some(r)), None) => {
                let want = &v["result"];
                assert_eq!(want["result"], r.result.to_string(), "{}", name(&v));
                assert_eq!(want["run"], r.run.to_string(), "{}", name(&v));
                assert_eq!(want["card_text"], r.card_text.as_str(), "{}", name(&v));
                assert_eq!(want["card_title"], r.card_title.as_str(), "{}", name(&v));
                assert_eq!(
                    want["card_version"],
                    r.card_version.as_str(),
                    "{}",
                    name(&v)
                );
            }
            (Ok(None), None) => assert!(v["result"].is_null(), "{}", name(&v)),
            (got, want) => panic!("{}: got {got:?}, want refusal {want:?}", name(&v)),
        }
    }
}

/// The keys the vector says are forum admins, and those it says the lookup
/// fails for.
fn admins(v: &Value) -> impl Fn(&str) -> Option<bool> + '_ {
    let listed = v["admins"].as_array().expect("admins");
    let unknown = v["admin_unknown"].as_array();
    move |pk| {
        let failed = unknown.is_some_and(|keys| keys.iter().any(|k| k == pk));
        (!failed).then(|| listed.iter().any(|a| a == pk))
    }
}

#[test]
fn request_form_vectors() {
    for v in vectors("request_forms") {
        let got = check_request_form(&event(&v)).map_err(|refusal| format!("{refusal:?}"));
        let want = v["refusal"].as_str().map_or(Ok(()), |r| Err(r.to_string()));
        assert_eq!(got, want, "{}", name(&v));
    }
}

fn events(v: &Value) -> Vec<NostrEvent> {
    serde_json::from_value(v.clone()).expect("events")
}

/// What a reader shows, and what a person's client checks before each write.
#[test]
fn card_flow_vectors() {
    for v in vectors("card_flows") {
        let board: NostrEvent = serde_json::from_value(v["board"].clone()).expect("board");
        let versions: Vec<KanbanCard> = events(&v["versions"])
            .iter()
            .filter_map(KanbanCard::from_event)
            .collect();
        let requests = events(&v["requests"]);
        let writers = v["writers"].as_array().unwrap().clone();
        let may_write = |pk: &str| writers.iter().any(|w| w == pk);
        let n = name(&v);

        let decision = |id: &str| match v["decisions"][id].as_str() {
            Some("approved") => PendingMoveState::Approved,
            Some("rejected") => PendingMoveState::Rejected,
            Some(other) => panic!("{n}: unknown decision {other}"),
            None => PendingMoveState::Awaiting,
        };
        let listed = requests_answering_card(
            &board,
            &versions,
            "card-1",
            &requests,
            may_write,
            decision,
            admins(&v),
        );
        // What a reader offers for approval, an approver's client may sign for.
        let held = KanbanBoard::from_event(&board).expect("board");
        for answer in &listed {
            if ["open", "named", "not_chosen"].contains(&answer.standing.token()) {
                let request = requests.iter().find(|r| r.id == answer.request_id);
                let asked = card_to_approve(&held, versions.clone(), request.expect("listed"));
                assert!(asked.is_ok(), "{n}: {asked:?}");
            }
        }
        if let Some(want) = v["listed"].as_array() {
            let ids: Vec<&str> = listed.iter().map(|a| a.request_id.as_str()).collect();
            assert_eq!(&ids, want, "{n}");
        }
        let standing: Vec<&str> = listed.iter().map(|a| a.standing.token()).collect();
        let want: Vec<&str> = v["standing"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(standing, want, "{n}");

        let outcome = |r: Result<CardInput, _>| match r {
            Ok(_) => "ok",
            Err(e) => nostr_bbs_core::kanban::ResultWriteRefusal::token(&e),
        };
        if let Some(want) = v["before_pending_move"].as_str() {
            let decided = decision(&requests[0].id);
            let got = check_before_pending_move(
                &board,
                &versions,
                &requests[0],
                may_write,
                decided,
                admins(&v),
            );
            assert_eq!(outcome(got), want, "{n}");
        }
        if let Some(want) = v["before_move"].as_str() {
            let decided = decision(&requests[0].id);
            let got = check_before_move(
                &board,
                &versions,
                &requests[0],
                may_write,
                decided,
                admins(&v),
            );
            assert_eq!(outcome(got), want, "{n}");
        }
    }
}

#[test]
fn note_vectors() {
    for v in vectors("notes") {
        let shown = read_signer_note(&event(&v));
        let want = &v["shown"];
        match shown {
            Some(note) => {
                assert_eq!(want["text"], note.text.as_str(), "{}", name(&v));
                assert_eq!(want["at"].as_str(), note.at.as_deref(), "{}", name(&v));
            }
            None => assert!(want.is_null(), "{}", name(&v)),
        }
    }
}

/// The note tags of the vectors: good ones, malformed ones and repeated ones, and
/// one that claims a decision.
fn note_tags() -> Vec<Vec<Vec<String>>> {
    let mut all: Vec<Vec<Vec<String>>> = vectors("notes")
        .iter()
        .map(|v| {
            let mut tags = event(v).tags;
            tags.retain(|t| t[0] == "note");
            tags
        })
        .filter(|tags| !tags.is_empty())
        .collect();
    let claim = ["note", "reject", "2026-01-31T09:30:00Z"].map(String::from);
    all.push(vec![claim.to_vec()]);
    all
}

/// `event` with `tags` before its own or after them.
fn with_tags(event: &NostrEvent, tags: &[Vec<String>], before: bool) -> NostrEvent {
    let mut noted = event.clone();
    let at = if before { 0 } else { noted.tags.len() };
    noted.tags.splice(at..at, tags.iter().cloned());
    noted
}

/// Whatever a note says, and wherever it stands, an intent reads the same.
#[test]
fn a_note_changes_nothing_about_an_intent() {
    for v in vectors("intents") {
        let plain = event(&v);
        for tags in note_tags() {
            for before in [true, false] {
                assert_eq!(
                    parse_agent_intent(&with_tags(&plain, &tags, before)),
                    parse_agent_intent(&plain),
                    "{}: {tags:?}",
                    name(&v)
                );
            }
        }
    }
}

/// Nor does it change what a decision decides, of which request, or which of two
/// decisions counts.
#[test]
fn a_note_changes_nothing_about_a_decision() {
    let flows = vectors("card_flows");
    let request = flows
        .iter()
        .flat_map(|v| events(&v["requests"]))
        .find(|r| read_card_result(r).is_ok())
        .expect("a request");
    let of = |tag: &str| {
        let found = request.tags.iter().find(|t| t[0] == tag);
        found.map(|t| t[1].clone()).expect("the tag")
    };
    let card = KanbanCard {
        id: "c0".into(),
        pubkey: "aa".into(),
        d_tag: of("card_d"),
        created_at: 1,
        board: of("board"),
        column: "triage".into(),
        title: String::new(),
        description: String::new(),
        assignees: vec![],
        due: None,
        rank: 0,
        pending_move: Some((of("target_col"), request.id.clone())),
        zone: None,
        deleted: false,
    };
    let decision = |id: &str, at: u64, action: &str| NostrEvent {
        id: id.into(),
        pubkey: "a1".repeat(32),
        created_at: at,
        kind: 31403,
        tags: vec![
            vec!["d".into(), of("d")],
            vec!["e".into(), request.id.clone(), "".into(), "request".into()],
        ],
        content: format!(r#"{{"action":"{action}"}}"#),
        sig: String::new(),
    };
    let is_admin = |pk: &str| pk == "a1".repeat(32);
    let answers = |all: &[NostrEvent]| {
        (
            request_decision(&request, all, is_admin),
            evaluate_pending_move(&card, Some(&request), all, is_admin),
        )
    };
    for (first, second) in [("approve", "reject"), ("reject", "approve")] {
        let plain = [decision("d1", 5, first), decision("d2", 6, second)];
        let want = answers(&plain);
        assert_ne!(want.0, PendingMoveState::Awaiting);
        assert_eq!(want.1, Some(want.0));
        for tags in note_tags() {
            // A note on either, or on both.
            for which in 1..4 {
                let noted: Vec<NostrEvent> = plain
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        let on = which & (1 << i) != 0;
                        with_tags(d, if on { &tags } else { &[] }, i == 0)
                    })
                    .collect();
                assert_eq!(answers(&noted), want, "{tags:?}");
                for (n, p) in noted.iter().zip(&plain) {
                    assert_eq!(parse_approval_decision(n), parse_approval_decision(p));
                    assert_eq!(decision_request_link(n), decision_request_link(p));
                }
            }
        }
    }
}

/// The relay, the workers, the signer and every tool are without a reader of the
/// note: only the files that show it name it.
#[test]
fn only_what_shows_a_note_reads_it() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).expect("the crates") {
        let src = krate.expect("a crate").path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let naming = |within: &[&str], words: &[&str]| {
        let mut named: Vec<String> = files
            .iter()
            .map(|path| {
                let path = path.strip_prefix(crates).unwrap().to_str().unwrap();
                path.replace('\\', "/")
            })
            .filter(|path| {
                let inside = within.iter().any(|c| path.starts_with(&format!("{c}/")));
                let code = std::fs::read_to_string(crates.join(path)).expect("a source file");
                (within.is_empty() || inside) && words.iter().any(|word| code.contains(word))
            })
            .collect();
        named.sort();
        named
    };
    assert_eq!(
        naming(&[], &["signer_note", "SignerNote", "SIGNER_NOTE"]),
        [
            "nostr-bbs-client-core/src/stores/panel_registry.rs",
            "nostr-bbs-client-core/src/utils/untrusted_text.rs",
            "nostr-bbs-core/src/kanban.rs",
            "nostr-bbs-core/src/lib.rs",
            "nostr-bbs-forum-client/src/pages/board.rs",
            "nostr-bbs-forum-client/src/pages/governance.rs",
        ]
    );
    // Nor is the tag read by its bare name where an event is judged.
    let judges = [
        "nostr-bbs-agent-signer",
        "nostr-bbs-auth-worker",
        "nostr-bbs-core",
        "nostr-bbs-relay-worker",
    ];
    assert_eq!(
        naming(&judges, &["\"note\""]),
        [
            "nostr-bbs-core/src/kanban.rs",
            // NIP-19's `note1…` and two texts for people and tests.
            "nostr-bbs-core/src/nip19.rs",
            "nostr-bbs-relay-worker/src/nip11.rs",
            "nostr-bbs-relay-worker/src/relay_do/reference_lookup_tests.rs",
        ]
    );
    // In the crate that has the rules, it is defined and no rule calls it.
    let kanban = include_str!("../src/kanban.rs");
    let calls = kanban
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && l.contains("read_signer_note("));
    assert_eq!(calls.collect::<Vec<_>>().len(), 1);
    let tag = kanban.lines().filter(|l| {
        !l.trim_start().starts_with("//")
            && (l.contains("SIGNER_NOTE_TAG") || l.contains("\"note\""))
    });
    assert_eq!(tag.collect::<Vec<_>>().len(), 2);
}
