//! The vectors under `contracts/kanban/v1/`, read against this crate's parsers.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::kanban::{
    agent_column, card_to_approve, check_before_move, check_before_pending_move,
    check_request_form, parse_agent_intent, read_card_result, requests_answering_card,
    validate_agent_columns, CardInput, KanbanBoard, KanbanCard, PendingMoveState, PinnedRef,
    RunRef,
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
