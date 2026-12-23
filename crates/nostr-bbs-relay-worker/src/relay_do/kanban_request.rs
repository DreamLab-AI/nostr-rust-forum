//! The form of a kanban approval request (kind 31402 tagged `k=30302`).
//!
//! A request that no approver could ever sign for is refused when it is written.
//! The relay asks the core's [`check_request_form`], which the approver's check
//! ([`nostr_bbs_core::card_to_approve`]) asks first, so the two cannot drift
//! apart. The `d` namespace rule ([`nostr_bbs_core::kanban_namespace_refusal`])
//! is applied before this, to every 31402 and in both gate modes.
//!
//! Rollout: the refusal follows `KANBAN_APPROVAL_GATE` ([`super::kanban_gate`]).
//! Clients from before the `card_text` tag send requests without it, and while the
//! gate is `warn` such a request can still be approved by such a client and its
//! move is stored. So in `warn` the request is logged and stored too.
//!
//! Not judged here: whether the board, card or column exists, and whether the
//! card shows the text the request names. Tags the approver's rule does not read
//! are ignored.

use super::kanban_gate::GateMode;
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::{check_request_form, is_kanban_approval_request, CardCheckRefusal};

/// Refusal: a tag is there twice, or without a value.
pub(crate) const UNCLEAR_TAG_REFUSAL: &str = "blocked: kanban_request_unclear_tag";

/// Refusal: a tag every card move has is missing.
pub(crate) const MISSING_TAG_REFUSAL: &str = "blocked: kanban_request_missing_tag";

/// Refusal: the request also claims another case or panel.
pub(crate) const OTHER_CASE_REFUSAL: &str = "blocked: kanban_request_other_case";

/// Refusal: `board` is not a board's coordinate.
pub(crate) const BAD_BOARD_REFUSAL: &str = "blocked: kanban_request_bad_board";

/// Why `event` is refused for its form, whoever signed it. `None` for a request
/// an approver might sign for, and for every event that is no kanban request.
///
/// When several reasons hold, the answer is the first in this order, wherever
/// the tags stand: a tag said twice or blank, a missing tag, another case, no
/// board ([`check_request_form`]).
pub(crate) fn request_form_refusal(event: &NostrEvent) -> Option<&'static str> {
    if !is_kanban_approval_request(event) {
        return None;
    }
    let refusal = check_request_form(event).err()?;
    Some(reason_for(refusal, warn))
}

/// The line logged for a refusal this relay has no reason of its own for.
const UNKNOWN_REFUSAL_LINE: &str = "kanban request form: unknown form refusal met";

/// The reason given for `refusal`. Every refusal has one; one not named here is
/// given as another case, and `log` is told.
fn reason_for(refusal: CardCheckRefusal, log: impl FnOnce(&str)) -> &'static str {
    match refusal {
        CardCheckRefusal::UnclearTag(_) => UNCLEAR_TAG_REFUSAL,
        CardCheckRefusal::MissingTag(_) | CardCheckRefusal::TextNotNamed => MISSING_TAG_REFUSAL,
        CardCheckRefusal::OtherCase => OTHER_CASE_REFUSAL,
        CardCheckRefusal::BadBoard => BAD_BOARD_REFUSAL,
        // Not met: the event has been found to be a kanban request.
        CardCheckRefusal::NotForThisBoard => OTHER_CASE_REFUSAL,
        _ => {
            log(UNKNOWN_REFUSAL_LINE);
            OTHER_CASE_REFUSAL
        }
    }
}

/// To the worker's log; a native test build has none.
fn warn(line: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{line}");
    #[cfg(not(target_arch = "wasm32"))]
    let _ = line;
}

/// What to do with `event` while the approval gate is `gate`: refuse it (`Err`)
/// or store it, after logging the line given, if any. The line says the reason
/// alone, not the event, its author or its board.
pub(crate) fn on_write(event: &NostrEvent, gate: GateMode) -> Result<Option<String>, &'static str> {
    match (request_form_refusal(event), gate) {
        (None, _) => Ok(None),
        (Some(reason), GateMode::Enforce) => Err(reason),
        (Some(reason), GateMode::Warn) => {
            let reason = reason.trim_start_matches("blocked: ");
            let line = format!("kanban request form (warn): would refuse: {reason}");
            Ok(Some(line))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::signer::{PrfSigner, Signer};
    use nostr_bbs_core::{
        create_card_result_approval_request_signer, PinnedRef, RunRef, UnsignedEvent, CARD_TEXT_TAG,
    };

    const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    fn request(zone: Option<&str>) -> NostrEvent {
        let mut tags = vec![
            tag(&["d", "kanban-approval:1"]),
            tag(&["k", "30302"]),
            tag(&["a", &format!("30302:{OWNER}:card1")]),
            tag(&["board", &format!("30301:{OWNER}:b:1")]),
            tag(&["card_d", "card1"]),
            tag(&["target_col", "done"]),
            tag(&["card_text", "ab"]),
        ];
        tags.extend(zone.map(|z| tag(&["zone", z])));
        NostrEvent {
            id: "1".repeat(64),
            pubkey: OWNER.into(),
            created_at: 1,
            kind: 31402,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    fn with(name: &str, value: &str) -> NostrEvent {
        let mut e = request(Some("family"));
        e.tags.iter_mut().find(|t| t[0] == name).unwrap()[1] = value.into();
        e
    }

    #[test]
    fn a_request_in_the_shared_form_is_stored() {
        for zone in [None, Some("family")] {
            let mut e = request(zone);
            assert_eq!(request_form_refusal(&e), None);
            // Tags the approver's rule does not read, once or twice.
            for extra in ["result", "run", "card_version", "p", "p", "title"] {
                e.tags.push(tag(&[extra, "x"]));
            }
            e.tags.push(tag(&["result"]));
            e.tags.push(tag(&["e", "x", "", "reply"]));
            assert_eq!(request_form_refusal(&e), None);
        }
    }

    #[test]
    fn each_tag_is_there_once_with_a_value() {
        for t in request(Some("family")).tags {
            let name = t[0].as_str();
            if name != "k" && name != "zone" {
                let mut e = request(Some("family"));
                e.tags.retain(|t| t[0] != name);
                assert_eq!(
                    request_form_refusal(&e),
                    Some(MISSING_TAG_REFUSAL),
                    "{name}"
                );
            }
            for extra in [tag(&[name]), tag(&[name, ""]), t.clone(), tag(&[name, "x"])] {
                for at in [0, 8] {
                    let mut e = request(Some("family"));
                    e.tags.insert(at, extra.clone());
                    let answer = request_form_refusal(&e);
                    assert_eq!(answer, Some(UNCLEAR_TAG_REFUSAL), "{extra:?} at {at}");
                }
            }
        }
        let mut e = request(Some("family"));
        e.tags.push(tag(&["e", ""]));
        assert_eq!(request_form_refusal(&e), Some(UNCLEAR_TAG_REFUSAL));
    }

    /// Any `k` of a card makes it a kanban request, wherever it stands.
    #[test]
    fn a_request_whose_first_k_is_another_kind_is_judged_too() {
        let mut e = request(None);
        e.tags.insert(0, tag(&["k", "1"]));
        assert_eq!(request_form_refusal(&e), Some(UNCLEAR_TAG_REFUSAL));
    }

    #[test]
    fn a_request_is_about_one_card_and_a_board() {
        let other = [
            with("d", "vc-elev-1"),
            with("a", &format!("30302:{OWNER}:card2")),
            with("a", &format!("30301:{OWNER}:card1")),
            with("a", "card1"),
        ];
        for e in &other {
            assert_eq!(
                request_form_refusal(e),
                Some(OTHER_CASE_REFUSAL),
                "{:?}",
                e.tags
            );
        }
        for claim in [
            tag(&["panel"]),
            tag(&["e", "x", "", "appeal"]),
            tag(&["e", "x", "", "supersedes"]),
        ] {
            let mut e = request(None);
            e.tags.push(claim);
            assert_eq!(request_form_refusal(&e), Some(OTHER_CASE_REFUSAL));
        }
        for board in [
            "b1",
            "30301:aa:b1",
            &format!("30302:{OWNER}:b1"),
            &format!("30301:{OWNER}:"),
        ] {
            let e = with("board", board);
            assert_eq!(request_form_refusal(&e), Some(BAD_BOARD_REFUSAL), "{board}");
        }
    }

    /// A request with every fault, mended one at a time: the reasons come in the
    /// documented order, whichever way round the tags stand.
    #[test]
    fn the_reasons_come_in_one_order() {
        for missing in ["target_col", "card_text"] {
            let mut e = with("board", "b1");
            e.tags.retain(|t| t[0] != missing);
            e.tags.push(tag(&["panel", "p"]));
            e.tags.push(tag(&["zone", "family"]));
            let answer = |e: &NostrEvent| {
                let mut turned = e.clone();
                turned.tags.reverse();
                let answer = request_form_refusal(e);
                assert_eq!(answer, request_form_refusal(&turned), "{missing}");
                answer
            };
            assert_eq!(answer(&e), Some(UNCLEAR_TAG_REFUSAL));
            e.tags.pop();
            assert_eq!(answer(&e), Some(MISSING_TAG_REFUSAL), "{missing}");
            e.tags.push(tag(&[missing, "done"]));
            assert_eq!(answer(&e), Some(OTHER_CASE_REFUSAL));
            e.tags.retain(|t| t[0] != "panel");
            assert_eq!(answer(&e), Some(BAD_BOARD_REFUSAL));
            let board = e.tags.iter_mut().find(|t| t[0] == "board").unwrap();
            board[1] = format!("30301:{OWNER}:b1");
            assert_eq!(answer(&e), None);
        }
    }

    /// The output of a future that waits for nothing, as a local signer's does.
    fn at_once<F: std::future::Future>(f: F) -> F::Output {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(f).poll(&mut cx) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("it waits"),
        }
    }

    /// The request an agent's own builder makes to return a result.
    fn result_request(zone: Option<&str>) -> NostrEvent {
        let mut tags = vec![
            tag(&["d", "card1"]),
            tag(&["a", &format!("30301:{OWNER}:b:1")]),
            tag(&["title", "T"]),
            tag(&["s", "todo"]),
        ];
        tags.extend(zone.map(|z| tag(&["zone", z])));
        let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
        let card = UnsignedEvent {
            pubkey: signer.public_key().to_string(),
            created_at: 1,
            kind: 30302,
            tags,
            content: "text".into(),
        };
        let card = at_once(signer.sign_event(card)).unwrap();
        let result = format!("https://example.org/r.md#sha256={}", "ab".repeat(32));
        at_once(create_card_result_approval_request_signer(
            &signer,
            &card,
            "done",
            &PinnedRef::parse(&result).unwrap(),
            &RunRef::parse("https://example.org/runs/1").unwrap(),
            "a note",
        ))
        .unwrap()
    }

    /// Clients from before the tag send requests without the card's text.
    #[test]
    fn a_request_without_the_cards_text_is_refused_only_while_the_gate_enforces() {
        for (make, zone) in [
            (request as fn(Option<&str>) -> NostrEvent, None),
            (request, Some("family")),
            (result_request, None),
            (result_request, Some("family")),
        ] {
            let good = make(zone);
            assert_eq!(good.tags.iter().any(|t| t[0] == "zone"), zone.is_some());
            assert_eq!(on_write(&good, GateMode::Warn), Ok(None));
            assert_eq!(on_write(&good, GateMode::Enforce), Ok(None));

            let mut old = make(zone);
            old.tags.retain(|t| t[0] != CARD_TEXT_TAG);
            assert_eq!(on_write(&old, GateMode::Enforce), Err(MISSING_TAG_REFUSAL));
            // The script that runs the worker looks for this line.
            let line = "kanban request form (warn): would refuse: kanban_request_missing_tag";
            assert_eq!(on_write(&old, GateMode::Warn), Ok(Some(line.to_string())));
        }
    }

    #[test]
    fn nothing_else_is_judged() {
        let mut e = request(None);
        e.tags.clear();
        assert_eq!(request_form_refusal(&e), None);
        let mut intent = with("board", "b1");
        intent.kind = 38000;
        assert_eq!(request_form_refusal(&intent), None);
    }

    #[test]
    fn a_board_that_is_no_boards_coordinate_is_refused_or_logged() {
        for board in [
            "30301::".to_string(),
            format!("30301:{OWNER}:"),
            "30301::x".to_string(),
        ] {
            let e = with("board", &board);
            assert_eq!(
                on_write(&e, GateMode::Enforce),
                Err(BAD_BOARD_REFUSAL),
                "{board}"
            );
            let line = "kanban request form (warn): would refuse: kanban_request_bad_board";
            assert_eq!(
                on_write(&e, GateMode::Warn),
                Ok(Some(line.to_string())),
                "{board}"
            );
        }
    }

    /// Whoever wrote the card, another may ask to move it: an agent always does.
    #[test]
    fn anyone_may_ask_to_move_anothers_card() {
        for e in [request(None), result_request(Some("family"))] {
            let mut e = e;
            for key in ["dd", "ee"] {
                e.pubkey = key.repeat(32);
                assert!(!e.tags.iter().any(|t| t[1].contains(&e.pubkey)));
                assert_eq!(on_write(&e, GateMode::Enforce), Ok(None));
            }
        }
    }

    #[test]
    fn a_second_e_tag_is_unclear() {
        let mut e = request(None);
        e.tags.push(tag(&["e", "x"]));
        assert_eq!(on_write(&e, GateMode::Enforce), Ok(None));
        e.tags.push(tag(&["e", "y"]));
        assert_eq!(on_write(&e, GateMode::Enforce), Err(UNCLEAR_TAG_REFUSAL));
    }

    #[test]
    fn a_boards_key_is_in_lower_case() {
        let e = with("board", &format!("30301:{}:b1", "AA".repeat(32)));
        assert_eq!(on_write(&e, GateMode::Enforce), Err(BAD_BOARD_REFUSAL));
    }

    /// The relay judges the events the core calls kanban requests, and no others.
    #[test]
    fn the_relay_judges_what_core_calls_a_kanban_request() {
        let ks: [&[&str]; 6] = [
            &["k", "30302"],
            &["k", "1"],
            &["k"],
            &["k", ""],
            &["k", "30302", "x"],
            &["K", "30302"],
        ];
        let mut lists: Vec<Vec<Vec<String>>> = vec![vec![]];
        for _ in 0..3 {
            let longer: Vec<_> = lists
                .iter()
                .flat_map(|list| ks.iter().map(|k| [list.clone(), vec![tag(k)]].concat()))
                .collect();
            lists.extend(longer);
        }
        let (mut judged, mut passed_over) = (0, 0);
        for kind in [31402, 31403, 38000] {
            for tags in &lists {
                let mut e = request(None);
                e.kind = kind;
                // Nothing else is there, so a request that is judged is refused.
                e.tags = tags.clone();
                let kanban = is_kanban_approval_request(&e);
                assert_eq!(
                    request_form_refusal(&e).is_some(),
                    kanban,
                    "{kind} {tags:?}"
                );
                assert_eq!(
                    check_request_form(&e) == Err(CardCheckRefusal::NotForThisBoard),
                    !kanban,
                    "{kind} {tags:?}"
                );
                judged += usize::from(kanban);
                passed_over += usize::from(!kanban);
            }
        }
        assert!(judged > 100 && passed_over > 100, "{judged} {passed_over}");
    }

    /// The form check judges tags alone: it gives no refusal about a board's
    /// cards or columns.
    #[test]
    fn the_form_check_never_answers_about_a_card_or_a_column() {
        let good = request(Some("family"));
        let mut altered = vec![good.clone()];
        for at in 0..good.tags.len() {
            for change in [0, 1, 2, 3, 4] {
                let mut e = good.clone();
                match change {
                    0 => drop(e.tags.remove(at)),
                    1 => e.tags.push(e.tags[at].clone()),
                    2 => e.tags[at].truncate(1),
                    3 => e.tags[at][1].clear(),
                    _ => e.tags[at][1].push('x'),
                }
                altered.push(e);
            }
        }
        for first in altered.clone() {
            for extra in [
                &["panel"][..],
                &["e", "x", "", "appeal"],
                &["zone", "other"],
            ] {
                let mut e = first.clone();
                e.tags.push(tag(extra));
                altered.push(e);
            }
        }
        for e in &altered {
            let answer = check_request_form(e);
            assert!(
                !matches!(
                    answer,
                    Err(CardCheckRefusal::CardNotShown
                        | CardCheckRefusal::TextDiffers
                        | CardCheckRefusal::ColumnNotShown)
                ),
                "{answer:?} {:?}",
                e.tags
            );
        }
    }

    #[test]
    fn every_refusal_has_a_reason_and_one_not_named_is_logged() {
        use CardCheckRefusal as R;
        let named = [
            (R::UnclearTag("d"), UNCLEAR_TAG_REFUSAL),
            (R::MissingTag("d"), MISSING_TAG_REFUSAL),
            (R::TextNotNamed, MISSING_TAG_REFUSAL),
            (R::OtherCase, OTHER_CASE_REFUSAL),
            (R::BadBoard, BAD_BOARD_REFUSAL),
            (R::NotForThisBoard, OTHER_CASE_REFUSAL),
        ];
        for (refusal, reason) in named {
            let got = reason_for(refusal, |line| panic!("{refusal:?} logged {line}"));
            assert_eq!(got, reason, "{refusal:?}");
        }
        for refusal in [R::CardNotShown, R::TextDiffers, R::ColumnNotShown] {
            let mut logged = Vec::new();
            let got = reason_for(refusal, |line| logged.push(line.to_string()));
            assert_eq!(got, OTHER_CASE_REFUSAL, "{refusal:?}");
            assert_eq!(logged, [UNKNOWN_REFUSAL_LINE], "{refusal:?}");
        }
    }
}
