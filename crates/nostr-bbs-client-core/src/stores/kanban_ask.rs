//! Asking for a card to be moved into an approval column, both clients.
//!
//! The request goes first and the card that waits for it second, and only once
//! the relay has stored the request: a card must not wait for one that is not
//! there.

use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::{
    card_text_digest, create_card_approval_request_signer, create_card_signer, fold_board_cards,
    CardInput, KanbanBoard, KanbanCard,
};

use super::unanswered::{asked, send_once, settled};
use crate::relay::{NotConfirmed, RelayConnection};

/// `card` as its board has it now, from every version received. `None` when the
/// board does not show it.
pub fn newest_version(
    board: &KanbanBoard,
    versions: &[KanbanCard],
    card: &KanbanCard,
) -> Option<KanbanCard> {
    let versions = versions.iter().filter(|v| v.d_tag == card.d_tag).cloned();
    fold_board_cards(board, versions)
        .into_iter()
        .find(|c| !c.deleted)
}

/// `card` unchanged, but waiting for `request` to be approved to enter `target`.
fn waiting_card(card: &KanbanCard, target: &str, request: String) -> CardInput {
    CardInput {
        d_tag: Some(card.d_tag.clone()),
        board: card.board.clone(),
        title: card.title.clone(),
        description: card.description.clone(),
        column: card.column.clone(),
        rank: card.rank,
        assignees: card.assignees.clone(),
        due: card.due,
        zone: card.zone.clone(),
        pending_move: Some((target.to_string(), request)),
        deleted: false,
    }
}

/// Why `now` cannot wait for a request made from `then`: what the member did not
/// see when they asked would be covered up, or could not be approved.
fn changed_since(then: &KanbanCard, now: &KanbanCard, target: &str) -> Option<&'static str> {
    if (&now.title, &now.description) != (&then.title, &then.description) {
        return Some("its text was changed meanwhile, so ask again");
    }
    if now.column == target {
        return Some("it is in that column already");
    }
    if now.pending_move != then.pending_move {
        return Some("another move of it was asked for or settled meanwhile");
    }
    None
}

/// Ask for `card` to be moved to `target`, then mark it as waiting.
///
/// The mark goes on the card as `newest` gives it once the request is stored, so
/// an edit made meanwhile stays. Asking again for the same move of the same text
/// replaces the request, until the card is marked or the relay refuses it.
///
/// # Errors
///
/// What to tell the member: the request could not be signed, the relay refused
/// it, or it has not answered, and the card is as it was; or the request is
/// stored and the card is not known to be marked.
pub async fn ask_to_move(
    relay: &RelayConnection,
    signer: &dyn Signer,
    card: &KanbanCard,
    target: &str,
    newest: impl Fn() -> Option<KanbanCard>,
) -> Result<(), String> {
    let key = asked(&[
        signer.public_key(),
        "move",
        &card.board,
        &card.d_tag,
        target,
        &card_text_digest(&card.title, &card.description),
        card.zone.as_deref().unwrap_or_default(),
    ]);
    let build = async {
        create_card_approval_request_signer(signer, card, target, "")
            .await
            .map_err(|e| e.to_string())
    };
    let request = send_once(relay, signer, &key, build)
        .await
        .map_err(|why| why.message("The move was not asked for"))?;

    let unmarked =
        |why: &str| format!("The move was asked for, but the card does not show it: {why}");
    let now = newest().ok_or_else(|| unmarked("the card is not on this board now"))?;
    if let Some(why) = changed_since(card, &now, target) {
        settled(&key);
        return Err(unmarked(why));
    }
    let waiting = create_card_signer(signer, &waiting_card(&now, target, request.id))
        .await
        .map_err(|e| unmarked(&e.to_string()))?;
    relay
        .publish_and_wait(&waiting)
        .await
        .map_err(|why| match why {
            NotConfirmed::Refused(why) | NotConfirmed::RepeatRefused(why) => unmarked(&why),
            NotConfirmed::NoAnswer => "The move was asked for. The relay has not answered yet \
                                       whether the card shows it: check the board."
                .into(),
        })?;
    settled(&key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::host::{self, virtual_time};
    use leptos::prelude::Owner;
    use nostr_bbs_core::signer::PrfSigner;
    use nostr_bbs_core::NostrEvent;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn card() -> KanbanCard {
        KanbanCard {
            id: "c1".into(),
            pubkey: "bb".repeat(32),
            d_tag: "card1".into(),
            board: format!("30301:{}:board1", "aa".repeat(32)),
            title: "T".into(),
            description: "text".into(),
            column: "todo".into(),
            rank: 7,
            assignees: vec!["cc".repeat(32)],
            due: Some(1_766_400_000),
            zone: Some("family".into()),
            pending_move: None,
            deleted: false,
            created_at: 1,
        }
    }

    /// The events sent since the last call.
    fn sent(relay: &RelayConnection) -> Vec<NostrEvent> {
        virtual_time::settle();
        let frames = relay.test_sent();
        relay.test_clear_sent();
        let events = frames.iter().filter_map(|f| {
            let frame: serde_json::Value = serde_json::from_str(f).ok()?;
            (frame[0] == "EVENT").then(|| serde_json::from_value(frame[1].clone()).unwrap())
        });
        events.collect()
    }

    type Outcome = Rc<RefCell<Option<Result<(), String>>>>;

    /// A member at a board: what they ask for, and what the board has by then.
    struct Member {
        relay: RelayConnection,
        signer: Rc<PrfSigner>,
        newest: Rc<RefCell<Option<KanbanCard>>>,
    }

    impl Member {
        fn ask(&self, seen: KanbanCard, target: &'static str) -> Outcome {
            let outcome: Outcome = Rc::default();
            let (conn, out) = (self.relay.clone(), outcome.clone());
            let (signer, newest) = (self.signer.clone(), self.newest.clone());
            host::spawn_local(async move {
                let now = || newest.borrow().clone();
                let result = ask_to_move(&conn, signer.as_ref(), &seen, target, now).await;
                *out.borrow_mut() = Some(result);
            });
            outcome
        }

        /// The one event sent since the last call.
        fn sent_one(&self) -> NostrEvent {
            let mut events = sent(&self.relay);
            assert_eq!(events.len(), 1, "{events:?}");
            events.remove(0)
        }
    }

    /// On a relay that has no socket.
    fn with_member(test: impl FnOnce(&Member)) {
        virtual_time::install();
        Owner::new().with(|| {
            let relay = RelayConnection::for_tests();
            relay.test_accept_auth();
            let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
            test(&Member {
                relay,
                signer: Rc::new(signer),
                newest: Rc::new(RefCell::new(Some(card()))),
            });
        });
    }

    /// Ask once, and hand over what comes of it.
    fn asking(test: impl FnOnce(&RelayConnection, &Outcome)) {
        with_member(|member| {
            let outcome = member.ask(card(), "done");
            test(&member.relay, &outcome);
        });
    }

    fn answer(relay: &RelayConnection, event: &NostrEvent, accepted: bool, why: &str) {
        relay.test_feed(&serde_json::json!(["OK", event.id, accepted, why]));
    }

    #[test]
    fn a_card_waits_only_once_its_request_is_stored() {
        asking(|relay, outcome| {
            let first = sent(relay);
            assert_eq!(first.len(), 1, "the request alone: {first:?}");
            assert_eq!(first[0].kind, 31402);
            assert!(sent(relay).is_empty(), "nothing before the answer");
            answer(relay, &first[0], true, "");
            let second = sent(relay);
            assert_eq!(second.len(), 1);
            let waiting = KanbanCard::from_event(&second[0]).unwrap();
            let expected = ("done".to_string(), first[0].id.clone());
            assert_eq!(waiting.pending_move, Some(expected));
            // Otherwise the card as it was.
            let (was, is) = (card(), waiting.clone());
            assert_eq!(
                (is.d_tag, is.board, is.title),
                (was.d_tag, was.board, was.title)
            );
            assert_eq!((is.description, is.column), (was.description, was.column));
            assert_eq!((is.rank, is.assignees), (was.rank, was.assignees));
            assert_eq!((is.due, is.zone, is.deleted), (was.due, was.zone, false));
            assert_eq!(*outcome.borrow(), None);
            answer(relay, &second[0], true, "");
            virtual_time::settle();
            assert_eq!(*outcome.borrow(), Some(Ok(())));
        });
    }

    #[test]
    fn a_refused_request_leaves_the_card_as_it_was_and_is_said() {
        asking(|relay, outcome| {
            let first = sent(relay);
            let why = "blocked: kanban_request_missing_tag";
            answer(relay, &first[0], false, why);
            assert!(sent(relay).is_empty(), "no card waits for it");
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert_eq!(said, format!("The move was not asked for: {why}"));
        });
    }

    #[test]
    fn silence_is_not_said_to_be_a_refusal() {
        asking(|relay, outcome| {
            sent(relay);
            virtual_time::advance(60_000);
            assert!(sent(relay).is_empty(), "no card waits for it");
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert!(said.contains("may still have been stored"), "{said}");
            assert!(said.contains("check the board"), "{said}");
            assert!(!said.contains("not asked for"), "{said}");
        });
    }

    #[test]
    fn asking_again_replaces_the_request_until_the_card_is_marked() {
        let d = |e: &NostrEvent| e.tags.iter().find(|t| t[0] == "d").unwrap()[1].clone();
        with_member(|m| {
            m.ask(card(), "done");
            let first = m.sent_one();
            virtual_time::advance(60_000);
            // Anything else is a request of its own.
            m.ask(card(), "other");
            assert_ne!(d(&m.sent_one()), d(&first));
            let others: [fn(&mut KanbanCard); 5] = [
                |c| c.d_tag = "card2".into(),
                |c| c.board = format!("30301:{}:board2", "aa".repeat(32)),
                |c| c.title = "T2".into(),
                |c| c.description = "other text".into(),
                |c| c.zone = None,
            ];
            for change in others {
                let mut other = card();
                change(&mut other);
                m.ask(other, "done");
                assert_ne!(d(&m.sent_one()), d(&first));
            }
            // The same, whoever wrote the version with that text.
            let mut same = card();
            (same.id, same.pubkey) = ("c2".into(), "dd".repeat(32));
            m.ask(same, "done");
            let again = m.sent_one();
            assert_eq!(
                (again.tags.clone(), again.kind),
                (first.tags.clone(), 31402)
            );
            assert!(
                again.created_at > first.created_at,
                "or the relay keeps the first"
            );
            // A late answer to the first is not one to this.
            answer(&m.relay, &first, true, "");
            assert!(sent(&m.relay).is_empty(), "no card waits yet");
            answer(&m.relay, &again, true, "");
            // Stored, but the card is not marked: still the same request.
            answer(&m.relay, &m.sent_one(), false, "error: x");
            virtual_time::settle();
            let outcome = m.ask(card(), "done");
            let last = m.sent_one();
            assert_eq!(d(&last), d(&first));
            answer(&m.relay, &last, true, "");
            let marked = m.sent_one();
            let waits_for = KanbanCard::from_event(&marked).unwrap().pending_move;
            assert_eq!(waits_for, Some(("done".into(), last.id)));
            answer(&m.relay, &marked, true, "");
            virtual_time::settle();
            assert_eq!(*outcome.borrow(), Some(Ok(())));
            // Asked for once more later: a new one.
            m.ask(card(), "done");
            assert_ne!(d(&m.sent_one()), d(&first));
        });
    }

    /// The first may have been stored and decided on.
    #[test]
    fn a_refused_repeat_is_not_said_to_be_all_there_is() {
        with_member(|m| {
            m.ask(card(), "done");
            let first = m.sent_one();
            virtual_time::advance(60_000);
            let outcome = m.ask(card(), "done");
            let why = "blocked: case_held_by_another_request";
            answer(&m.relay, &m.sent_one(), false, why);
            assert!(sent(&m.relay).is_empty(), "no card waits");
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert!(said.contains(why), "{said}");
            assert!(said.contains("The first one may be stored"), "{said}");
            assert!(!said.contains("not asked for"), "{said}");
            m.ask(card(), "done");
            assert_ne!(m.sent_one().tags[0], first.tags[0], "a request of its own");
        });
    }

    #[test]
    fn an_edit_made_meanwhile_is_kept() {
        with_member(|m| {
            let outcome = m.ask(card(), "done");
            let request = m.sent_one();
            let mut edited = card();
            edited.due = Some(1_766_500_000);
            edited.assignees.push("ee".repeat(32));
            (edited.column, edited.rank) = ("doing".into(), 9);
            *m.newest.borrow_mut() = Some(edited.clone());
            answer(&m.relay, &request, true, "");
            let marked = m.sent_one();
            let waiting = KanbanCard::from_event(&marked).unwrap();
            assert_eq!(
                (waiting.due, waiting.assignees, waiting.column, waiting.rank),
                (edited.due, edited.assignees, edited.column, edited.rank)
            );
            answer(&m.relay, &marked, true, "");
            virtual_time::settle();
            assert_eq!(*outcome.borrow(), Some(Ok(())));
        });
    }

    #[test]
    fn a_card_that_no_longer_fits_the_request_is_left_alone() {
        type Change = fn(&mut KanbanCard);
        let changes: [(&str, Change); 4] = [
            ("text", |c| c.title = "T2".into()),
            ("text", |c| c.description = "other".into()),
            ("already", |c| c.column = "done".into()),
            ("another move", |c| {
                c.pending_move = Some(("done".into(), "r".into()))
            }),
        ];
        for (why, change) in changes {
            with_member(|m| {
                let outcome = m.ask(card(), "done");
                let request = m.sent_one();
                change(m.newest.borrow_mut().as_mut().unwrap());
                answer(&m.relay, &request, true, "");
                assert!(sent(&m.relay).is_empty(), "{why}");
                let said = outcome.borrow().clone().unwrap().unwrap_err();
                assert!(said.contains("was asked for, but"), "{said}");
                assert!(said.contains(why), "{said}");
            });
        }
        // Gone from the board.
        with_member(|m| {
            let outcome = m.ask(card(), "done");
            let request = m.sent_one();
            *m.newest.borrow_mut() = None;
            answer(&m.relay, &request, true, "");
            assert!(sent(&m.relay).is_empty());
            assert!(outcome.borrow().clone().unwrap().is_err());
        });
    }

    #[test]
    fn the_newest_version_is_the_boards() {
        let board = NostrEvent {
            id: "b".into(),
            pubkey: "aa".repeat(32),
            created_at: 1,
            kind: 30301,
            tags: vec![
                vec!["d".into(), "board1".into()],
                vec!["col".into(), "todo".into(), "To do".into(), "0".into()],
                vec!["zone".into(), "family".into()],
            ],
            content: String::new(),
            sig: String::new(),
        };
        let board = KanbanBoard::from_event(&board).unwrap();
        let version = |at: u64, zone: &str, d: &str| KanbanCard {
            id: format!("{at}"),
            created_at: at,
            zone: Some(zone.into()),
            d_tag: d.into(),
            ..card()
        };
        let mut all = vec![
            version(2, "family", "card1"),
            version(4, "family", "card1"),
            version(3, "family", "card1"),
            version(8, "other", "card1"),
            version(9, "family", "card2"),
        ];
        assert_eq!(newest_version(&board, &all, &card()).unwrap().id, "4");
        let mut gone = version(5, "family", "card1");
        gone.deleted = true;
        all.push(gone);
        assert_eq!(newest_version(&board, &all, &card()), None);
    }

    #[test]
    fn a_card_that_could_not_be_marked_is_said() {
        asking(|relay, outcome| {
            let first = sent(relay);
            answer(relay, &first[0], true, "");
            let second = sent(relay);
            answer(relay, &second[0], false, "blocked: x");
            virtual_time::settle();
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert!(said.contains("was asked for, but"), "{said}");
        });
    }
}
