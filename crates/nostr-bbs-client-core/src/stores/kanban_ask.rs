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
        pending_move: Some((target.to_string(), request)),
        ..card.to_input()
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
        return Some(match &now.pending_move {
            Some((to, _)) if to == target => "it waits for another request for the same move",
            _ => "another move of it was asked for or settled meanwhile",
        });
    }
    None
}

/// Ask for `card` to be moved to `target`, then mark it as waiting.
///
/// The mark goes on the card as `newest` gives it once the request is stored, so
/// an edit made meanwhile stays.
///
/// Asking again for the same move of the same text replaces a request only while
/// no card can name it, that is until the relay has stored it and a card is about
/// to be signed. From then on asking again makes a request of its own: the relay
/// drops a request that is replaced, and a card that named it would wait for one
/// that is not there. The relay may have stored a card whose answer was lost, was
/// late or was a refusal, so no answer makes the request replaceable again. The
/// cost is a spare open request, which moves nothing.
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
    // Before the card is signed: see above.
    settled(&key);
    if let Some(why) = changed_since(card, &now, target) {
        return Err(unmarked(why));
    }
    let waiting = create_card_signer(signer, &waiting_card(&now, target, request.id))
        .await
        .map_err(|e| unmarked(&e.to_string()))?;
    relay
        .publish_and_wait(&waiting)
        .await
        .map_err(|why| match NotConfirmed::from(why) {
            NotConfirmed::Refused(why) | NotConfirmed::RepeatRefused(why) => unmarked(&why),
            NotConfirmed::NoAnswer => "The move was asked for. The relay has not answered yet \
                                       whether the card shows it: check the board."
                .into(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::host::{self, virtual_time};
    use leptos::prelude::Owner;
    use nostr_bbs_core::signer::{PrfSigner, SignerError};
    use nostr_bbs_core::{NostrEvent, UnsignedEvent};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Unknown, there twice, and with extra values.
    fn foreign_tags() -> Vec<Vec<String>> {
        let tags: [&[&str]; 4] = [
            &["colour", "red"],
            &["l", "urgent"],
            &["l", "urgent"],
            &["estimate", "3", "days"],
        ];
        tags.iter()
            .map(|t| t.iter().map(|v| v.to_string()).collect())
            .collect()
    }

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
            tags: foreign_tags(),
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
        signer: Rc<dyn Signer>,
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
            // Otherwise the card as it was, with the tags no field speaks for.
            assert!(waiting.tags.ends_with(&foreign_tags()), "{waiting:?}");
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
            assert_eq!(said, crate::relay::NO_ANSWER);
            assert!(!said.contains("not asked for"), "{said}");
        });
    }

    #[test]
    fn asking_again_replaces_the_request_until_a_card_may_name_it() {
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
            let marked = m.sent_one();
            let waits_for = KanbanCard::from_event(&marked).unwrap().pending_move;
            assert_eq!(waits_for, Some(("done".into(), again.id)));
        });
    }

    fn d(e: &NostrEvent) -> String {
        e.tags.iter().find(|t| t[0] == "d").unwrap()[1].clone()
    }

    /// The request the card in `event` waits for.
    fn waits_for(event: &NostrEvent) -> String {
        let card = KanbanCard::from_event(event).unwrap();
        card.pending_move.unwrap().1
    }

    /// Whether a relay that stored `requests` in turn still has the one `card`
    /// waits for: it keeps the newest of each `d`.
    fn is_held(requests: &[&NostrEvent], card: &NostrEvent) -> bool {
        let named = waits_for(card);
        let at = requests.iter().position(|r| r.id == named);
        at.is_some_and(|at| requests[at + 1..].iter().all(|r| d(r) != d(requests[at])))
    }

    /// The card may be stored, and name the request, whatever was heard of it.
    #[test]
    fn a_request_a_card_may_name_is_never_replaced() {
        for heard in [
            None,
            Some((false, "rate-limited: slow down")),
            Some((false, "blocked: x")),
            Some((true, "")),
        ] {
            with_member(|m| {
                m.ask(card(), "done");
                let first = m.sent_one();
                answer(&m.relay, &first, true, "");
                let marked = m.sent_one();
                // The buttons are off, but another page of this app may ask.
                m.ask(card(), "done");
                let meanwhile = m.sent_one();
                assert_ne!(d(&meanwhile), d(&first), "before the answer");
                answer(&m.relay, &meanwhile, false, "blocked: x");
                match heard {
                    Some((ok, why)) => answer(&m.relay, &marked, ok, why),
                    None => virtual_time::advance(60_000),
                }
                virtual_time::settle();
                m.ask(card(), "done");
                let second = m.sent_one();
                assert_ne!(d(&second), d(&first), "{heard:?}");
                assert!(is_held(&[&first, &meanwhile, &second], &marked));
            });
        }
    }

    /// The answer to the card was lost. The stored card, which names the first
    /// request, is received while the second waits for its answer.
    #[test]
    fn a_marked_card_that_arrives_while_asking_again_keeps_its_request() {
        with_member(|m| {
            let outcome = m.ask(card(), "done");
            let first = m.sent_one();
            answer(&m.relay, &first, true, "");
            let marked = m.sent_one();
            virtual_time::advance(60_000);
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert!(said.contains("has not answered yet"), "{said}");

            let outcome = m.ask(card(), "done");
            let second = m.sent_one();
            *m.newest.borrow_mut() = KanbanCard::from_event(&marked);
            answer(&m.relay, &second, true, "");
            assert!(sent(&m.relay).is_empty(), "the card waits already");
            let said = outcome.borrow().clone().unwrap().unwrap_err();
            assert!(said.contains("another request for the same move"), "{said}");
            assert!(is_held(&[&first, &second], &marked));
        });
    }

    /// The same, but the stored card is received first, and marking it anew is
    /// refused: it still names the first request.
    #[test]
    fn a_card_that_cannot_be_marked_anew_keeps_its_request() {
        with_member(|m| {
            m.ask(card(), "done");
            let first = m.sent_one();
            answer(&m.relay, &first, true, "");
            let marked = m.sent_one();
            virtual_time::advance(60_000);

            let shown = KanbanCard::from_event(&marked).unwrap();
            *m.newest.borrow_mut() = Some(shown.clone());
            m.ask(shown.clone(), "done");
            let second = m.sent_one();
            answer(&m.relay, &second, true, "");
            let again = m.sent_one();
            answer(&m.relay, &again, false, "rate-limited: slow down");
            virtual_time::settle();
            assert!(is_held(&[&first, &second], &marked), "the card as stored");
            assert!(is_held(&[&first, &second], &again), "or if it was stored");

            let outcome = m.ask(shown, "done");
            let third = m.sent_one();
            answer(&m.relay, &third, true, "");
            let last = m.sent_one();
            answer(&m.relay, &last, true, "");
            virtual_time::settle();
            assert_eq!(*outcome.borrow(), Some(Ok(())));
            let requests = [&first, &second, &third];
            for stored in [&marked, &again, &last] {
                assert!(is_held(&requests, stored));
            }
        });
    }

    /// Signs requests, but no card.
    struct NoCards(PrfSigner);

    #[async_trait::async_trait(?Send)]
    impl Signer for NoCards {
        fn public_key(&self) -> &str {
            self.0.public_key()
        }
        async fn sign_event(&self, event: UnsignedEvent) -> Result<NostrEvent, SignerError> {
            if event.kind == 30302 {
                return Err(SignerError::SigningFailed("not now".into()));
            }
            self.0.sign_event(event).await
        }
        async fn nip44_encrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!()
        }
        async fn nip44_decrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!()
        }
        async fn nip04_encrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!()
        }
        async fn nip04_decrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!()
        }
    }

    /// An extension may take its time over the card, and sign it after the member
    /// has asked again: the request is let go before the card is signed.
    #[test]
    fn a_request_is_not_replaced_once_a_card_for_it_is_to_be_signed() {
        with_member(|m| {
            let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
            let member = Member {
                relay: m.relay.clone(),
                signer: Rc::new(NoCards(signer)),
                newest: m.newest.clone(),
            };
            let ask = || {
                let outcome = member.ask(card(), "done");
                let request = member.sent_one();
                answer(&member.relay, &request, true, "");
                assert!(sent(&member.relay).is_empty(), "no card is signed");
                let said = outcome.borrow().clone().unwrap().unwrap_err();
                assert!(said.contains("not now"), "{said}");
                request
            };
            assert_ne!(d(&ask()), d(&ask()));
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
        let changes: [(&str, Change); 5] = [
            ("text", |c| c.title = "T2".into()),
            ("text", |c| c.description = "other".into()),
            ("already", |c| c.column = "done".into()),
            ("another move", |c| {
                c.pending_move = Some(("other".into(), "r".into()))
            }),
            ("another request for the same move", |c| {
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
