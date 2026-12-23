//! Asking for a card to be moved into an approval column, both clients.
//!
//! The request goes first and the card that waits for it second, and only once
//! the relay has stored the request: a card must not wait for one that is not
//! there.

use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::{
    create_card_approval_request_signer, create_card_signer, CardInput, KanbanCard,
};

use crate::relay::RelayConnection;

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

/// Ask for `card` to be moved to `target`, then mark it as waiting.
///
/// # Errors
///
/// What to tell the member: the request could not be signed, or the relay
/// refused it or did not answer, and the card is as it was; or the request is
/// stored and the card could not be marked.
pub async fn ask_to_move(
    relay: &RelayConnection,
    signer: &dyn Signer,
    card: &KanbanCard,
    target: &str,
) -> Result<(), String> {
    let request = create_card_approval_request_signer(signer, card, target, "")
        .await
        .map_err(|e| format!("Approval request failed: {e}"))?;
    relay
        .publish_and_wait(&request)
        .await
        .map_err(|why| format!("The move was not asked for: {why}"))?;
    let unmarked =
        |why: String| format!("The move was asked for, but the card does not show it: {why}");
    let waiting = create_card_signer(signer, &waiting_card(card, target, request.id))
        .await
        .map_err(|e| unmarked(e.to_string()))?;
    relay.publish_and_wait(&waiting).await.map_err(unmarked)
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

    /// Ask on a relay that has no socket, and hand over what comes of it.
    fn asking(test: impl FnOnce(&RelayConnection, &Outcome)) {
        virtual_time::install();
        Owner::new().with(|| {
            let relay = RelayConnection::for_tests();
            relay.test_accept_auth();
            let outcome: Outcome = Rc::default();
            let (conn, out) = (relay.clone(), outcome.clone());
            host::spawn_local(async move {
                let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
                let result = ask_to_move(&conn, &signer, &card(), "done").await;
                *out.borrow_mut() = Some(result);
            });
            test(&relay, &outcome);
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
        for silent in [false, true] {
            asking(|relay, outcome| {
                let first = sent(relay);
                if silent {
                    virtual_time::advance(60_000);
                } else {
                    answer(
                        relay,
                        &first[0],
                        false,
                        "blocked: kanban_request_missing_tag",
                    );
                }
                assert!(sent(relay).is_empty(), "no card waits for it");
                let said = outcome.borrow().clone().unwrap().unwrap_err();
                assert!(said.contains("not asked for"), "{said}");
                let why = if silent {
                    "no answer"
                } else {
                    "kanban_request_missing_tag"
                };
                assert!(said.contains(why), "{said}");
            });
        }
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
