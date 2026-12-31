//! The table as a page runs it: the test plays the relay, the house and the
//! member's signer, and moves the clock.

use std::cell::Cell;

use nostr_bbs_core::gift_wrap::gift_wrap_rumor_with_signer;
use nostr_bbs_core::keys::generate_keypair;
use nostr_bbs_core::signer::PrfSigner;
use nostr_bbs_core::UnsignedEvent;

use super::*;
use crate::counting_signer::Counting;
use crate::dm::opening;
use crate::utils::host::virtual_time as clock;

struct Table {
    store: LiveStore,
    relay: RelayConnection,
    house: PrfSigner,
    /// Requests to decrypt, encrypt and sign.
    asked: Rc<Cell<[usize; 3]>>,
}

/// A table just opened, the stored messages read. `held`: the page holds the member's key.
fn table(held: bool) -> Table {
    let house = PrfSigner::new(generate_keypair().unwrap());
    let asked = Rc::<Cell<[usize; 3]>>::default();
    let signer = Counting {
        key: PrfSigner::new(generate_keypair().unwrap()),
        held,
        asked: asked.clone(),
    };
    let me = signer.public_key().to_string();
    let relay = RelayConnection::for_tests();
    let auth = AuthStore::signed_in_for_tests(!held);
    let store = LiveStore::new(
        relay.clone(),
        Rc::new(signer),
        auth,
        None,
        &me,
        house.public_key(),
    );
    store.start();
    clock::settle();
    let t = Table {
        store,
        relay,
        house,
        asked,
    };
    t.relay.test_receipt(&t.sub(), true);
    t
}

impl Table {
    fn sub(&self) -> String {
        self.store.sub.get_value().expect("open")
    }

    /// The house sends `msg`, written `ago` seconds ago.
    fn house_says(&self, msg: serde_json::Value, ago: u64) {
        let me = self.store.me();
        let rumor = UnsignedEvent {
            pubkey: self.house.public_key().to_string(),
            created_at: LiveStore::now() - ago,
            kind: RUMOR_KIND,
            tags: vec![vec!["p".into(), me.clone()]],
            content: msg.to_string(),
        };
        let wrap = gift_wrap_rumor_with_signer(&self.house, &me, &rumor);
        let wrap = futures::executor::block_on(wrap).expect("wrapped");
        self.relay.test_deliver(&self.sub(), wrap);
        clock::settle();
    }

    fn offer(&self, commit: &str, ago: u64) {
        let offer = serde_json::json!({
            "t": "offer", "v": VERSION, "citizen": self.house.public_key(), "script": "5120",
            "name": "Dealer", "profile": "tag", "assets": [], "tables": [], "commit": commit,
            "owed": [], "owing": [], "daily_cap_left": 0, "present": [],
        });
        self.house_says(offer, ago);
    }

    fn commit(&self) -> Option<String> {
        self.store.offer.get_untracked().map(|o| o.commit)
    }

    fn awaited(&self) -> AwaitedOffer {
        untrack(|| self.store.awaited_offer())
    }

    fn open_them(&self) {
        futures::executor::block_on(opening::open_for_tests());
        clock::settle();
    }
}

#[test]
fn an_extension_is_asked_for_nothing_until_the_member_asks_the_house() {
    Owner::new().with(|| {
        let t = table(false);
        clock::advance(120_000);
        assert_eq!(t.asked.get(), [0, 0, 0], "opening the table asks nothing");
        assert_eq!(t.awaited(), AwaitedOffer::NotAsked);
        assert_eq!(t.awaited().button(), Some("Ask the house"));
        t.store.ask_house();
        clock::settle();
        assert_eq!(t.asked.get(), [0, 1, 1]);
        assert_eq!(t.awaited(), AwaitedOffer::Reaching);
        assert_eq!(t.awaited().button(), None);
        clock::advance(120_000);
        assert_eq!(t.asked.get(), [0, 1, 1], "the member asks again");
        assert_eq!(t.awaited(), AwaitedOffer::Silent);
        assert_eq!(t.awaited().button(), Some("Ask the house again"));
        t.store.ask_house();
        clock::advance(120_000);
        assert_eq!(t.asked.get(), [0, 2, 2]);
    });
}

#[test]
fn a_key_held_by_the_page_asks_the_house_until_it_answers() {
    Owner::new().with(|| {
        let t = table(true);
        clock::advance(3 * HELLO_RETRY_MS as u64);
        assert_eq!(t.asked.get(), [0, 4, 4]);
        assert_eq!(t.awaited(), AwaitedOffer::Asking);
        assert_eq!(t.awaited().button(), None);
        t.offer("c1", 0);
        clock::advance(60_000);
        assert_eq!((t.asked.get(), t.commit()), ([2, 4, 4], Some("c1".into())));
    });
}

#[test]
fn the_house_s_answer_waits_to_be_opened_and_the_table_says_so() {
    Owner::new().with(|| {
        let t = table(false);
        t.store.ask_house();
        t.offer("c1", 0);
        clock::advance(120_000);
        assert_eq!(t.asked.get(), [0, 1, 1], "nothing opened, no hello");
        assert_eq!((t.commit(), t.awaited()), (None, AwaitedOffer::Unopened));
        t.open_them();
        assert_eq!((t.asked.get(), t.commit()), ([2, 1, 1], Some("c1".into())));
        assert_ne!(t.awaited(), AwaitedOffer::Unopened);
    });
}

#[test]
fn a_message_that_comes_before_the_house_is_asked_is_not_taken_for_its_answer() {
    Owner::new().with(|| {
        let t = table(false);
        t.offer("c1", 0);
        assert_eq!(t.awaited(), AwaitedOffer::NotAsked);
        assert_eq!(t.awaited().button(), Some("Ask the house"));
        t.store.ask_house();
        clock::settle();
        assert_eq!(t.awaited(), AwaitedOffer::Reaching);
        t.offer("c2", 0);
        assert_eq!(t.awaited(), AwaitedOffer::Unopened);
    });
}

#[test]
fn a_message_stored_before_the_table_opened_is_not_taken_for_the_answer() {
    Owner::new().with(|| {
        let t = table(false);
        t.store.ask_house();
        t.store.caught_up.set_value(false);
        t.offer("c1", 0);
        clock::advance(120_000);
        assert_eq!(t.awaited(), AwaitedOffer::Silent);
        // Nor is the answer a visitor gets, before the sign-in.
        t.relay.test_receipt(&t.sub(), false);
        t.offer("c2", 0);
        assert_eq!(t.awaited(), AwaitedOffer::Silent);
        t.relay.test_receipt(&t.sub(), true);
        t.offer("c3", 0);
        assert_eq!(t.awaited(), AwaitedOffer::Unopened);
    });
}

#[test]
fn an_older_offer_never_replaces_a_newer_one() {
    for held in [true, false] {
        for order in [[30, 20, 10], [10, 20, 30], [20, 10, 30]] {
            Owner::new().with(|| {
                let t = table(held);
                for ago in order {
                    t.offer(&format!("{ago} s old"), ago);
                }
                t.open_them();
                assert_eq!(t.commit().as_deref(), Some("10 s old"), "{held} {order:?}");
            });
        }
    }
}

#[test]
fn of_offers_sent_in_one_second_the_last_to_come_counts() {
    for order in ["ab", "ba"] {
        Owner::new().with(|| {
            let t = table(false);
            for commit in order.split("").filter(|c| !c.is_empty()) {
                t.offer(commit, 10);
            }
            t.open_them();
            assert_eq!(t.commit().as_deref(), Some(&order[1..]));
        });
    }
    // However they are opened.
    let mut newest = HashMap::new();
    let mut take = |at, before| is_newest(&mut newest, "offer".into(), (at, before));
    assert!(take(5, 2) && !take(5, 1) && take(5, 3) && !take(4, 9));
}

#[test]
fn a_withdrawn_challenge_stays_withdrawn_in_either_order() {
    let challenged = |c: &str| {
        serde_json::json!({
            "t": "challenged", "commit": c, "from": "ab".repeat(32), "bb": 2, "buyin": 100,
            "expires": LiveStore::now() + 100,
        })
    };
    let declined = serde_json::json!({"t": "declined", "commit": "x", "by": "ab".repeat(32)});
    for newest_first in [false, true] {
        Owner::new().with(|| {
            let t = table(true);
            if newest_first {
                t.house_says(declined.clone(), 10);
                t.house_says(challenged("x"), 20);
            } else {
                t.house_says(challenged("x"), 20);
                assert_eq!(t.store.challenges.get_untracked().len(), 1);
                t.house_says(declined.clone(), 10);
            }
            assert!(t.store.challenges.get_untracked().is_empty());
        });
    }
}

#[test]
fn a_challenge_settled_later_does_not_come_back_when_its_older_messages_are_read() {
    Owner::new().with(|| {
        let t = table(true);
        let waiting = |c: &str| {
            serde_json::json!({
                "t": "waiting", "commit": c, "opponent": "ab".repeat(32),
                "expires": LiveStore::now() + 100,
            })
        };
        let voided = serde_json::json!({
            "t": "voided", "commit": "x", "why": "test", "secret": "", "nonces": [], "seed": "", "log": [],
        });
        t.house_says(voided, 10);
        assert!(t.store.notice.get_untracked().is_some(), "read");
        t.house_says(waiting("x"), 20);
        assert!(t.store.waiting.get_untracked().is_none());
        t.house_says(waiting("z"), 5);
        t.house_says(waiting("y"), 8);
        let shown = t.store.waiting.get_untracked().map(|w| w.commit);
        assert_eq!(shown.as_deref(), Some("z"));
    });
}

#[test]
fn a_group_whose_hand_is_over_does_not_come_back_when_its_older_messages_are_read() {
    Owner::new().with(|| {
        let t = table(true);
        let over = serde_json::json!({
            "t": "done", "commit": "g", "seat": 0, "opponent": "ab".repeat(32), "house": true,
            "view": {
                "seat": 0, "street": "river", "board": [], "phase": "done", "toAct": -1,
                "currentBet": 0, "button": 0, "sb": 1, "bb": 2, "pot": 0, "seats": [],
            },
            "log": [], "secret": "", "nonces": [], "seed": "",
            "record": {
                "type": "Hand", "v": 0, "variant": "holdem-limit",
                "seed": "", "sb": 1, "bb": 2, "ante": 0, "button": 0, "seats": [], "board": [],
                "actions": [], "result": {"showdown": false, "pot": 0, "winners": []},
            },
            "root": "r", "buyin": 100, "settlement": null,
        });
        t.house_says(over, 10);
        assert!(t.store.finished.get_untracked().is_some(), "read");
        let group = serde_json::json!({"t": "group", "table": {
            "commit": "g", "bb": 2, "sb": 1, "buyin": 100,
            "players": [t.store.me(), "ab".repeat(32)], "max": 6,
            "expires": LiveStore::now() + 100,
        }});
        t.house_says(group, 20);
        assert!(t.store.group.get_untracked().is_none());
    });
}

#[test]
fn asking_again_does_not_start_a_second_round_of_hellos() {
    Owner::new().with(|| {
        let t = table(true);
        t.store.ask_house();
        clock::advance(HELLO_RETRY_MS as u64);
        assert_eq!(t.asked.get(), [0, 3, 3], "first, the member's, one repeat");
    });
}

#[test]
fn an_extension_signs_a_goodbye_only_when_someone_waits_for_the_member() {
    Owner::new().with(|| {
        let t = table(false);
        t.store.stop();
        clock::settle();
        assert_eq!(t.asked.get(), [0, 0, 0]);
        let t = table(false);
        t.store.waiting.set(Some(Waiting {
            commit: "c".into(),
            opponent: "o".into(),
            expires: 0,
        }));
        t.store.stop();
        clock::settle();
        assert_eq!(t.asked.get(), [0, 1, 1]);
        let t = table(true);
        t.store.stop();
        clock::settle();
        assert_eq!(t.asked.get(), [0, 2, 2]);
    });
}

#[test]
fn the_group_table_shown_is_the_newest_however_the_messages_are_read() {
    Owner::new().with(|| {
        let t = table(true);
        let seated = |n: usize| {
            let mut players = vec![t.store.me()];
            players.resize(n, "ab".repeat(32));
            serde_json::json!({"t": "group", "table": {
                "commit": "g", "bb": 2, "sb": 1, "buyin": 100, "players": players, "max": 6,
                "expires": LiveStore::now() + 100,
            }})
        };
        let shown = || {
            let group = t.store.group.get_untracked();
            group.map(|g| g.players.len())
        };
        t.house_says(seated(3), 10);
        t.house_says(seated(2), 20);
        assert_eq!(shown(), Some(3));
        // Two in one second: the last one read.
        t.house_says(seated(4), 10);
        assert_eq!(shown(), Some(4));
    });
}
