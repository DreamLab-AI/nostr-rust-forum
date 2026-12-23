//! The grant sync with a signing extension, as a page runs it: the test plays
//! the relay and the extension.

use std::cell::Cell;

use nostr_bbs_core::gift_wrap::gift_wrap_with_signer;
use nostr_bbs_core::keys::generate_keypair;
use nostr_bbs_core::signer::PrfSigner;

use super::*;
use crate::counting_signer::Counting;
use crate::utils::host::virtual_time as clock;

struct Sync {
    store: ZoneKeyStore,
    relay: RelayConnection,
    me: String,
    asked: Rc<Cell<[usize; 3]>>,
}

/// A page signed in; `held`: the page holds the key. `noted` as
/// [`ZoneKeyStore::noted`].
fn sync(held: bool, noted: &[&str]) -> Sync {
    let asked = Rc::<Cell<[usize; 3]>>::default();
    let signer = Counting {
        key: PrfSigner::new(generate_keypair().unwrap()),
        held,
        asked: asked.clone(),
    };
    let me = signer.public_key().to_string();
    let (store, relay) = (ZoneKeyStore::for_tests(), RelayConnection::for_tests());
    store.switch_owner(Owner::parse(&me));
    clock::settle();
    store
        .noted
        .set_value(noted.iter().map(|id| id.to_string()).collect());
    store.start_grant_sync(&relay, Rc::new(signer), me.clone());
    clock::settle();
    Sync {
        store,
        relay,
        me,
        asked,
    }
}

/// A private message to `to`.
fn wrap(to: &str) -> NostrEvent {
    let from = PrfSigner::new(generate_keypair().unwrap());
    futures::executor::block_on(gift_wrap_with_signer(&from, to, "hello")).unwrap()
}

impl Sync {
    fn deliver(&self, ev: &NostrEvent) {
        let (sub, _) = self.relay.test_subscriptions().remove(0);
        self.relay.test_deliver(&sub, ev.clone());
        clock::settle();
    }

    fn floor(&self) -> Option<u64> {
        self.store
            .grant_backlog
            .with_untracked(|b| b.as_ref().and_then(|(_, b)| b.marker_floor()))
    }

    fn check_keys(&self) {
        opening::check_keys();
        clock::settle();
    }
}

fn page(test: impl FnOnce()) {
    leptos::prelude::Owner::new().with(test);
}

#[test]
fn a_message_that_waits_is_read_again_next_time_and_one_dealt_with_is_not_held() {
    page(|| {
        let s = sync(false, &[]);
        let ev = wrap(&s.me);
        s.deliver(&ev);
        assert!(opening::keys_wait());
        assert_eq!(s.floor(), Some(ev.created_at), "read again from here");
        assert_eq!(s.asked.get(), [0; 3]);
        s.check_keys();
        assert_eq!(s.asked.get(), [2, 0, 0]);
        assert!(s.store.processed.with_value(|p| p.contains(&ev.id)));
        assert_eq!(s.floor(), None);

        // Dealt with in an earlier session: it does not wait again.
        let old = wrap(&s.me);
        s.store.processed.update_value(|p| {
            p.insert(old.id.clone());
        });
        s.deliver(&old);
        assert!(!opening::keys_wait());
        assert_eq!(s.asked.get(), [2, 0, 0]);
    });
}

#[test]
fn our_own_copy_of_a_message_sent_here_is_not_held() {
    page(|| {
        let s = sync(false, &[]);
        let ev = wrap(&s.me);
        opening::note_sent(&s.me, &ev.id);
        s.deliver(&ev);
        assert!(!opening::keys_wait());
    });
}

#[test]
fn what_an_extension_opened_is_saved_at_once() {
    page(|| {
        for held in [true, false] {
            let s = sync(held, &[]);
            let ev = wrap(&s.me);
            s.deliver(&ev);
            if !held {
                s.check_keys();
            }
            assert!(s.store.processed.with_value(|p| p.contains(&ev.id)));
            let later = s.store.processed_flush_pending.get_value();
            assert_eq!(later, held, "a key in the page saves once a second");
        }
    });
}

#[test]
fn a_post_refused_for_a_newer_key_asks_the_relay_for_the_grants_again() {
    page(|| {
        let s = sync(true, &[]);
        let writer = ZoneWriter {
            keys: Some(s.store),
            channels: None,
        };
        let post = wrap(&s.me);
        let before = s.relay.test_subscriptions().len();
        assert_eq!(writer.refused(&post, "rate limited"), None);
        assert_eq!(s.relay.test_subscriptions().len(), before);
        let refusal = "blocked: zone key epoch superseded";
        assert!(writer.refused(&post, refusal).is_some());
        let subs = s.relay.test_subscriptions();
        assert_eq!(subs.len(), before + 1);
        assert!(serde_json::to_string(&subs[before].1)
            .unwrap()
            .contains(&s.me));
    });
}

#[test]
fn a_noted_grant_is_asked_for_by_id_until_it_is_dealt_with() {
    page(|| {
        let s = sync(false, &["noted"]);
        let subs = s.relay.test_subscriptions();
        let asked = |id: &str| subs.iter().any(|(_, f)| f[0]["ids"][0] == id);
        assert!(asked("noted"), "{subs:?}");
        let ev = wrap(&s.me);
        s.store.noted.update_value(|n| {
            n.insert(ev.id.clone());
        });
        s.deliver(&ev);
        let noted = || s.store.noted.with_value(|n| n.contains(&ev.id));
        assert!(noted(), "it waits for the member");
        s.check_keys();
        assert!(!noted());
        assert!(s.store.noted.with_value(|n| n.contains("noted")));
    });
}

#[test]
fn a_grant_to_the_inbox_key_does_not_wait_for_the_member() {
    page(|| {
        let s = sync(false, &[]);
        let sk = "11".repeat(32);
        let inbox = super::super::inbox_key::inbox_signer(&sk).unwrap();
        s.store.inbox_sk.set_value(Some(sk));
        let ev = wrap(inbox.public_key());
        s.deliver(&ev);
        assert!(!opening::keys_wait());
        assert!(s.store.processed.with_value(|p| p.contains(&ev.id)));
        assert_eq!(s.asked.get(), [0; 3]);
    });
}
