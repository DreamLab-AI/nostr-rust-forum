//! The grant sync with a signing extension, as a page runs it: the test plays
//! the relay and the extension.

use std::cell::Cell;

use nostr_bbs_core::gift_wrap::gift_wrap_with_signer;
use nostr_bbs_core::keys::generate_keypair;
use nostr_bbs_core::signer::PrfSigner;

use super::*;
use crate::counting_signer::Counting;
use crate::utils::check_whitelist::test_relay::{admin, asked, says};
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

/// A grant of `zone` at epoch 1 to `to`, sealed by `from`.
fn grant(from: &PrfSigner, to: &str, zone: &str) -> NostrEvent {
    let key = nostr_bbs_core::generate_keypair().unwrap();
    let key = ZoneKey {
        zone: zone.into(),
        epoch: 1,
        secret: hex::encode(key.secret.as_bytes()),
        pubkey: key.public.to_hex(),
        granted_by: from.public_key().into(),
        received_at: 1,
        group: None,
        pending_delivery: false,
    };
    let now = (host::now_ms() / 1000.0) as u64;
    futures::executor::block_on(super::super::build_grant_wrap(from, to, &key, now)).unwrap()
}

impl Sync {
    fn holds(&self, zone: &str) -> bool {
        let id = |k: &ZoneKey| k.zone == zone;
        self.store.keys.with_untracked(|m| m.values().any(id))
    }
}

#[test]
fn a_grant_is_looked_at_again_when_the_admin_question_is_answered() {
    page(|| {
        let s = sync(true, &[]);
        let admin_key = PrfSigner::new(generate_keypair().unwrap());
        for why in [Unheard::Refused, Unheard::Failed] {
            let zone = format!("{why:?}");
            let more = format!("{why:?}-more");
            says(admin(false, Some(why)));
            s.store.admin_cache.set_value(HashMap::new());
            s.deliver(&grant(&admin_key, &s.me, &zone));
            s.deliver(&grant(&admin_key, &s.me, &more));
            clock::advance(4_999);
            let (who, _) = asked();
            assert_eq!(who, [admin_key.public_key()], "one question for both");
            assert!(!s.holds(&zone) && !s.holds(&more));
            says(admin(true, None));
            clock::advance(1);
            assert!(s.holds(&zone) && s.holds(&more), "without a reconnect");
            assert_eq!(asked().0.len(), 1);
            clock::advance(7_200_000);
            assert_eq!(asked().0.len(), 0);
        }
    });
}

#[test]
fn a_late_no_settles_the_grant_without_its_key() {
    page(|| {
        let s = sync(true, &[]);
        says(Err("away".into()));
        let ev = grant(&PrfSigner::new(generate_keypair().unwrap()), &s.me, "z");
        s.deliver(&ev);
        let processed = || s.store.processed.with_value(|p| p.contains(&ev.id));
        clock::advance(60_000);
        assert!(!processed());
        says(admin(false, None));
        clock::advance(120_000);
        assert!(processed() && !s.holds("z"));
    });
}

#[test]
fn nobody_is_asked_about_once_the_sync_has_ended() {
    for switch in [true, false] {
        page(|| {
            let s = sync(true, &[]);
            says(Err("away".into()));
            let from = PrfSigner::new(generate_keypair().unwrap());
            s.deliver(&grant(&from, &s.me, "z"));
            asked();
            match switch {
                true => s.store.switch_owner(None),
                false => s.store.end_for_sign_out(&[]),
            }
            says(admin(true, None));
            clock::advance(60_000);
            assert!(asked().0.is_empty() && !s.holds("z"));
        });
    }
}
