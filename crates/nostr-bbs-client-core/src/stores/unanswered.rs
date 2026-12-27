//! Writes a member asked for that the relay has not settled.
//!
//! A write without an answer may be stored all the same. Trying again then has
//! to replace it, not to add another: [`send_once`] keeps the event in memory
//! until the relay settles it, and sends it again as a newer version under the
//! same `d`, of which the relay stores one. (The relay does not take the very
//! same version twice.) A post has no `d`: [`send_same`] sends the very same
//! event, which the relay stores once. [`Waiting`] says what is being waited for, so that a
//! control can be off meanwhile.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::future::Future;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::{NostrEvent, UnsignedEvent};

use crate::relay::{NotConfirmed, RelayConnection};
use crate::utils::host;

thread_local! {
    /// The events not settled, by what was asked for.
    static KEPT: RefCell<HashMap<String, NostrEvent>> = RefCell::default();
}

/// The key of what is asked for, from its parts (the signer first).
pub fn asked(parts: &[&str]) -> String {
    serde_json::json!(parts).to_string()
}

/// Whether a refusal says that the event is not stored and never will be. Any
/// other may pass, and says nothing of an earlier sending of the same event.
fn is_final(why: &str) -> bool {
    ["blocked:", "invalid:"]
        .iter()
        .any(|prefix| why.trim_start().starts_with(prefix))
}

/// `event` as a newer version of itself: only its time differs.
async fn newer_version(signer: &dyn Signer, event: &NostrEvent) -> Result<NostrEvent, String> {
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: ((host::now_ms() / 1000.0) as u64).max(event.created_at + 1),
        kind: event.kind,
        tags: event.tags.clone(),
        content: event.content.clone(),
    };
    let signed = signer.sign_event(unsigned).await;
    signed.map_err(|e| e.to_string())
}

/// Publish what `key` asks for and wait for the relay's answer: the addressable
/// event `build` makes, or a newer version of the one kept from an earlier
/// attempt. `signer` signs both.
///
/// The event stays kept, also once it is stored, until [`settled`] is called or
/// the relay refuses it for good. The kept event holds the `d`: `build` may choose
/// it at random. Call [`settled`] before anything that names the event by its id
/// is sent, since the relay drops a version that is replaced.
///
/// # Errors
///
/// What `build` says, or why the event is not known to be stored.
pub async fn send_once(
    relay: &RelayConnection,
    signer: &dyn Signer,
    key: &str,
    build: impl Future<Output = Result<NostrEvent, String>>,
) -> Result<NostrEvent, NotConfirmed> {
    let kept = KEPT.with_borrow(|kept| kept.get(key).cloned());
    let repeat = kept.is_some();
    let event = match kept {
        Some(event) => newer_version(signer, &event).await,
        None => build.await,
    }
    .map_err(NotConfirmed::Refused)?;
    KEPT.with_borrow_mut(|kept| kept.insert(key.to_string(), event.clone()));
    let answer =
        relay
            .publish_and_wait(&event)
            .await
            .map_err(|why| match NotConfirmed::from(why) {
                NotConfirmed::Refused(why) if repeat => NotConfirmed::RepeatRefused(why),
                why => why,
            });
    if matches!(&answer, Err(NotConfirmed::Refused(why) | NotConfirmed::RepeatRefused(why)) if is_final(why))
    {
        settled(key);
    }
    answer.map(|()| event)
}

/// Publish the event `build` makes for `key` and wait for the relay's answer.
/// After silence the event is kept, and the next call for `key` sends it again
/// as it is, whatever `build` would make: the relay stores one event of an id.
/// It is kept until the relay accepts it or refuses it for good. Returned are
/// the event sent and what came of it.
///
/// # Errors
///
/// What `build` says. Nothing was sent then.
pub async fn send_same(
    relay: &RelayConnection,
    key: &str,
    build: impl Future<Output = Result<NostrEvent, String>>,
) -> Result<(NostrEvent, Result<(), NotConfirmed>), String> {
    let kept = KEPT.with_borrow(|kept| kept.get(key).cloned());
    let repeat = kept.is_some();
    let event = match kept {
        Some(event) => event,
        None => build.await?,
    };
    let answer = relay.publish_and_wait(&event).await;
    let answer = answer.map_err(|why| match NotConfirmed::from(why) {
        NotConfirmed::Refused(why) if repeat => NotConfirmed::RepeatRefused(why),
        why => why,
    });
    let open = match &answer {
        Err(NotConfirmed::NoAnswer) => true,
        Err(NotConfirmed::RepeatRefused(why)) => !is_final(why),
        _ => false,
    };
    if open {
        KEPT.with_borrow_mut(|kept| kept.insert(key.to_string(), event.clone()));
    } else {
        settled(key);
    }
    Ok((event, answer))
}

/// What `key` asks for is done: the next time is a new request.
pub fn settled(key: &str) {
    KEPT.with_borrow_mut(|kept| kept.remove(key));
}

/// What a page is waiting for. A control reads [`Waiting::on`] and is off
/// meanwhile; its handler goes on only with what [`Waiting::start`] gives.
#[derive(Clone, Copy)]
pub struct Waiting(RwSignal<HashSet<String>>);

impl Default for Waiting {
    fn default() -> Self {
        Self(RwSignal::new(HashSet::new()))
    }
}

impl Waiting {
    /// Start waiting for `key`, until what is returned is dropped. `None` while
    /// it is waited for already.
    pub fn start(self, key: &str) -> Option<WaitingFor> {
        self.0
            .try_update(|keys| keys.insert(key.to_string()))?
            .then(|| WaitingFor(self, key.to_string()))
    }

    /// Whether `key` is waited for. Tracked.
    pub fn on(self, key: &str) -> bool {
        self.0.try_with(|keys| keys.contains(key)).unwrap_or(false)
    }
}

/// Something that is waited for, until it is dropped.
pub struct WaitingFor(Waiting, String);

impl Drop for WaitingFor {
    fn drop(&mut self) {
        // The page may be gone.
        let _ = self.0 .0.try_update(|keys| keys.remove(&self.1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::host::virtual_time;
    use nostr_bbs_core::signer::PrfSigner;
    use std::rc::Rc;

    /// An event with a `d` no other has.
    async fn event(signer: &PrfSigner) -> Result<NostrEvent, String> {
        let d = nostr_bbs_core::generate_keypair().unwrap().public.to_hex();
        let unsigned = UnsignedEvent {
            pubkey: signer.public_key().to_string(),
            created_at: 1,
            kind: 30302,
            tags: vec![vec!["d".into(), d]],
            content: "text".into(),
        };
        let signed = signer.sign_event(unsigned).await;
        signed.map_err(|e| e.to_string())
    }

    /// Send for `key`; the `d` sent, and what comes of it once `answer` is given.
    fn send(relay: &RelayConnection, key: &str, answer: Option<(bool, &str)>) -> (String, bool) {
        let done: Rc<RefCell<Option<bool>>> = Rc::default();
        let (conn, out, key) = (relay.clone(), done.clone(), key.to_string());
        host::spawn_local(async move {
            let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
            let sent = send_once(&conn, &signer, &key, event(&signer)).await;
            *out.borrow_mut() = Some(sent.is_ok());
        });
        virtual_time::settle();
        let frames = relay.test_sent();
        relay.test_clear_sent();
        assert_eq!(frames.len(), 1, "{frames:?}");
        let frame: serde_json::Value = serde_json::from_str(&frames[0]).unwrap();
        let id = frame[1]["id"].as_str().unwrap().to_string();
        let d = frame[1]["tags"][0][1].as_str().unwrap().to_string();
        match answer {
            Some((ok, why)) => relay.test_feed(&serde_json::json!(["OK", id, ok, why])),
            None => virtual_time::advance(60_000),
        }
        virtual_time::settle();
        let ok = done.borrow().expect("it ends");
        (d, ok)
    }

    #[test]
    fn an_event_is_sent_again_under_its_own_d_until_it_is_settled() {
        virtual_time::install();
        Owner::new().with(|| {
            let relay = RelayConnection::for_tests();
            relay.test_accept_auth();
            let (first, ok) = send(&relay, "a", None);
            assert!(!ok);
            for why in ["error: try later", "rate-limited: slow down", ""] {
                assert_eq!(
                    send(&relay, "a", Some((false, why))),
                    (first.clone(), false)
                );
            }
            assert_ne!(send(&relay, "b", None).0, first, "asks for something else");
            assert_eq!(send(&relay, "a", Some((true, ""))), (first.clone(), true));
            assert_eq!(send(&relay, "a", None).0, first, "until it is settled");
            settled("a");
            let (second, _) = send(&relay, "a", None);
            assert_ne!(second, first);
            for why in ["blocked: x", "invalid: x"] {
                let (refused, _) = send(&relay, "a", Some((false, why)));
                assert_ne!(send(&relay, "a", None).0, refused, "{why}");
            }
        });
    }

    /// Send a post for `key`; its id, and what comes of it with `answer`.
    fn post(
        relay: &RelayConnection,
        key: &str,
        answer: Option<(bool, &str)>,
    ) -> (String, Result<(), NotConfirmed>) {
        let done = Rc::new(RefCell::new(None));
        let (conn, out, key) = (relay.clone(), done.clone(), key.to_string());
        host::spawn_local(async move {
            let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
            *out.borrow_mut() = Some(send_same(&conn, &key, event(&signer)).await);
        });
        virtual_time::settle();
        let frames = relay.test_sent();
        relay.test_clear_sent();
        assert_eq!(frames.len(), 1, "{frames:?}");
        let frame: serde_json::Value = serde_json::from_str(&frames[0]).unwrap();
        let id = frame[1]["id"].as_str().unwrap().to_string();
        match answer {
            Some((ok, why)) => relay.test_feed(&serde_json::json!(["OK", id, ok, why])),
            None => virtual_time::advance(60_000),
        }
        virtual_time::settle();
        let (event, answer) = done.borrow_mut().take().expect("it ends").unwrap();
        assert_eq!(event.id, id);
        (id, answer)
    }

    #[test]
    fn a_post_without_an_answer_is_sent_again_as_the_same_event() {
        virtual_time::install();
        Owner::new().with(|| {
            let relay = RelayConnection::for_tests();
            relay.test_accept_auth();
            let (first, answer) = post(&relay, "p", None);
            assert_eq!(answer, Err(NotConfirmed::NoAnswer));
            assert_ne!(post(&relay, "q", None).0, first, "another post");
            let (again, answer) = post(&relay, "p", Some((false, "rate-limited: wait")));
            assert_eq!(again, first);
            let why = NotConfirmed::RepeatRefused("rate-limited: wait".into());
            assert_eq!(answer, Err(why), "the first may be stored");
            assert_eq!(post(&relay, "p", None).0, first);
            assert_eq!(post(&relay, "p", Some((true, ""))), (first.clone(), Ok(())));
            let (second, _) = post(&relay, "p", Some((false, "rate-limited: wait")));
            assert_ne!(second, first, "accepted: the same words are a new post");
            let (third, _) = post(&relay, "p", None);
            assert_ne!(third, second, "refused at once: not stored");
            assert_eq!(post(&relay, "p", Some((false, "blocked: x"))).0, third);
            assert_ne!(post(&relay, "p", Some((true, ""))).0, third);
        });
    }

    /// The relay takes a version once, and the newest of one `d`.
    #[test]
    fn what_is_sent_again_is_a_newer_version_of_the_same() {
        let done: Rc<RefCell<bool>> = Rc::default();
        let out = done.clone();
        host::spawn_local(async move {
            let signer = PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
            let first = event(&signer).await.unwrap();
            let second = newer_version(&signer, &first).await.unwrap();
            assert!(second.created_at > first.created_at);
            let third = newer_version(&signer, &second).await.unwrap();
            assert!(
                third.created_at > second.created_at,
                "in the same second too"
            );
            assert_eq!(
                (third.kind, third.tags, third.content),
                (first.kind, first.tags, first.content)
            );
            *out.borrow_mut() = true;
        });
        virtual_time::settle();
        assert!(*done.borrow());
    }

    #[test]
    fn a_thing_is_waited_for_once_at_a_time() {
        Owner::new().with(|| {
            let waiting = Waiting::default();
            let first = waiting.start("a").unwrap();
            assert!(waiting.on("a") && !waiting.on("b"));
            assert!(waiting.start("a").is_none());
            assert!(waiting.on("a"), "the second press ends nothing");
            assert!(waiting.start("b").is_some());
            drop(first);
            assert!(!waiting.on("a"));
            assert!(waiting.start("a").is_some());
        });
    }

    #[test]
    fn silence_is_never_called_a_failure() {
        let said = NotConfirmed::NoAnswer.message("Card failed");
        assert_eq!(said, crate::relay::NO_ANSWER);
        assert!(!said.contains("failed"));
        let said = NotConfirmed::Refused("blocked: x".into()).message("Card failed");
        assert_eq!(said, "Card failed: blocked: x");
    }
}
