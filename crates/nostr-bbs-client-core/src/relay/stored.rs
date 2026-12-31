//! Asking the relay once for what it holds.
//!
//! An answer that did not come in time is not an empty one. [`Stored`] keeps
//! the two apart, so that a page never says "nothing found" when the relay has
//! not said so.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

use futures_util::future::{select, Either};
use nostr_bbs_core::NostrEvent;

use super::{Filter, OneShot, RelayConnection};
use crate::utils::host;

/// What came of a request.
#[derive(Clone, Debug, Default)]
pub struct Stored {
    /// The events that came.
    pub events: Vec<NostrEvent>,
    /// The relay said that these are all. `false`: it refused, or did not say
    /// so in time, and there may be more.
    pub complete: bool,
}

/// After this long a page says that it is still searching, milliseconds.
pub const SLOW_AFTER_MS: i32 = 1_500;

/// How a search that needs the relay stands, as a page shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Wait {
    /// Nothing to say: it has ended, or has only just begun.
    #[default]
    None,
    /// The relay has not answered yet, and it is still waited for.
    Slow,
    /// The relay did not answer in time, or refused.
    Unanswered,
}

impl Wait {
    /// The line for it. "Nothing found" is not to be said beside one.
    pub fn line(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Slow => Some("Still searching. The relay has not answered yet."),
            Self::Unanswered => Some("The relay did not answer, so results may be missing."),
        }
    }

    /// Whether to offer the member to search again. Nothing does so by itself.
    pub fn can_retry(self) -> bool {
        self == Self::Unanswered
    }
}

/// What `task` gives; `slow` is called once if that takes more than
/// [`SLOW_AFTER_MS`].
pub async fn or_say_slow<T>(task: impl Future<Output = T>, slow: impl FnOnce()) -> T {
    let mut task = std::pin::pin!(task);
    match host::within(SLOW_AFTER_MS, task.as_mut()).await {
        Some(value) => value,
        None => {
            slow();
            task.await
        }
    }
}

/// Ends the subscription also when whoever asked no longer waits.
struct Open<'a>(&'a RelayConnection, String);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.unsubscribe(&self.1);
    }
}

/// Ask for the stored events matching `filters`, and wait for all of them, at
/// most `wait_ms`. A `member` waits for the answer to a signed-in session: what
/// the relay says before that leaves out members-only events.
pub async fn stored_events(
    relay: &RelayConnection,
    filters: Vec<Filter>,
    member: bool,
    wait_ms: i32,
) -> Stored {
    let events: Rc<RefCell<Vec<NostrEvent>>> = Rc::default();
    let answer: Rc<OneShot<bool>> = OneShot::new();
    let (sink, answered, refused) = (events.clone(), answer.clone(), answer.clone());
    let id = relay.subscribe_with_receipt_or_closed(
        filters,
        // The relay answers again after the sign-in, with the same events.
        Rc::new(move |event: NostrEvent| {
            let mut events = sink.borrow_mut();
            if !events.iter().any(|e| e.id == event.id) {
                events.push(event);
            }
        }),
        Rc::new(move |signed_in| {
            if signed_in || !member {
                answered.fill(true);
            }
        }),
        Rc::new(move |_| refused.fill(false)),
    );
    let _open = Open(relay, id);
    let complete = host::within(wait_ms, answer.wait()).await.unwrap_or(false);
    Stored {
        events: events.take(),
        complete,
    }
}

/// Runs a task and gives up the one before it: a search for what the member
/// typed since makes the earlier one pointless, and its request to the relay
/// ends with it.
#[derive(Clone, Default)]
pub struct Latest(Rc<RefCell<Option<Rc<OneShot<()>>>>>);

impl Latest {
    /// What `task` gives; `None` when a later one, or [`Self::stop`], ended it.
    pub async fn run<T>(&self, task: impl Future<Output = T>) -> Option<T> {
        self.stop();
        let stopped = OneShot::new();
        *self.0.borrow_mut() = Some(stopped.clone());
        let (task, stopped) = (std::pin::pin!(task), std::pin::pin!(stopped.wait()));
        match select(stopped, task).await {
            Either::Right((value, _)) => Some(value),
            Either::Left(_) => None,
        }
    }

    /// Give up the task that is running, if any.
    pub fn stop(&self) {
        if let Some(earlier) = self.0.borrow_mut().take() {
            earlier.fill(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::host::virtual_time::{advance, settle};
    use serde_json::json;

    fn event() -> NostrEvent {
        let key = nostr_bbs_core::generate_keypair().unwrap();
        let event = nostr_bbs_core::UnsignedEvent {
            pubkey: key.public.to_hex(),
            created_at: 1,
            kind: 42,
            tags: vec![],
            content: "a post".into(),
        };
        let secret = k256::schnorr::SigningKey::from_bytes(key.secret.as_bytes().into()).unwrap();
        nostr_bbs_core::sign_event_deterministic(event, &secret).unwrap()
    }

    type Out = Rc<RefCell<Option<Stored>>>;

    /// What came of the request: the ids of the events, and whether it is all.
    fn ended(out: &Out) -> Option<(Vec<String>, bool)> {
        let ids = |s: &Stored| s.events.iter().map(|e| e.id.clone()).collect();
        out.borrow().as_ref().map(|s| (ids(s), s.complete))
    }

    fn ask(member: bool) -> (RelayConnection, String, Out) {
        let relay = RelayConnection::for_tests();
        let (conn, out) = (relay.clone(), Out::default());
        let done = out.clone();
        host::spawn_local(async move {
            let stored = stored_events(&conn, vec![Filter::default()], member, 15_000).await;
            *done.borrow_mut() = Some(stored);
        });
        settle();
        let id = relay.test_subscriptions()[0].0.clone();
        (relay, id, out)
    }

    #[test]
    fn a_slow_answer_is_waited_for() {
        let (relay, id, out) = ask(true);
        advance(9_000);
        assert!(out.borrow().is_none());
        // What a visitor may read is not a member's answer.
        relay.test_receipt(&id, false);
        settle();
        assert!(out.borrow().is_none());
        let event = event();
        relay.test_deliver(&id, event.clone());
        relay.test_deliver(&id, event.clone());
        relay.test_receipt(&id, true);
        settle();
        assert_eq!(ended(&out), Some((vec![event.id], true)), "once");
        assert!(relay.test_subscriptions().is_empty());
    }

    #[test]
    fn no_answer_and_a_refusal_are_not_an_empty_answer() {
        let (relay, id, out) = ask(true);
        let event = event();
        relay.test_deliver(&id, event.clone());
        advance(15_000);
        assert_eq!(
            ended(&out),
            Some((vec![event.id], false)),
            "what came is kept"
        );
        assert!(relay.test_subscriptions().is_empty());

        let (relay, id, out) = ask(true);
        relay.test_feed(&json!(["CLOSED", id, "error: too many subscriptions"]));
        settle();
        assert_eq!(ended(&out), Some((vec![], false)));
    }

    #[test]
    fn a_slow_search_says_so_once_and_goes_on() {
        for (takes, slow) in [(1_000, 0), (6_000, 1)] {
            let (said, out) = (Rc::new(RefCell::new(0)), Rc::new(RefCell::new(None)));
            let (say, done) = (said.clone(), out.clone());
            host::spawn_local(async move {
                let task = host::within(takes, std::future::pending::<()>());
                let gave = or_say_slow(task, || *say.borrow_mut() += 1).await;
                *done.borrow_mut() = Some(gave);
            });
            advance(1_600);
            assert_eq!((*said.borrow(), out.borrow().is_some()), (slow, slow == 0));
            advance(6_000);
            assert_eq!((*said.borrow(), out.borrow().is_some()), (slow, true));
        }
        assert!(Wait::None.line().is_none() && Wait::Slow.line().is_some());
        assert!(Wait::Unanswered.line().is_some());
        assert!(Wait::Unanswered.can_retry() && !Wait::Slow.can_retry());
    }

    #[test]
    fn a_visitor_takes_the_first_answer() {
        let (relay, id, out) = ask(false);
        relay.test_receipt(&id, false);
        settle();
        assert!(out.borrow().as_ref().unwrap().complete);
    }

    #[test]
    fn a_later_search_ends_the_earlier_one_s_request() {
        let relay = RelayConnection::for_tests();
        let latest = Latest::default();
        let ended: Rc<RefCell<Vec<(u8, bool)>>> = Rc::default();
        for n in [1, 2] {
            let (conn, latest, ended) = (relay.clone(), latest.clone(), ended.clone());
            host::spawn_local(async move {
                let task = stored_events(&conn, vec![Filter::default()], true, 15_000);
                let went = latest.run(task).await.is_some();
                ended.borrow_mut().push((n, went));
            });
            settle();
            assert_eq!(relay.test_subscriptions().len(), 1);
        }
        assert_eq!(*ended.borrow(), [(1, false)]);
        latest.stop();
        settle();
        assert_eq!(*ended.borrow(), [(1, false), (2, false)]);
        assert!(relay.test_subscriptions().is_empty());
    }
}
