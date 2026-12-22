//! The relay sign-in as a connection runs it: the test plays the relay and
//! the signer, and moves the clock.

use super::sign_in::ASK_AGAIN_AFTER_MS;
use super::*;
use crate::auth::nip07::WRONG_ACCOUNT;
use crate::utils::host::virtual_time as clock;
use futures::channel::oneshot;

type Answer = Result<NostrEvent, String>;

/// An extension that holds each request until the test answers it.
#[derive(Clone, Default)]
struct Extension {
    open: Rc<RefCell<Vec<oneshot::Sender<Answer>>>>,
}

impl Extension {
    fn attach(c: &RelayConnection) -> Self {
        let ext = Self::default();
        let open = ext.open.clone();
        c.set_auth_signer_async(Rc::new(move |_| {
            let (tx, rx) = oneshot::channel();
            open.borrow_mut().push(tx);
            Box::pin(async move { rx.await.unwrap_or_else(|_| Err("gone".into())) })
        }));
        ext
    }

    /// Requests made so far and not answered.
    fn requests(&self) -> usize {
        self.open.borrow().len()
    }

    /// Answer the oldest request.
    fn answer(&self, how: Answer) {
        let oldest = self.open.borrow_mut().remove(0);
        let _ = oldest.send(how);
        clock::settle();
    }
}

fn signed(id: &str) -> NostrEvent {
    serde_json::from_value(serde_json::json!({
        "id": id, "pubkey": "ab", "created_at": 1, "kind": 22242,
        "tags": [], "content": "", "sig": "cd",
    }))
    .expect("an event")
}

fn challenge(c: &RelayConnection, text: &str) {
    c.test_feed(&serde_json::json!(["AUTH", text]));
    clock::settle();
}

fn relay_says(c: &RelayConnection, id: &str, accepted: bool, why: &str) {
    c.test_feed(&serde_json::json!(["OK", id, accepted, why]));
    clock::settle();
}

fn state(c: &RelayConnection) -> SignIn {
    c.sign_in().get_untracked()
}

fn auths(c: &RelayConnection) -> usize {
    let sent = c.test_sent();
    sent.iter().filter(|f| f.starts_with(r#"["AUTH""#)).count()
}

/// A connection asked for a signature, which the extension has not given.
fn waiting() -> (RelayConnection, Extension) {
    let c = RelayConnection::for_tests();
    let ext = Extension::attach(&c);
    challenge(&c, "c1");
    assert_eq!(state(&c), SignIn::AwaitingSigner);
    (c, ext)
}

/// A connection signed in through the extension.
fn signed_in() -> (RelayConnection, Extension) {
    let (c, ext) = waiting();
    ext.answer(Ok(signed("a1")));
    assert_eq!(state(&c), SignIn::Confirming);
    relay_says(&c, "a1", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
    (c, ext)
}

/// A kind of session, by name, and how it sets the connection's signer.
type Session = (&'static str, fn(&RelayConnection));

/// Each kind of session: an extension answers later; a pasted key and a
/// passkey both sign inside the page, through the same call.
fn sessions() -> [Session; 2] {
    [
        ("extension", |c| {
            Extension::attach(c);
        }),
        ("pasted key or passkey", |c| {
            c.set_auth_signer(Rc::new(|_| Ok(signed("k1"))));
        }),
    ]
}

#[test]
fn signing_in_starts_without_an_earlier_socket_s_failure() {
    for (session, attach) in sessions() {
        // A session whose sign-in failed on the socket before.
        let c = RelayConnection::for_tests();
        c.set_auth_signer(Rc::new(|_| Err("No signing key available".into())));
        challenge(&c, "old");
        assert_eq!(state(&c), SignIn::SignerFailed);
        attach(&c);
        c.connect();
        assert_eq!(state(&c), SignIn::Idle, "{session}: nothing asked yet");
    }
}

#[test]
fn a_visitor_s_socket_records_no_failure() {
    for (session, attach) in sessions() {
        let c = RelayConnection::for_tests();
        challenge(&c, "anonymous");
        assert_eq!(state(&c), SignIn::NoSigner);
        assert_eq!(state(&c).notice(true), None);
        assert_eq!(state(&c).notice(false), None);
        attach(&c);
        c.connect();
        assert_eq!(state(&c), SignIn::Idle, "{session}");
    }
}

#[test]
fn a_key_held_by_the_page_signs_in_unprompted() {
    let c = RelayConnection::for_tests();
    c.set_auth_signer(Rc::new(|_| Ok(signed("k1"))));
    challenge(&c, "c1");
    assert_eq!(state(&c), SignIn::Confirming);
    assert_eq!(auths(&c), 1);
    relay_says(&c, "k1", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
}

#[test]
fn the_signer_of_an_earlier_session_is_not_asked() {
    // Signed in with a pasted key, out, then in with an extension, in one
    // page: the key's signer has nothing to sign with any more.
    let c = RelayConnection::for_tests();
    c.set_auth_signer(Rc::new(|_| Err("No signing key available".into())));
    let ext = Extension::attach(&c);
    challenge(&c, "c1");
    assert_eq!((state(&c), ext.requests()), (SignIn::AwaitingSigner, 1));
    c.clear_auth_signer();
    challenge(&c, "c2");
    assert_eq!((state(&c), ext.requests()), (SignIn::NoSigner, 1));
}

#[test]
fn asking_again_after_a_refusal_asks_the_signer_and_can_sign_in() {
    let (c, ext) = waiting();
    ext.answer(Err("User rejected".into()));
    assert_eq!(state(&c), SignIn::SignerFailed);
    c.retry_sign_in();
    clock::settle();
    assert_eq!((state(&c), ext.requests()), (SignIn::AwaitingSigner, 1));
    assert_eq!(c.test_connects(), 0, "on the same socket");
    ext.answer(Ok(signed("a2")));
    relay_says(&c, "a2", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
}

#[test]
fn asking_again_does_not_stack_requests_in_the_extension() {
    let (c, ext) = waiting();
    for _ in 0..4 {
        clock::advance(4_000);
        c.retry_sign_in();
        clock::settle();
    }
    assert_eq!(ext.requests(), 1);
    clock::advance(ASK_AGAIN_AFTER_MS as u64);
    c.retry_sign_in();
    c.retry_sign_in();
    clock::settle();
    assert_eq!(ext.requests(), 2, "one more, once the first may be lost");
    ext.answer(Ok(signed("a1")));
    assert_eq!(auths(&c), 1, "the first still counts");
}

#[test]
fn an_extension_on_another_account_is_named_and_nothing_is_sent() {
    let (c, ext) = waiting();
    clock::take_console();
    ext.answer(Err(WRONG_ACCOUNT.into()));
    assert_eq!(state(&c), SignIn::WrongAccount);
    assert_eq!(auths(&c), 0);
    let console = clock::take_console().join("\n");
    assert!(console.contains(WRONG_ACCOUNT), "{console}");
}

#[test]
fn a_relay_that_refuses_and_one_that_is_silent_are_told_apart() {
    let (c, ext) = waiting();
    ext.answer(Ok(signed("a1")));
    relay_says(&c, "a1", false, "auth-required: challenge mismatch");
    assert_eq!(state(&c), SignIn::RelayRefused);

    let (c, ext) = waiting();
    ext.answer(Ok(signed("a1")));
    clock::advance(AUTH_ANSWER_TIMEOUT_MS as u64);
    assert_eq!(state(&c), SignIn::RelaySilent);
    c.retry_sign_in();
    assert_eq!(c.test_connects(), 1, "a new socket brings a new challenge");
    assert_eq!(state(&c), SignIn::Idle);
}

#[test]
fn a_signature_never_given_releases_held_posts() {
    let (c, _ext) = waiting();
    clock::advance(AUTH_SIGN_TIMEOUT_MS as u64 - 1);
    assert!(!c.inner.borrow().auth_refused);
    clock::advance(1);
    assert!(c.inner.borrow().auth_refused);
    assert_eq!(state(&c), SignIn::AwaitingSigner, "a late answer counts");
}

#[test]
fn a_relay_that_never_asks_for_a_sign_in_releases_held_posts() {
    let c = RelayConnection::for_tests();
    clock::settle();
    c.test_socket_opened();
    clock::advance(AUTH_SIGN_TIMEOUT_MS as u64 - 1);
    assert!(!c.inner.borrow().auth_refused);
    clock::advance(1);
    assert!(c.inner.borrow().auth_refused);
    assert_eq!(state(&c), SignIn::Idle, "nothing to tell the member");
}

#[test]
fn a_new_socket_starts_the_sign_in_afresh() {
    let (c, ext) = waiting();
    c.test_socket_closed();
    assert_eq!(state(&c), SignIn::Idle);
    c.test_socket_opened();
    challenge(&c, "c2");
    ext.answer(Ok(signed("late")));
    assert_eq!(auths(&c), 0, "it signed the old challenge");
    ext.answer(Ok(signed("a2")));
    assert_eq!(auths(&c), 1);

    // An open seen without the close: the same.
    let (c, ext) = waiting();
    c.test_socket_opened();
    assert_eq!(state(&c), SignIn::Idle);
    ext.answer(Ok(signed("late")));
    assert_eq!(auths(&c), 0);

    let (c, ext) = waiting();
    c.disconnect();
    assert_eq!(state(&c), SignIn::Idle);
    ext.answer(Ok(signed("late")));
    assert_eq!(auths(&c), 0, "signed out meanwhile");
}

#[test]
fn reconnecting_does_not_stack_requests_in_a_silent_extension() {
    let reconnect = |c: &RelayConnection, text: &str| {
        c.test_socket_closed();
        c.test_socket_opened();
        challenge(c, text);
    };
    let (c, ext) = waiting();
    reconnect(&c, "c2");
    reconnect(&c, "c3");
    assert_eq!(ext.requests(), 1, "the first is still open there");
    assert_eq!(state(&c), SignIn::AwaitingSigner, "and still waited for");
    // The extension is back: the challenge of this socket is signed next.
    ext.answer(Ok(signed("late")));
    assert_eq!((auths(&c), ext.requests()), (0, 1));
    ext.answer(Ok(signed("a3")));
    assert_eq!(auths(&c), 1);
    relay_says(&c, "a3", true, "");
    assert_eq!(state(&c), SignIn::Accepted);

    // Refused: that is the answer, not a reason to ask again.
    let (c, ext) = waiting();
    reconnect(&c, "c2");
    ext.answer(Err("User rejected".into()));
    assert_eq!((state(&c), ext.requests()), (SignIn::SignerFailed, 0));

    // Lost (a stopped extension worker): a socket still does not ask, however
    // late. The member can.
    let (c, ext) = waiting();
    clock::advance(10 * ASK_AGAIN_AFTER_MS as u64);
    reconnect(&c, "c2");
    assert_eq!(ext.requests(), 1);
    c.retry_sign_in();
    clock::settle();
    assert_eq!(ext.requests(), 2);
}

/// Drop the socket and let the relay send a new challenge, `n` times over.
fn drop_sockets(c: &RelayConnection, n: usize) {
    for i in 0..n {
        clock::advance(100_000);
        c.test_socket_closed();
        c.test_socket_opened();
        challenge(c, &format!("after drop {i}"));
    }
}

#[test]
fn a_locked_extension_is_asked_once_however_often_the_socket_drops() {
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    drop_sockets(&c, 150);
    assert_eq!(ext.requests(), 0, "each would open a window");
    assert_eq!(state(&c), SignIn::SignerFailed, "and the page says why");
    assert!(state(&c).notice(true).unwrap().contains("unlock it"));
    assert!(c.inner.borrow().auth_refused, "posts are not held for ever");
    // The member asks: one request, and it signs in on this socket.
    c.retry_sign_in();
    clock::settle();
    assert_eq!((ext.requests(), c.test_connects()), (1, 0));
    ext.answer(Ok(signed("a2")));
    relay_says(&c, "a2", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
    // Unlocked: later sockets sign in unprompted again.
    drop_sockets(&c, 1);
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_refusal_that_comes_between_sockets_counts() {
    let (c, ext) = waiting();
    c.test_socket_closed();
    ext.answer(Err("Podkey is locked".into()));
    c.test_socket_opened();
    challenge(&c, "c2");
    assert_eq!((state(&c), ext.requests()), (SignIn::SignerFailed, 0));
}

#[test]
fn an_earlier_session_s_refusal_does_not_count_against_this_one() {
    let (c, old) = waiting();
    let new = Extension::attach(&c);
    c.test_socket_closed();
    old.answer(Err("Podkey is locked".into()));
    c.test_socket_opened();
    challenge(&c, "c2");
    assert_eq!(new.requests(), 1);
}

#[test]
fn an_extension_that_signs_something_else_is_asked_to_sign_in_once() {
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    crate::auth::nip07::it_answered();
    clock::settle();
    assert_eq!((state(&c), ext.requests()), (SignIn::AwaitingSigner, 1));
    // It signs other things and not this one: the member's to sort out.
    ext.answer(Err("User rejected".into()));
    c.signer_cue(Cue::Signed);
    clock::settle();
    assert_eq!((state(&c), ext.requests()), (SignIn::SignerFailed, 0));

    // Unlocked while there was no socket: the next one signs in.
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    c.test_socket_closed();
    c.signer_cue(Cue::Signed);
    c.test_socket_opened();
    challenge(&c, "c2");
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_page_that_comes_back_into_view_asks_again_but_not_at_once() {
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    c.signer_cue(Cue::Visible);
    clock::settle();
    assert_eq!(ext.requests(), 0, "the extension's own window hid the page");
    clock::advance(ASK_AGAIN_AFTER_MS as u64);
    for _ in 0..3 {
        c.signer_cue(Cue::Visible);
        clock::settle();
    }
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_signature_elsewhere_changes_nothing_while_the_sign_in_is_well() {
    let (c, ext) = signed_in();
    clock::advance(ASK_AGAIN_AFTER_MS as u64);
    for cue in [Cue::Signed, Cue::Visible] {
        c.signer_cue(cue);
    }
    clock::settle();
    assert_eq!((state(&c), ext.requests()), (SignIn::Accepted, 0));
    // Asked a moment ago: that request is still to be answered.
    let (c, ext) = waiting();
    c.signer_cue(Cue::Signed);
    clock::settle();
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_key_held_by_the_page_is_tried_on_every_socket() {
    // It opens no window, and may be back after the page was suspended.
    let c = RelayConnection::for_tests();
    c.set_auth_signer(Rc::new(|_| Err("No signing key available".into())));
    challenge(&c, "c1");
    assert_eq!(state(&c), SignIn::SignerFailed);
    c.inner.borrow_mut().auth_signer = Some(Rc::new(|_| Ok(signed("k1"))));
    drop_sockets(&c, 1);
    assert_eq!(state(&c), SignIn::Confirming);
}

#[test]
fn posts_held_for_a_silent_extension_are_released_after_a_reconnect_too() {
    let (c, _ext) = waiting();
    c.test_socket_closed();
    c.test_socket_opened();
    challenge(&c, "c2");
    assert!(!c.inner.borrow().auth_refused);
    clock::advance(AUTH_SIGN_TIMEOUT_MS as u64);
    assert!(c.inner.borrow().auth_refused);
}

#[test]
fn another_session_s_open_request_does_not_hold_up_this_one() {
    let (c, _old) = waiting();
    c.clear_auth_signer();
    c.disconnect();
    let new = Extension::attach(&c);
    c.test_socket_opened();
    challenge(&c, "c2");
    assert_eq!(new.requests(), 1);
}

#[test]
fn a_new_challenge_once_signed_in_can_be_asked_for_again() {
    let (c, ext) = signed_in();
    c.test_clear_sent();
    challenge(&c, "c2");
    assert_eq!(state(&c), SignIn::Renewing);
    ext.answer(Err("User rejected".into()));
    assert_eq!(state(&c), SignIn::RenewalFailed);
    c.retry_sign_in();
    clock::settle();
    assert_eq!((state(&c), ext.requests()), (SignIn::Renewing, 1));
    ext.answer(Ok(signed("a2")));
    assert_eq!(auths(&c), 1);
    relay_says(&c, "a2", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
}

#[test]
fn an_unanswered_renewal_is_given_up_on() {
    let (c, ext) = signed_in();
    challenge(&c, "c2");
    ext.answer(Ok(signed("a2")));
    assert_eq!(state(&c), SignIn::Confirming);
    clock::advance(AUTH_ANSWER_TIMEOUT_MS as u64);
    assert_eq!(state(&c), SignIn::RenewalFailed);
    c.retry_sign_in();
    assert_eq!(c.test_connects(), 1);
}

#[test]
fn a_repeated_challenge_keeps_the_open_request() {
    let (c, ext) = waiting();
    challenge(&c, "c1");
    assert_eq!(ext.requests(), 1, "not asked twice");
    ext.answer(Ok(signed("a1")));
    assert_eq!(auths(&c), 1);
}

#[test]
fn a_page_that_never_loaded_asks_for_the_sign_in_or_a_new_socket() {
    let (c, ext) = waiting();
    ext.answer(Err("User rejected".into()));
    c.retry_page();
    clock::settle();
    assert_eq!((ext.requests(), c.test_connects()), (1, 0), "the sign-in");

    let (c, ext) = signed_in();
    c.retry_page();
    clock::settle();
    assert_eq!((ext.requests(), c.test_connects()), (0, 1), "the relay");
}
