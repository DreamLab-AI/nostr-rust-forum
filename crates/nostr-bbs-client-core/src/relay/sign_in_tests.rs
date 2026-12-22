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
    assert_eq!(auths(&c), 0, "it signs the old challenge");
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
