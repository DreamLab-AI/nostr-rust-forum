//! The relay sign-in as a connection runs it: the test plays the relay and
//! the signer, and moves the clock.

use super::sign_in::ASK_AGAIN_AFTER_MS;
use super::*;
use crate::auth::nip07::{INVALID_ANSWER, WRONG_ACCOUNT};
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

/// The page's account.
const ME: &str = "ab";

fn signed(id: &str) -> NostrEvent {
    signed_by(ME, id, 0)
}

/// Signed by `who`, asked for `secs` ago.
fn signed_by(who: &str, id: &str, secs: u64) -> NostrEvent {
    let asked = host::now_ms() as u64 / 1000 - secs;
    serde_json::from_value(serde_json::json!({
        "id": id, "pubkey": who, "created_at": asked, "kind": 22242,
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
fn an_answer_that_does_not_verify_is_not_called_a_refusal() {
    let (c, ext) = waiting();
    ext.answer(Err(format!("{INVALID_ANSWER}: event ID mismatch")));
    assert_eq!(state(&c), SignIn::SignerInvalid);
    assert_eq!(auths(&c), 0);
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
fn a_challenge_held_back_has_its_own_time_limit() {
    let (c, _ext) = waiting();
    c.test_socket_closed();
    c.test_socket_opened();
    // The relay takes a while to ask.
    clock::advance(20_000);
    challenge(&c, "c2");
    clock::advance(AUTH_SIGN_TIMEOUT_MS as u64 - 1);
    assert!(!c.inner.borrow().auth_refused);
    clock::advance(1);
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

#[test]
fn nothing_is_asked_unprompted_while_a_request_is_unanswered() {
    let (c, ext) = waiting();
    for _ in 0..10 {
        clock::advance(2 * ASK_AGAIN_AFTER_MS as u64);
        for cue in [Cue::Visible, Cue::Signed] {
            c.signer_cue(cue);
            clock::settle();
        }
    }
    assert_eq!(ext.requests(), 1);
    // Nor on a later socket.
    drop_sockets(&c, 3);
    c.signer_cue(Cue::Visible);
    clock::settle();
    assert_eq!(ext.requests(), 1);
    // The member can ask, and is then waited for alike.
    c.retry_sign_in();
    clock::settle();
    clock::advance(2 * ASK_AGAIN_AFTER_MS as u64);
    c.signer_cue(Cue::Visible);
    clock::settle();
    assert_eq!(ext.requests(), 2);
}

#[test]
fn the_minute_runs_from_the_answer() {
    let wait = ASK_AGAIN_AFTER_MS as u64;
    let (c, ext) = waiting();
    for between_sockets in [false, true] {
        // A window that hid the page for longer than the minute.
        clock::advance(3 * wait / 2);
        if between_sockets {
            c.test_socket_closed();
        }
        ext.answer(Err("User rejected".into()));
        if between_sockets {
            c.test_socket_opened();
            challenge(&c, "c2");
        }
        c.signer_cue(Cue::Visible);
        clock::advance(wait - 1);
        c.signer_cue(Cue::Visible);
        clock::settle();
        assert_eq!(ext.requests(), 0, "between sockets: {between_sockets}");
        clock::advance(1);
        c.signer_cue(Cue::Visible);
        clock::settle();
        assert_eq!(ext.requests(), 1, "between sockets: {between_sockets}");
    }
}

/// A signature for a request made more than ten minutes ago.
fn late(id: &str) -> Answer {
    Ok(signed_by(ME, id, 601))
}

#[test]
fn a_signature_that_comes_too_late_is_asked_for_once_more() {
    let (c, ext) = waiting();
    ext.answer(late("a1"));
    assert_eq!((auths(&c), ext.requests()), (0, 1), "not sent; asked anew");
    assert_eq!(state(&c), SignIn::AwaitingSigner);
    ext.answer(Ok(signed("a2")));
    assert_eq!(auths(&c), 1);
    relay_says(&c, "a2", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
    // The oldest that is sent.
    let (c, ext) = waiting();
    ext.answer(Ok(signed_by(ME, "a1", 590)));
    assert_eq!((auths(&c), ext.requests()), (1, 0));
    let (c, ext) = waiting();
    ext.answer(Ok(signed_by(ME, "a1", 591)));
    assert_eq!((auths(&c), ext.requests()), (0, 1));
}

#[test]
fn after_a_second_late_signature_or_a_refusal_only_the_member_asks() {
    for second in [late("a2"), Err("User rejected".into())] {
        let (c, ext) = waiting();
        ext.answer(late("a1"));
        let is_late = second.is_ok();
        ext.answer(second);
        assert_eq!((auths(&c), ext.requests()), (0, 0), "two requests in all");
        assert_eq!(state(&c) == SignIn::SignerLate, is_late);
        assert!(state(&c).has_failed());
        assert!(c.inner.borrow().auth_refused, "posts are not held for ever");
        for _ in 0..5 {
            clock::advance(2 * ASK_AGAIN_AFTER_MS as u64);
            for cue in [Cue::Visible, Cue::Signed] {
                c.signer_cue(cue);
                clock::settle();
            }
            drop_sockets(&c, 1);
        }
        assert_eq!(ext.requests(), 0);
        // The button works, and then allows one more late answer.
        c.retry_sign_in();
        clock::settle();
        assert_eq!(ext.requests(), 1);
        ext.answer(late("a3"));
        assert_eq!(ext.requests(), 1);
    }
}

#[test]
fn a_late_signature_for_an_earlier_socket_counts_as_the_one() {
    let (c, ext) = waiting();
    drop_sockets(&c, 1);
    ext.answer(late("a1"));
    assert_eq!((auths(&c), ext.requests()), (0, 1), "this challenge");
    drop_sockets(&c, 1);
    ext.answer(late("a2"));
    assert_eq!((state(&c), ext.requests()), (SignIn::SignerLate, 0));
}

#[test]
fn a_late_signature_waits_for_another_request_still_open() {
    let (c, ext) = waiting();
    clock::advance(ASK_AGAIN_AFTER_MS as u64);
    c.retry_sign_in();
    clock::settle();
    assert_eq!(ext.requests(), 2);
    ext.answer(late("a1"));
    assert_eq!(ext.requests(), 1, "the second may still sign in");
    ext.answer(Ok(signed("a2")));
    assert_eq!(auths(&c), 1);
}

#[test]
fn a_cue_counts_once_until_a_sign_in_or_the_member() {
    let refuse = |ext: &Extension| ext.answer(Err("Podkey is locked".into()));
    let cue = |c: &RelayConnection| {
        c.signer_cue(Cue::Signed);
        clock::settle();
    };
    let (c, ext) = waiting();
    refuse(&ext);
    cue(&c);
    refuse(&ext);
    // Still spent on the next socket.
    drop_sockets(&c, 1);
    cue(&c);
    assert_eq!(ext.requests(), 0);
    // The button makes room for another.
    c.retry_sign_in();
    clock::settle();
    refuse(&ext);
    cue(&c);
    assert_eq!(ext.requests(), 1);
    // So does a sign-in.
    ext.answer(Ok(signed("a1")));
    relay_says(&c, "a1", true, "");
    challenge(&c, "c9");
    refuse(&ext);
    cue(&c);
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_cue_asks_as_the_member_s_button_does() {
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    assert!(c.inner.borrow().auth_refused);
    c.signer_cue(Cue::Signed);
    clock::settle();
    assert!(!c.inner.borrow().auth_refused, "posts wait for the answer");
    assert_eq!(ext.requests(), 1);
}

#[test]
fn a_key_held_by_the_page_is_not_cued() {
    let c = RelayConnection::for_tests();
    let asked = Rc::new(std::cell::Cell::new(0));
    let count = asked.clone();
    c.set_auth_signer(Rc::new(move |_| {
        count.set(count.get() + 1);
        Err("No signing key available".into())
    }));
    challenge(&c, "c1");
    clock::advance(2 * ASK_AGAIN_AFTER_MS as u64);
    for cue in [Cue::Signed, Cue::Visible] {
        c.signer_cue(cue);
    }
    clock::settle();
    assert_eq!(asked.get(), 1);
}

#[test]
fn a_new_signer_inherits_nothing_from_the_last() {
    // A refusal, a spent cue and a late signature.
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    c.signer_cue(Cue::Signed);
    clock::settle();
    ext.answer(late("a1"));
    ext.answer(late("a2"));
    let new = Extension::attach(&c);
    drop_sockets(&c, 1);
    assert_eq!(new.requests(), 1, "asked on the next socket");
    new.answer(Err("User rejected".into()));
    c.signer_cue(Cue::Signed);
    clock::settle();
    assert_eq!(new.requests(), 1, "its own cue");
    new.answer(late("b1"));
    assert_eq!(new.requests(), 1, "its own late signature");

    // An open request, whose answer is not this session's.
    let (c, old) = waiting();
    let new = Extension::attach(&c);
    drop_sockets(&c, 1);
    old.answer(Ok(signed("old")));
    assert_eq!((auths(&c), new.requests()), (0, 1));

    // A key held by the page signs in at once after an extension refused.
    let (c, ext) = waiting();
    ext.answer(Err("Podkey is locked".into()));
    c.set_auth_signer(Rc::new(|_| Ok(signed("k1"))));
    drop_sockets(&c, 1);
    assert_eq!(state(&c), SignIn::Confirming);
}

/// A connection tied to a page, and the page's account.
fn tied() -> (RelayConnection, Rc<RefCell<Option<String>>>) {
    let c = RelayConnection::for_tests();
    let page = Rc::new(RefCell::new(Some(ME.to_string())));
    let account = page.clone();
    c.belong_to(Rc::new(move || account.borrow().clone()));
    let account = page.clone();
    // As the app's signers do, it signs as whoever is signed in.
    c.set_auth_signer(Rc::new(move |_| {
        let who = account.borrow().clone().ok_or("nobody")?;
        Ok(signed_by(&who, &format!("auth-{who}"), 0))
    }));
    c.test_socket_opened();
    challenge(&c, "c1");
    relay_says(&c, "auth-ab", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
    (c, page)
}

fn subscribe(c: &RelayConnection) -> Rc<std::cell::Cell<u32>> {
    let ended = Rc::new(std::cell::Cell::new(0));
    let count = ended.clone();
    let done: EoseCallback = Rc::new(move || count.set(count.get() + 1));
    c.subscribe(vec![Filter::default()], Rc::new(|_| {}), Some(done));
    ended
}

/// Something a page does with the connection, by name.
type Action = (&'static str, fn(&RelayConnection));

#[test]
fn an_account_written_in_capitals_is_the_same_one() {
    let (c, page) = tied();
    *page.borrow_mut() = Some("AB".into());
    subscribe(&c);
    assert_eq!(c.test_connects(), 0, "the socket is still its own");
    challenge(&c, "c2");
    relay_says(&c, "auth-AB", true, "");
    assert_eq!(state(&c), SignIn::Accepted);
}

#[test]
fn a_socket_of_another_account_is_closed_before_anything_is_sent() {
    let actions: [Action; 5] = [
        ("subscribe", |c| drop(subscribe(c))),
        ("count", |c| drop(c.count(vec![], Rc::new(|_| {})))),
        ("one-shot", |c| {
            drop(c.topic_groups(serde_json::json!({}), Rc::new(|_| {})));
        }),
        ("publish", |c| c.publish(&signed("post"))),
        ("publish with ack", |c| {
            c.publish_with_ack(&signed("post"), None).unwrap();
        }),
    ];
    for (name, act) in actions {
        let (c, page) = tied();
        act(&c);
        assert_eq!(c.test_connects(), 0, "{name}: the same account");
        *page.borrow_mut() = Some("cd".into());
        c.test_clear_sent();
        act(&c);
        assert_eq!(c.test_connects(), 1, "{name}");
        assert!(!c.authenticated().get_untracked(), "{name}");
        // The new socket signs in as the account on the page.
        c.test_socket_opened();
        challenge(&c, "c2");
        relay_says(&c, "auth-cd", true, "");
        assert_eq!(state(&c), SignIn::Accepted, "{name}");
        act(&c);
        assert_eq!(c.test_connects(), 1, "{name}: now its own");
    }
}

#[test]
fn what_waits_for_its_turn_does_not_go_out_on_another_account_s_socket() {
    let (c, page) = tied();
    c.test_clear_sent();
    c.with_inner(|rc| super::queue_paced(rc, "a frame".to_string()));
    let waiting = ["a frame"];
    // The turn comes after the page has another account.
    *page.borrow_mut() = Some("cd".into());
    assert!(c.test_drain().is_empty());
    assert_eq!(c.test_sent(), waiting);
    *page.borrow_mut() = Some(ME.into());
    assert_eq!(c.test_drain(), waiting);
}

#[test]
fn a_socket_already_closed_stays_closed() {
    let (c, page) = tied();
    c.disconnect();
    *page.borrow_mut() = Some("cd".into());
    drop(subscribe(&c));
    assert_eq!(c.test_connects(), 0, "it is nobody's");
}

#[test]
fn the_account_on_the_page_is_asked_whatever_the_other_answered() {
    let (c, page) = tied();
    let ext = Extension::attach(&c);
    // The relay asks the first account again, and its extension refuses.
    challenge(&c, "c2");
    ext.answer(Err("User rejected".into()));
    assert_eq!(state(&c), SignIn::RenewalFailed);
    *page.borrow_mut() = Some("cd".into());
    drop(subscribe(&c));
    c.test_socket_opened();
    challenge(&c, "c3");
    assert_eq!(ext.requests(), 1);
}

#[test]
fn nothing_is_delivered_from_a_socket_of_another_account() {
    let (c, page) = tied();
    let ended = subscribe(&c);
    let eose = serde_json::json!(["EOSE", wire_id("sub_1", 0)]);
    c.test_feed(&eose);
    c.test_feed(&eose);
    let before = ended.get();
    assert!(before > 0, "the same account");
    *page.borrow_mut() = Some("cd".into());
    c.test_feed(&eose);
    c.test_feed(&eose);
    assert_eq!(ended.get(), before);
    clock::settle();
    assert_eq!(c.test_connects(), 1, "closed once");
    assert_eq!(c.test_subscriptions().len(), 1, "asked for again");
}

#[test]
fn a_signature_of_another_account_does_not_sign_in() {
    let (c, _page) = tied();
    c.set_auth_signer(Rc::new(|_| Ok(signed_by("cd", "other", 0))));
    c.test_clear_sent();
    c.test_socket_closed();
    c.test_socket_opened();
    challenge(&c, "c2");
    assert_eq!((state(&c), auths(&c)), (SignIn::WrongAccount, 0));
}

#[test]
fn signing_out_does_not_reopen_the_socket() {
    // The last publishes of a sign-out go out on it; the sign-out closes it.
    let (c, page) = tied();
    *page.borrow_mut() = None;
    c.publish(&signed("last"));
    clock::settle();
    assert_eq!(c.test_connects(), 0);
}

#[test]
fn the_page_and_the_extension_are_watched_for_cues() {
    // Neither has a browser to run in here.
    let relay = include_str!("../relay.rs");
    let set = relay.split("pub fn set_auth_signer_async").nth(1).unwrap();
    let set = set.split("\n    }\n").next().unwrap();
    assert!(set.contains("when_it_answers(Rc::new(move || conn.signer_cue(Cue::Signed)))"));
    assert!(set.contains("self.watch_visibility();"));
    let watch = relay.split("fn watch_visibility").nth(1).unwrap();
    let watch = watch.split("\n    }\n").next().unwrap();
    assert!(watch.contains(r#"EventListener::new(&doc, "visibilitychange""#));
    assert!(
        watch.contains("if !page.hidden() {\n                    conn.signer_cue(Cue::Visible);")
    );

    let nip07 = include_str!("../auth/nip07.rs");
    let sign = nip07.split("async fn nip07_sign_event").nth(1).unwrap();
    let sign = sign.split("\n}\n").next().unwrap();
    // The sign-in itself is none.
    assert!(sign.contains("if event.kind != 22242 {\n        it_answered();"));
    let methods = nip07.split("impl Signer for Nip07Signer").nth(1).unwrap();
    let methods = methods.split("\n}\n").next().unwrap();
    assert_eq!(methods.matches(".inspect(|_| it_answered())").count(), 4);
}
