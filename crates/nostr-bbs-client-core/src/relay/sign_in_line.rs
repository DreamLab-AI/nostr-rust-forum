//! The line a page shows while the relay sign-in is waiting or has failed,
//! with the timers behind it: shared by the forum and the BBS, which each
//! render it in their own style with an "Ask again" button.

use leptos::prelude::*;

use super::sign_in::{SignIn, ASK_AGAIN_AFTER_MS, SIGNER_NOTICE_DELAY_MS};
use super::RelayConnection;
use crate::auth::use_auth;

/// The notice as it reads now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The explanation.
    pub text: &'static str,
    /// Whether asking again would do something. While it would not, the
    /// button stays where it is (so it keeps keyboard focus) but reads as
    /// unavailable.
    pub can_ask: bool,
}

impl Shown {
    /// The button's label.
    pub fn button(self) -> &'static str {
        if self.can_ask {
            "Ask again"
        } else {
            "Waiting for an answer"
        }
    }
}

/// How long the signer has been waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Not long enough to mention.
    Brief,
    /// Longer than [`SIGNER_NOTICE_DELAY_MS`].
    Noticeable,
    /// Longer than [`ASK_AGAIN_AFTER_MS`]: the request may be lost.
    Lost,
}

/// What to show for `state`. `asked`: the member pressed the button and that
/// attempt has not ended, so the notice stays to say how it goes.
fn shown(
    state: SignIn,
    extension: bool,
    signed_in: bool,
    wait: Wait,
    asked: bool,
) -> Option<Shown> {
    let line = |text, can_ask| Some(Shown { text, can_ask });
    if !signed_in {
        return None;
    }
    match state {
        SignIn::Idle if asked => line("Connecting to the relay to sign you in again.", false),
        SignIn::Confirming if asked => line("Signing you in to the relay.", false),
        _ if state.is_waiting() => match wait {
            Wait::Brief if !asked => None,
            Wait::Lost if extension && state == SignIn::AwaitingSigner => line(
                "Your signing extension has not answered for over a minute. Open it and check whether it is locked. If it shows no request from this page, ask again.",
                true,
            ),
            wait => line(state.notice(extension)?, wait == Wait::Lost),
        },
        _ => line(state.notice(extension)?, true),
    }
}

/// What to show, and how to ask again. See [`use_sign_in_line`].
#[derive(Clone, Copy)]
pub struct SignInLine {
    /// The notice, or `None` while sign-in is going well.
    pub shown: Memo<Option<Shown>>,
    /// Put this on the notice's outer element, which stays in the page (with
    /// `tabindex="-1"`): keyboard focus goes there when the button goes away.
    pub root: NodeRef<leptos::html::Div>,
    relay: StoredValue<RelayConnection>,
    wait: RwSignal<Wait>,
    /// Counts the waits, so a timer armed for an earlier one changes nothing.
    waits: StoredValue<u64>,
    asked: RwSignal<bool>,
    /// The button has had keyboard focus while the notice was up.
    focused: StoredValue<bool>,
}

impl SignInLine {
    fn start_wait(self) {
        self.wait.set(Wait::Brief);
        self.waits.update_value(|w| *w += 1);
        let this = self.waits.get_value();
        for (delay, wait) in [
            (SIGNER_NOTICE_DELAY_MS, Wait::Noticeable),
            (ASK_AGAIN_AFTER_MS, Wait::Lost),
        ] {
            crate::utils::set_timeout_once(
                move || {
                    if self.waits.try_get_value() == Some(this) {
                        let _ = self.wait.try_set(wait);
                    }
                },
                delay,
            );
        }
    }

    /// Ask the signer again ([`RelayConnection::retry_sign_in`]). Does nothing
    /// while the notice says it cannot.
    pub fn ask_again(self) {
        if !self.shown.get_untracked().is_some_and(|s| s.can_ask) {
            return;
        }
        self.asked.set(true);
        // The state may not change (still waiting), so the wait is restarted
        // here as well.
        self.start_wait();
        self.relay.with_value(RelayConnection::retry_sign_in);
    }

    /// Call when the button takes focus.
    pub fn focus_taken(self) {
        self.focused.set_value(true);
    }

    /// The button is going: if it had the focus, keep the keyboard's place in
    /// the page.
    fn keep_focus(self) {
        if !self.focused.get_value() {
            return;
        }
        self.focused.set_value(false);
        #[cfg(target_arch = "wasm32")]
        crate::utils::set_timeout_once(
            move || {
                let lost = web_sys::window()
                    .and_then(|w| w.document())
                    .is_some_and(|d| {
                        d.active_element()
                            .is_none_or(|e| e.tag_name().eq_ignore_ascii_case("body"))
                    });
                if let (true, Some(root)) = (lost, self.root.try_get_untracked().flatten()) {
                    let options = web_sys::FocusOptions::new();
                    options.set_prevent_scroll(true);
                    let _ = root.focus_with_options(&options);
                }
            },
            0,
        );
    }
}

/// Follow the relay sign-in for the current component. A wait is only shown
/// once it has outlasted [`SIGNER_NOTICE_DELAY_MS`], a failure at once.
pub fn use_sign_in_line() -> SignInLine {
    let relay = expect_context::<RelayConnection>();
    let auth = use_auth();
    let state = relay.sign_in();
    let wait = RwSignal::new(Wait::Brief);
    let asked = RwSignal::new(false);
    let signed_in = auth.is_authenticated();
    let shown = Memo::new(move |_| {
        shown(
            state.get(),
            auth.get().is_nip07,
            signed_in.get(),
            wait.get(),
            asked.get(),
        )
    });
    let this = SignInLine {
        shown,
        root: NodeRef::new(),
        relay: StoredValue::new(relay),
        wait,
        waits: StoredValue::new(0),
        asked,
        focused: StoredValue::new(false),
    };
    Effect::new(move |_| {
        let state = state.get();
        if state.is_waiting() {
            this.start_wait();
        } else if asked.get_untracked() && (state.has_failed() || state == SignIn::Accepted) {
            asked.set(false);
        }
    });
    Effect::new(move |was_up: Option<bool>| {
        let up = shown.with(Option::is_some);
        if was_up == Some(true) && !up {
            this.keep_focus();
        }
        up
    });
    this
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::host::virtual_time as clock;

    /// The notice over a connection the test plays both ends of.
    fn page(nip07: bool) -> (Owner, RelayConnection, SignInLine) {
        clock::install();
        let owner = Owner::new();
        let (relay, line) = owner.with(|| {
            let relay = RelayConnection::for_tests();
            provide_context(relay.clone());
            provide_context(crate::auth::AuthStore::signed_in_for_tests(nip07));
            (relay, use_sign_in_line())
        });
        clock::settle();
        (owner, relay, line)
    }

    fn challenge(relay: &RelayConnection) {
        relay.test_feed(&serde_json::json!(["AUTH", "c1"]));
        clock::settle();
    }

    fn silent_extension(relay: &RelayConnection) {
        relay.set_auth_signer_async(std::rc::Rc::new(|_| Box::pin(std::future::pending())));
    }

    fn now(line: SignInLine) -> Option<Shown> {
        line.shown.get_untracked()
    }

    #[test]
    fn an_ordinary_wait_is_not_mentioned_until_it_lasts() {
        let (_owner, relay, line) = page(true);
        silent_extension(&relay);
        challenge(&relay);
        clock::advance(SIGNER_NOTICE_DELAY_MS as u64 - 1);
        assert_eq!(now(line), None);
        clock::advance(1);
        let seen = now(line).expect("the wait is pointed out");
        assert!(seen.text.starts_with("Waiting for your signing extension"));
        assert!(!seen.can_ask, "the extension still holds the request");
    }

    #[test]
    fn a_request_that_may_be_lost_can_be_made_again_once() {
        let (_owner, relay, line) = page(true);
        silent_extension(&relay);
        challenge(&relay);
        clock::advance(ASK_AGAIN_AFTER_MS as u64);
        assert!(now(line).unwrap().can_ask);
        line.ask_again();
        clock::settle();
        let seen = now(line).expect("the notice, and so the button, stays");
        assert!(!seen.can_ask);
    }

    #[test]
    fn the_notice_stays_from_the_press_to_the_answer() {
        let (_owner, relay, line) = page(true);
        relay.set_auth_signer_async(std::rc::Rc::new(|_| {
            Box::pin(async { Err("User rejected".to_string()) })
        }));
        challenge(&relay);
        let seen = now(line).expect("a refusal shows at once");
        assert!(seen.text.contains("did not sign") && seen.can_ask);
        silent_extension(&relay);
        line.ask_again();
        for _ in 0..50 {
            assert!(now(line).is_some(), "never gone while waiting");
            clock::advance(100);
        }
        relay.test_socket_closed();
        clock::settle();
        assert!(now(line).unwrap().text.starts_with("Connecting"));
    }

    #[test]
    fn nothing_is_said_to_a_visitor_or_for_a_held_key_that_works() {
        for state in [SignIn::SignerFailed, SignIn::RelaySilent, SignIn::Idle] {
            assert_eq!(shown(state, true, false, Wait::Lost, true), None);
        }
        assert_eq!(
            shown(SignIn::AwaitingSigner, false, true, Wait::Lost, false),
            None
        );
        assert_eq!(
            shown(SignIn::NoSigner, false, true, Wait::Brief, false),
            None
        );
        assert_eq!(
            shown(SignIn::Accepted, true, true, Wait::Lost, true),
            None,
            "signed in"
        );
    }

    #[test]
    fn a_button_that_goes_hands_its_focus_on_once() {
        let (_owner, relay, line) = page(true);
        silent_extension(&relay);
        challenge(&relay);
        clock::advance(SIGNER_NOTICE_DELAY_MS as u64);
        assert!(line.shown.get_untracked().is_some());
        line.focus_taken();
        clock::settle();
        assert!(line.focused.get_value(), "the button is still there");
        relay.test_socket_closed();
        clock::settle();
        assert_eq!(line.shown.get_untracked(), None);
        assert!(!line.focused.get_value(), "handed on to the notice");
    }
}
