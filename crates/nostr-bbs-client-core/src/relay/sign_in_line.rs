//! The line a page shows while the relay sign-in is waiting or has failed,
//! with the timer behind it: shared by the forum and the BBS, which each
//! render it in their own style with an "Ask again" button.

use leptos::prelude::*;

use super::sign_in::{SignIn, SIGNER_NOTICE_DELAY_MS};
use super::RelayConnection;
use crate::auth::use_auth;

/// What to show, and how to ask again. See [`use_sign_in_line`].
#[derive(Clone, Copy)]
pub struct SignInLine {
    /// The explanation, or `None` while sign-in is going well.
    pub line: Memo<Option<&'static str>>,
    relay: StoredValue<RelayConnection>,
    waited: RwSignal<bool>,
    /// Counts the waits, so a timer armed for an earlier one shows nothing.
    wait: StoredValue<u64>,
}

impl SignInLine {
    fn start_wait(self) {
        self.waited.set(false);
        self.wait.update_value(|w| *w += 1);
        let this = self.wait.get_value();
        crate::utils::set_timeout_once(
            move || {
                if self.wait.try_get_value() == Some(this) {
                    let _ = self.waited.try_set(true);
                }
            },
            SIGNER_NOTICE_DELAY_MS,
        );
    }

    /// Ask the signer again ([`RelayConnection::retry_sign_in`]).
    pub fn ask_again(self) {
        // The state may not change (still waiting), so the wait is restarted
        // here as well.
        self.start_wait();
        self.relay.with_value(RelayConnection::retry_sign_in);
    }
}

/// Follow the relay sign-in for the current component. A wait is only shown
/// once it has outlasted [`SIGNER_NOTICE_DELAY_MS`], a failure at once.
pub fn use_sign_in_line() -> SignInLine {
    let relay = expect_context::<RelayConnection>();
    let auth = use_auth();
    let state = relay.sign_in();
    let waited = RwSignal::new(false);
    let line = Memo::new(move |_| {
        let state = state.get();
        if state == SignIn::AwaitingSigner && !waited.get() {
            return None;
        }
        auth.is_authenticated()
            .get()
            .then(|| state.notice(auth.get().is_nip07))
            .flatten()
    });
    let this = SignInLine {
        line,
        relay: StoredValue::new(relay),
        waited,
        wait: StoredValue::new(0),
    };
    Effect::new(move |_| {
        if state.get() == SignIn::AwaitingSigner {
            this.start_wait();
        }
    });
    this
}
