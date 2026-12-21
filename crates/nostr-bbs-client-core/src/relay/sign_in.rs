//! Where the relay sign-in (NIP-42 AUTH) stands, for the reader.
//!
//! Until the relay accepts our AUTH it answers as it would a signed-out
//! visitor, so members-only sections cannot load. With a key held by this
//! app that takes one round trip. With a NIP-07 extension it takes as long
//! as the extension does: an approval window nobody has noticed, a locked
//! vault or a stopped extension worker can all leave the request unanswered
//! for minutes, and pages could then only blame the connection.
//!
//! [`SignInLedger`] follows the requests made for one challenge, so the
//! member can be told what is being waited for and can ask again on the same
//! socket. Asking again does not void an earlier request: whichever answer
//! comes first signs in. Every challenge starts a new epoch, so an answer to
//! an earlier socket's challenge changes nothing.
//!
//! Pure, so it unit-tests natively.

/// How long the extension may take before the wait is pointed out. An
/// unlocked extension that trusts the site answers well within this.
pub const SIGNER_NOTICE_DELAY_MS: i32 = 4_000;

/// Where the current socket's sign-in stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignIn {
    /// No challenge has arrived on this socket.
    #[default]
    Idle,
    /// The signer has been asked and has not answered.
    AwaitingSigner,
    /// The signed AUTH was sent; the relay has not answered.
    Confirming,
    /// The relay accepted the sign-in.
    Accepted,
    /// The signer refused, failed or is missing.
    SignerFailed,
    /// The relay refused the sign-in or did not answer it.
    RelayFailed,
}

impl SignIn {
    /// The line that explains why members-only content cannot load, or
    /// `None` while there is nothing to explain. `extension`: the session
    /// signs with a NIP-07 extension.
    pub fn notice(self, extension: bool) -> Option<&'static str> {
        match self {
            Self::Idle | Self::Confirming | Self::Accepted => None,
            Self::AwaitingSigner => extension.then_some(
                "Waiting for your signing extension to answer. Open it and check whether it is locked or asking for approval. Members-only sections load once it signs you in.",
            ),
            Self::SignerFailed if extension => Some(
                "Your signing extension refused or did not answer the sign-in request, so members-only sections cannot load. Check the extension, then try again.",
            ),
            Self::SignerFailed => Some(
                "This session could not sign in to the relay, so members-only sections cannot load.",
            ),
            Self::RelayFailed => Some(
                "The relay did not accept your sign-in, so members-only sections cannot load.",
            ),
        }
    }
}

/// What to do with the signer's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerAnswer {
    /// Send the signed AUTH.
    Send,
    /// Give up: no request is left that could still answer.
    GiveUp,
    /// Changes nothing: it answers an earlier challenge, another request
    /// already signed in, or another request is still open.
    Ignore,
}

/// The sign-in requests of the current socket.
#[derive(Clone, Debug, Default)]
pub struct SignInLedger {
    challenge: Option<String>,
    epoch: u64,
    /// Requests the signer has not answered, for this epoch.
    open: u32,
    state: SignIn,
}

impl SignInLedger {
    /// The current state.
    pub fn state(&self) -> SignIn {
        self.state
    }

    /// The challenge to sign, if the relay has sent one on this socket.
    pub fn challenge(&self) -> Option<&str> {
        self.challenge.as_deref()
    }

    /// The socket opened, closed or was replaced: requests made on the old
    /// one can no longer sign in.
    pub fn reset(&mut self) {
        *self = Self {
            epoch: self.epoch + 1,
            ..Self::default()
        };
    }

    /// The relay sent `challenge`, superseding any earlier one.
    pub fn challenged(&mut self, challenge: &str) {
        self.reset();
        self.challenge = Some(challenge.to_string());
    }

    /// The signer is being asked. Returns the epoch to give back to
    /// [`answered`](Self::answered).
    pub fn asked(&mut self) -> u64 {
        self.open += 1;
        self.state = SignIn::AwaitingSigner;
        self.epoch
    }

    /// The signer answered a request made in `epoch`.
    pub fn answered(&mut self, epoch: u64, signed: bool) -> SignerAnswer {
        if epoch != self.epoch {
            return SignerAnswer::Ignore;
        }
        self.open = self.open.saturating_sub(1);
        if matches!(self.state, SignIn::Accepted | SignIn::Confirming) {
            SignerAnswer::Ignore
        } else if signed {
            self.state = SignIn::Confirming;
            SignerAnswer::Send
        } else if self.open > 0 {
            SignerAnswer::Ignore
        } else {
            self.state = SignIn::SignerFailed;
            SignerAnswer::GiveUp
        }
    }

    /// The relay accepted the sign-in.
    pub fn accepted(&mut self) {
        self.state = SignIn::Accepted;
    }

    /// The handshake was given up on. A request the signer still holds keeps
    /// the state at [`SignIn::AwaitingSigner`], since its answer still counts.
    pub fn given_up(&mut self) {
        if self.state == SignIn::Confirming {
            self.state = SignIn::RelayFailed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenged() -> SignInLedger {
        let mut l = SignInLedger::default();
        l.challenged("c1");
        l
    }

    #[test]
    fn a_silent_extension_is_named_as_the_thing_being_waited_for() {
        let mut l = challenged();
        assert_eq!(l.state().notice(true), None, "nothing asked yet");
        l.asked();
        assert!(l.state().notice(true).unwrap().contains("extension"));
        // The stall bound releases held posts, but an answer still counts.
        l.given_up();
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        // A key held by this app is never waited for.
        assert_eq!(l.state().notice(false), None);
    }

    #[test]
    fn a_late_answer_still_signs_in() {
        let mut l = challenged();
        let e = l.asked();
        l.given_up();
        assert_eq!(l.answered(e, true), SignerAnswer::Send);
        l.accepted();
        assert_eq!(l.state().notice(true), None);
    }

    #[test]
    fn asking_again_after_a_refusal_can_sign_in() {
        let mut l = challenged();
        let e = l.asked();
        assert_eq!(l.answered(e, false), SignerAnswer::GiveUp);
        assert!(l.state().notice(true).is_some());
        assert_eq!(l.challenge(), Some("c1"), "the challenge is kept");
        let e = l.asked();
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        assert_eq!(l.answered(e, true), SignerAnswer::Send);
    }

    #[test]
    fn of_two_open_requests_the_first_signature_wins() {
        let mut l = challenged();
        let (a, b) = (l.asked(), l.asked());
        assert_eq!(
            l.answered(b, false),
            SignerAnswer::Ignore,
            "a is still open"
        );
        assert_eq!(l.answered(a, true), SignerAnswer::Send);

        let mut l = challenged();
        let (a, b) = (l.asked(), l.asked());
        assert_eq!(l.answered(a, true), SignerAnswer::Send);
        assert_eq!(l.answered(b, true), SignerAnswer::Ignore, "sent once");
        l.accepted();
        assert_eq!(l.state(), SignIn::Accepted);
    }

    #[test]
    fn an_answer_to_an_earlier_socket_changes_nothing() {
        let mut l = challenged();
        let old = l.asked();
        l.reset();
        assert_eq!(l.challenge(), None);
        l.challenged("c2");
        let new = l.asked();
        assert_eq!(l.answered(old, true), SignerAnswer::Ignore);
        assert_eq!(l.answered(old, false), SignerAnswer::Ignore);
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        assert_eq!(l.answered(new, true), SignerAnswer::Send);
    }

    #[test]
    fn a_relay_that_refuses_is_not_blamed_on_the_extension() {
        let mut l = challenged();
        let e = l.asked();
        l.answered(e, true);
        l.given_up();
        assert_eq!(l.state(), SignIn::RelayFailed);
        assert!(l.state().notice(true).unwrap().contains("relay"));
    }
}
