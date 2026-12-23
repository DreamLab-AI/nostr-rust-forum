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
//! comes first signs in. It does not add one either while the last may still
//! be answered ([`ASK_AGAIN_AFTER_MS`]): a page cannot withdraw a request, so
//! each would be one more window to approve. Every challenge starts a new
//! epoch, so an answer to an earlier socket's challenge does not sign in.
//!
//! Nor does a new socket's challenge add a request while one for an earlier
//! challenge may still be open: that one's answer is waited for, and the
//! signer is asked about the current challenge as soon as it signs. Once an
//! extension has refused (a locked one refuses), it is asked again only when
//! the member does so, when it signs something else, or when the page comes
//! back into view a minute or more after the refusal: never by a timer or a
//! reconnect, and never while a request is unanswered.
//!
//! A signature given long after it was asked for is too old for the relay. The
//! signer is then asked once more, there and then; should that come to nothing
//! too, only the member asks again.
//!
//! Pure, so it unit-tests natively.

use super::receipt::AUTH_SIGN_TIMEOUT_MS;

/// How long the extension may take before the wait is pointed out. An
/// unlocked extension that trusts the site answers well within this.
pub const SIGNER_NOTICE_DELAY_MS: i32 = 4_000;

/// How long a request to the signer is taken to be still open there. Until
/// then asking again adds nothing; after it the request may have been lost
/// (a stopped extension worker), so another may be made.
pub const ASK_AGAIN_AFTER_MS: i32 = AUTH_SIGN_TIMEOUT_MS;

/// The oldest signature sent to the relay, seconds. The relay takes a sign-in
/// that is up to 600 s old; ten are left for the way there.
pub const SIGNATURE_LIFE_SECS: u64 = 590;

/// Where the current socket's sign-in stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignIn {
    /// No challenge has arrived on this socket.
    #[default]
    Idle,
    /// The relay asked, and nobody is signed in here to answer.
    NoSigner,
    /// The signer has been asked and has not answered.
    AwaitingSigner,
    /// The signed AUTH was sent; the relay has not answered.
    Confirming,
    /// The relay accepted the sign-in.
    Accepted,
    /// The signer refused or failed.
    SignerFailed,
    /// The signer signed, but as another account.
    WrongAccount,
    /// The signer answered with something that is not a valid signature.
    SignerInvalid,
    /// The signer answered twice, both times too late for the relay.
    SignerLate,
    /// The relay refused the sign-in.
    RelayRefused,
    /// The relay did not answer the sign-in.
    RelaySilent,
    /// Signed in, but the relay has sent a new challenge, which the signer
    /// has not answered.
    Renewing,
    /// Signed in earlier; the new challenge could not be answered.
    RenewalFailed,
}

impl SignIn {
    /// The line that explains why members-only content cannot load, or
    /// `None` while there is nothing to explain. `extension`: the session
    /// signs with a NIP-07 extension.
    pub fn notice(self, extension: bool) -> Option<&'static str> {
        match self {
            Self::Idle | Self::NoSigner | Self::Confirming | Self::Accepted => None,
            Self::AwaitingSigner => extension.then_some(
                "Waiting for your signing extension to answer. Open it and check whether it is locked or asking for approval. Members-only sections load once it signs you in.",
            ),
            Self::Renewing => extension.then_some(
                "The relay has asked you to sign in again, and your signing extension has not answered yet. What is on the page stays, but new posts may not arrive until it does.",
            ),
            Self::SignerFailed if extension => Some(
                "Your signing extension did not sign the sign-in request, so members-only sections cannot load. It may be locked: unlock it, then ask again.",
            ),
            Self::WrongAccount if extension => Some(
                "Your signing extension is using a different account from the one signed in here, so members-only sections cannot load. Switch the extension to this account, then ask again.",
            ),
            Self::SignerInvalid if extension => Some(
                "Your signing extension answered, but what it returned is not a valid signature, so members-only sections cannot load. Update the extension, or sign in another way.",
            ),
            Self::SignerLate if extension => Some(
                "Your signing extension answered the sign-in request too late for the relay to accept, so members-only sections cannot load. Ask again, and approve it within ten minutes.",
            ),
            Self::SignerFailed
            | Self::WrongAccount
            | Self::SignerInvalid
            | Self::SignerLate => Some(
                "This session could not sign in to the relay, so members-only sections cannot load.",
            ),
            Self::RelayRefused => Some(
                "The relay did not accept your sign-in, so members-only sections cannot load.",
            ),
            Self::RelaySilent => Some(
                "The relay has not answered your sign-in, so members-only sections cannot load yet.",
            ),
            Self::RenewalFailed => Some(
                "The relay asked you to sign in again, and that did not finish. What is on the page stays, but new posts may not arrive until you are signed in again.",
            ),
        }
    }

    /// Why a members-only page that has run out of time is still empty:
    /// [`notice`](Self::notice), or that the sign-in is just going through.
    pub fn page_reason(self, extension: bool) -> Option<&'static str> {
        match self {
            Self::Confirming => {
                Some("Signing you in to the relay. This page loads once the relay answers.")
            }
            other => other.notice(extension),
        }
    }

    /// Whether the signer is being waited for.
    pub fn is_waiting(self) -> bool {
        matches!(self, Self::AwaitingSigner | Self::Renewing)
    }

    /// Whether the relay has accepted a sign-in on this socket, though it may
    /// since have asked for another.
    pub fn was_accepted(self) -> bool {
        matches!(self, Self::Accepted | Self::Renewing | Self::RenewalFailed)
    }

    /// Whether the sign-in was given up on.
    pub fn has_failed(self) -> bool {
        matches!(
            self,
            Self::SignerFailed
                | Self::WrongAccount
                | Self::SignerInvalid
                | Self::SignerLate
                | Self::RelayRefused
                | Self::RelaySilent
                | Self::RenewalFailed
        )
    }
}

/// Why the signer's answer holds no usable signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsigned {
    /// No signer is set: nobody is signed in.
    NoSigner,
    /// It is signed by another account's key.
    WrongAccount,
    /// Not a valid signature of the event asked for.
    Invalid,
    /// Signed, but too long ago for the relay to accept it.
    Late,
    /// Refused, failed, or not the event asked for.
    Failed,
}

/// Why the relay's side of the sign-in was given up on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayFault {
    /// It refused the signed AUTH.
    Refused,
    /// It did not answer in time.
    Silent,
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
    /// It signed an earlier challenge, or signed too late, and so is there:
    /// ask it to sign the current challenge now.
    Ask,
}

/// What suggests that the signer would sign now, short of the member asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cue {
    /// It has just signed or decrypted something else.
    Signed,
    /// The page has come back into view.
    Visible,
}

/// What asking again should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskAgain {
    /// Nothing: signed in, or an answer may still be on its way.
    Wait,
    /// Ask the signer to sign the current challenge.
    Sign,
    /// Open a new socket: this one has no challenge left to sign.
    Reconnect,
}

/// The sign-in requests of the current socket.
#[derive(Clone, Debug, Default)]
pub struct SignInLedger {
    challenge: Option<String>,
    epoch: u64,
    /// The first epoch of the current signer: answers to earlier ones are an
    /// earlier session's.
    since: u64,
    /// Requests the signer has not answered, for this epoch.
    open: u32,
    /// When the signer was last asked, epoch ms. Kept across epochs.
    asked_at: f64,
    /// When the signer last answered, epoch ms. Kept across epochs.
    answered_at: f64,
    /// The signer asks its owner: an extension can open a window for every
    /// request, so it is not asked again unprompted. Kept across epochs.
    prompts: bool,
    /// Why such a signer did not sign when last asked. Kept across epochs.
    unwilling: Option<Unsigned>,
    /// A signature seen elsewhere has already led to one more request.
    cued: bool,
    /// It has been asked again because it signed too late. Until that leads
    /// to a sign-in, only the member asks. Kept across epochs.
    asked_anew: bool,
    /// Requests for earlier challenges the signer has not answered.
    earlier: u32,
    /// The current challenge waits for one of those before it is asked about.
    held: bool,
    /// The relay had accepted a sign-in on this socket before `challenge`.
    renewal: bool,
    /// The relay was given an answer to `challenge` and did not accept it.
    spent: bool,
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

    /// Whether an earlier accepted sign-in on this socket is being renewed.
    pub fn is_renewal(&self) -> bool {
        self.renewal
    }

    /// The socket opened, closed or was replaced: requests made on the old
    /// one can no longer sign in.
    pub fn reset(&mut self) {
        *self = Self {
            epoch: self.epoch + 1,
            since: self.since,
            earlier: self.earlier + self.open,
            asked_at: self.asked_at,
            prompts: self.prompts,
            unwilling: self.unwilling,
            cued: self.cued,
            answered_at: self.answered_at,
            asked_anew: self.asked_anew,
            ..Self::default()
        };
    }

    /// The signer was replaced or removed: what it still holds is another
    /// session's, and is not waited for. `prompts`: the new one asks its
    /// owner, as an extension does.
    pub fn signer_changed(&mut self, prompts: bool) {
        self.epoch += 1;
        self.since = self.epoch;
        self.earlier = 0;
        self.open = 0;
        self.held = false;
        self.prompts = prompts;
        self.unwilling = None;
        self.cued = false;
        self.asked_anew = false;
    }

    /// Whether the challenge that has just arrived must not be put to the
    /// signer unprompted: a signer that asks its owner has refused, or still
    /// holds a request for an earlier challenge. A socket that drops every few
    /// minutes would otherwise open a window each time.
    pub fn holds_back(&mut self) -> bool {
        if !self.prompts {
            return false;
        }
        if let Some(why) = self.unwilling {
            self.state = self.failed(why);
            return true;
        }
        self.held = self.earlier > 0;
        if self.held {
            self.state = self.waiting();
        }
        self.held
    }

    /// Whether to ask the signer again because of `cue`, at `now` (epoch ms).
    /// Only when it has not signed and holds no request: what it has not
    /// answered may still be waiting for its owner, however long ago it was
    /// asked.
    pub fn on_cue(&mut self, cue: Cue, now: f64) -> bool {
        let due = match cue {
            // Once: a signer that signs other things and not this one is left
            // for the member to ask.
            Cue::Signed => !self.cued,
            // Counted from the answer: its own window may have been what hid
            // the page, for as long as it was open.
            Cue::Visible => now - self.answered_at >= f64::from(ASK_AGAIN_AFTER_MS),
        };
        if self.unwilling.is_none() || self.asked_anew || !self.prompts || !due {
            return false;
        }
        self.cued |= cue == Cue::Signed;
        if self.challenge.is_none() {
            // Between sockets: the next challenge is put to the signer.
            self.unwilling = None;
            return false;
        }
        true
    }

    /// The member asked again.
    pub fn member_asked(&mut self) {
        self.cued = false;
        self.asked_anew = false;
        self.unwilling = None;
        self.earlier = 0;
        self.held = false;
    }

    fn failed(&self, why: Unsigned) -> SignIn {
        match why {
            Unsigned::NoSigner => SignIn::NoSigner,
            _ if self.renewal => SignIn::RenewalFailed,
            Unsigned::WrongAccount => SignIn::WrongAccount,
            Unsigned::Invalid => SignIn::SignerInvalid,
            Unsigned::Late => SignIn::SignerLate,
            Unsigned::Failed => SignIn::SignerFailed,
        }
    }

    fn waiting(&self) -> SignIn {
        if self.renewal {
            SignIn::Renewing
        } else {
            SignIn::AwaitingSigner
        }
    }

    /// The relay sent `challenge`, superseding any earlier one. Returns
    /// whether it needs a signature: a repeat of the challenge already being
    /// answered does not, and leaves that answer valid.
    pub fn challenged(&mut self, challenge: &str) -> bool {
        let answering = self.state.is_waiting() || self.state == SignIn::Confirming;
        if answering && self.challenge() == Some(challenge) {
            return false;
        }
        let renewal = self.renewal || self.state == SignIn::Accepted;
        self.reset();
        self.renewal = renewal;
        self.challenge = Some(challenge.to_string());
        true
    }

    /// The signer is being asked at `now` (epoch ms). Returns the epoch to
    /// give back to [`answered`](Self::answered).
    pub fn asked(&mut self, now: f64) -> u64 {
        self.open += 1;
        self.asked_at = now;
        self.held = false;
        self.unwilling = None;
        self.state = self.waiting();
        self.epoch
    }

    /// The signer answered, at `now` (epoch ms), a request made in `epoch`.
    pub fn answered(&mut self, epoch: u64, signed: Result<(), Unsigned>, now: f64) -> SignerAnswer {
        let there = matches!(signed, Ok(()) | Err(Unsigned::Late));
        if epoch != self.epoch {
            if epoch < self.since || self.earlier == 0 {
                return SignerAnswer::Ignore;
            }
            self.answered_at = now;
            self.earlier -= 1;
            if self.earlier > 0 {
                return SignerAnswer::Ignore;
            }
            if !self.held {
                // Refused between sockets: the next one does not ask either.
                if let (Err(why), None) = (signed, &self.challenge) {
                    if !there || self.asked_anew {
                        self.unwilling = Some(why);
                    }
                }
                return SignerAnswer::Ignore;
            }
            self.held = false;
            if there && !self.asked_anew {
                self.asked_anew = signed.is_err();
                return SignerAnswer::Ask;
            }
            if signed.is_ok() {
                // In time, but for a challenge that is gone, and it has been
                // asked anew already.
                return self.give_up(Unsigned::Late);
            }
            // A refusal is the answer to this sign-in too.
        } else {
            self.answered_at = now;
            self.open = self.open.saturating_sub(1);
        }
        if matches!(self.state, SignIn::Accepted | SignIn::Confirming) {
            return SignerAnswer::Ignore;
        }
        let Err(why) = signed else {
            self.state = SignIn::Confirming;
            return SignerAnswer::Send;
        };
        if self.open > 0 {
            return SignerAnswer::Ignore;
        }
        if there && !self.asked_anew {
            self.asked_anew = true;
            return SignerAnswer::Ask;
        }
        self.give_up(why)
    }

    fn give_up(&mut self, why: Unsigned) -> SignerAnswer {
        self.state = self.failed(why);
        self.unwilling = Some(why);
        SignerAnswer::GiveUp
    }

    /// The relay accepted the sign-in.
    pub fn accepted(&mut self) {
        self.renewal = false;
        self.state = SignIn::Accepted;
        // The signer works. What it never answered was lost.
        self.unwilling = None;
        self.cued = false;
        self.asked_anew = false;
        self.earlier = 0;
        self.open = 0;
    }

    /// The handshake was given up on. A request the signer still holds keeps
    /// the waiting state, since its answer still counts.
    pub fn given_up(&mut self, fault: RelayFault) {
        if self.state == SignIn::Confirming {
            self.spent = true;
            self.state = match fault {
                _ if self.renewal => SignIn::RenewalFailed,
                RelayFault::Refused => SignIn::RelayRefused,
                RelayFault::Silent => SignIn::RelaySilent,
            };
        }
    }

    /// The member asks again at `now` (epoch ms).
    pub fn ask_again(&self, now: f64) -> AskAgain {
        match self.state {
            SignIn::Accepted | SignIn::Confirming => AskAgain::Wait,
            state if state.is_waiting() && now - self.asked_at < f64::from(ASK_AGAIN_AFTER_MS) => {
                AskAgain::Wait
            }
            _ if self.challenge.is_none() || self.spent => AskAgain::Reconnect,
            _ => AskAgain::Sign,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: Result<(), Unsigned> = Ok(());
    const NO: Result<(), Unsigned> = Err(Unsigned::Failed);

    fn challenged() -> SignInLedger {
        let mut l = SignInLedger::default();
        assert!(l.challenged("c1"));
        l
    }

    #[test]
    fn a_silent_extension_is_named_as_the_thing_being_waited_for() {
        let mut l = challenged();
        assert_eq!(l.state().notice(true), None, "nothing asked yet");
        l.asked(0.0);
        assert!(l.state().notice(true).unwrap().contains("extension"));
        // The stall bound releases held posts, but an answer still counts.
        l.given_up(RelayFault::Silent);
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        // A key held by this app is never waited for.
        assert_eq!(l.state().notice(false), None);
    }

    #[test]
    fn a_late_answer_still_signs_in() {
        let mut l = challenged();
        let e = l.asked(0.0);
        l.given_up(RelayFault::Silent);
        assert_eq!(l.answered(e, OK, 0.0), SignerAnswer::Send);
        l.accepted();
        assert_eq!(l.state().notice(true), None);
    }

    #[test]
    fn asking_again_after_a_refusal_can_sign_in() {
        let mut l = challenged();
        let e = l.asked(0.0);
        assert_eq!(l.answered(e, NO, 0.0), SignerAnswer::GiveUp);
        assert!(l.state().notice(true).is_some());
        assert_eq!(l.challenge(), Some("c1"), "the challenge is kept");
        assert_eq!(l.ask_again(1.0), AskAgain::Sign, "at once: none is open");
        let e = l.asked(1.0);
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        assert_eq!(l.answered(e, OK, 0.0), SignerAnswer::Send);
    }

    #[test]
    fn an_open_request_is_not_stacked_until_it_may_be_lost() {
        let mut l = challenged();
        l.asked(1_000.0);
        let limit = f64::from(ASK_AGAIN_AFTER_MS);
        assert_eq!(l.ask_again(1_000.0), AskAgain::Wait);
        assert_eq!(l.ask_again(999.0 + limit), AskAgain::Wait);
        assert_eq!(l.ask_again(1_000.0 + limit), AskAgain::Sign);
        l.asked(1_000.0 + limit);
        assert_eq!(l.ask_again(2_000.0 + limit), AskAgain::Wait, "again");
    }

    #[test]
    fn a_relay_that_did_not_accept_needs_a_new_socket() {
        for fault in [RelayFault::Refused, RelayFault::Silent] {
            let mut l = challenged();
            let e = l.asked(0.0);
            l.answered(e, OK, 0.0);
            assert_eq!(l.ask_again(0.0), AskAgain::Wait, "its answer is due");
            l.given_up(fault);
            assert_eq!(l.ask_again(0.0), AskAgain::Reconnect);
        }
        assert_eq!(
            SignInLedger::default().ask_again(0.0),
            AskAgain::Reconnect,
            "no challenge"
        );
    }

    #[test]
    fn of_two_open_requests_the_first_signature_wins() {
        let mut l = challenged();
        let (a, b) = (l.asked(0.0), l.asked(0.0));
        assert_eq!(
            l.answered(b, NO, 0.0),
            SignerAnswer::Ignore,
            "a is still open"
        );
        assert_eq!(l.answered(a, OK, 0.0), SignerAnswer::Send);

        let mut l = challenged();
        let (a, b) = (l.asked(0.0), l.asked(0.0));
        assert_eq!(l.answered(a, OK, 0.0), SignerAnswer::Send);
        assert_eq!(l.answered(b, OK, 0.0), SignerAnswer::Ignore, "sent once");
        l.accepted();
        assert_eq!(l.state(), SignIn::Accepted);
    }

    #[test]
    fn an_answer_to_an_earlier_socket_changes_nothing() {
        let mut l = challenged();
        let old = l.asked(0.0);
        l.reset();
        assert_eq!(l.challenge(), None);
        l.challenged("c2");
        let new = l.asked(0.0);
        assert_eq!(l.answered(old, OK, 0.0), SignerAnswer::Ignore);
        assert_eq!(l.answered(old, NO, 0.0), SignerAnswer::Ignore);
        assert_eq!(l.state(), SignIn::AwaitingSigner);
        assert_eq!(l.answered(new, OK, 0.0), SignerAnswer::Send);
    }

    #[test]
    fn each_failure_is_named_for_what_it_was() {
        let line = |why, fault: Option<RelayFault>| {
            let mut l = challenged();
            let e = l.asked(0.0);
            l.answered(e, why, 0.0);
            if let Some(fault) = fault {
                l.given_up(fault);
            }
            l.state().notice(true)
        };
        let has = |line: Option<&str>, words: &str| assert!(line.unwrap().contains(words));
        has(line(NO, None), "did not sign");
        has(line(Err(Unsigned::WrongAccount), None), "different account");
        has(line(Err(Unsigned::Invalid), None), "not a valid signature");
        has(line(OK, Some(RelayFault::Refused)), "relay did not accept");
        has(line(OK, Some(RelayFault::Silent)), "relay has not answered");
        assert_eq!(line(Err(Unsigned::NoSigner), None), None, "signed out");
    }

    #[test]
    fn a_page_out_of_time_says_the_sign_in_is_going_through() {
        assert_eq!(SignIn::Confirming.notice(true), None, "no banner for it");
        assert!(SignIn::Confirming
            .page_reason(true)
            .unwrap()
            .contains("Signing you in"));
        assert_eq!(SignIn::Accepted.page_reason(true), None);
        assert_eq!(
            SignIn::RelaySilent.page_reason(true),
            SignIn::RelaySilent.notice(true)
        );
    }

    #[test]
    fn a_new_challenge_once_signed_in_does_not_say_sections_cannot_load() {
        let mut l = challenged();
        let e = l.asked(0.0);
        l.answered(e, OK, 0.0);
        l.accepted();
        assert!(l.challenged("c2"));
        let e = l.asked(0.0);
        assert_eq!(l.state(), SignIn::Renewing);
        assert!(l.state().was_accepted());
        assert!(l.state().notice(true).unwrap().contains("stays"));
        assert_eq!(l.answered(e, NO, 0.0), SignerAnswer::GiveUp);
        assert_eq!(l.state(), SignIn::RenewalFailed);
        assert!(l.state().notice(true).unwrap().contains("stays"));
        // The button works: the new challenge can be signed again.
        assert_eq!(l.ask_again(0.0), AskAgain::Sign);
        let e = l.asked(0.0);
        assert_eq!(l.answered(e, OK, 0.0), SignerAnswer::Send);
        l.accepted();
        assert_eq!(l.state(), SignIn::Accepted);
    }

    #[test]
    fn a_repeated_challenge_keeps_the_answer_being_waited_for() {
        let mut l = challenged();
        let e = l.asked(0.0);
        assert!(!l.challenged("c1"), "already being answered");
        assert_eq!(l.answered(e, OK, 0.0), SignerAnswer::Send);
        assert!(!l.challenged("c1"), "the relay has the answer");
        l.accepted();
        assert!(l.challenged("c1"), "asked anew after accepting");
        assert!(l.is_renewal());
    }
}
