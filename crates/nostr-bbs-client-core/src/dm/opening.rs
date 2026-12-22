//! Opening private messages with a signer that may ask the member each time.
//!
//! A message is opened with the account's key. When the page holds that key,
//! this happens unseen as messages arrive. A browser extension may show a
//! prompt for every layer of every message, so there nothing is opened until
//! the member says so: arriving messages are held, the pages show how many
//! there are and what opening them may cost ([`use_open_messages_line`]), and
//! pressing the button opens them one at a time, stopping at the first the
//! extension does not open. NIP-07 has no call that opens several.
//!
//! Many extensions are set to answer without a prompt. The page cannot tell
//! those from the others, so it is the member's choice, per account and per
//! device ([`OpenMessagesLine::set_auto`]): with it on, held messages are
//! opened as they arrive, still one at a time. The first one refused, or not
//! answered within [`ANSWER_TIMEOUT_MS`], turns the choice off again, and
//! nothing more is asked until the member does something.
//!
//! What was opened stays in the page's memory, so another subscription or
//! another page asking for the same message costs no second prompt. Signing
//! out loads a new page, and a different account clears it.
//!
//! A held wrap may turn out to be a zone key or table traffic: that cannot be
//! seen from outside, so the count is of messages to open, not of mail.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::gift_wrap::{
    unwrap_gift_with_signer, SignerGiftWrapError, UnwrappedGift, KIND_GIFT_WRAP,
};
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::NostrEvent;

use crate::zone_crypto::key_check::{KeyCheck, Stage};

/// What opening a message gave.
#[derive(Clone)]
pub enum Opened {
    /// A gift wrap's contents.
    Gift(Rc<UnwrappedGift>),
    /// A legacy (kind 4) message's text.
    Legacy(Rc<str>),
}

/// Why there is nothing to show for a message.
#[derive(Clone, Debug)]
pub enum NotOpened {
    /// Held until the member asks. The caller is called again afterwards.
    Held,
    /// Not a message that can be shown.
    Failed(Rc<SignerGiftWrapError>),
}

type Outcome = Result<Opened, NotOpened>;
type Retry = Rc<dyn Fn()>;

struct Job {
    event: NostrEvent,
    /// The other party, for a legacy message.
    peer: String,
    signer: Rc<dyn Signer>,
}

struct Waiting {
    /// Requests the extension gets for it.
    requests: usize,
    retry: Vec<Retry>,
}

/// The messages held and those opened, for one account.
#[derive(Default)]
struct Book {
    account: String,
    held: KeyCheck<Job>,
    waiting: HashMap<String, Waiting>,
    done: HashMap<String, Outcome>,
    /// Our own copies of messages sent from this page.
    sent: HashSet<String>,
    /// The extension has no NIP-44, so it can open no wrap.
    no_nip44: bool,
    /// Something was held for this account, so its signer is an extension.
    extension: bool,
    /// The member's choice to open messages as they arrive.
    auto: bool,
    /// Why that choice was turned off here.
    turned_off: Option<Why>,
}

/// Why a run ended early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Refused,
    Unanswered,
}

impl Book {
    fn for_account(&mut self, account: &str) {
        if self.account != account {
            *self = Book {
                account: account.to_string(),
                auto: choice::load(account),
                ..Book::default()
            };
        }
    }

    /// Hold a message. Returns whether to open it without asking the member.
    fn hold(&mut self, job: Job, retry: Retry) -> bool {
        self.extension = true;
        let id = job.event.id.clone();
        // A wrap, then the seal in it; a legacy message has one layer.
        let requests = if job.event.kind == KIND_GIFT_WRAP {
            2
        } else {
            1
        };
        self.waiting
            .entry(id.clone())
            .or_insert_with(|| Waiting {
                requests,
                retry: Vec::new(),
            })
            .retry
            .push(retry);
        self.held.hold(&id, job);
        self.auto
    }

    /// The member's choice; a new one forgets why the last was turned off.
    fn set_auto(&mut self, on: bool) {
        self.auto = on;
        self.turned_off = None;
        choice::save(&self.account, on);
    }

    fn stop(&mut self, job: Job, why: Why) {
        self.held.not_opened(job);
        if self.auto {
            self.set_auto(false);
            self.turned_off = Some(why);
        }
    }

    /// The next message, unless the member turned the choice off during a run
    /// it started.
    fn take_next(&mut self, by_member: bool) -> Option<(String, Job)> {
        if !by_member && !self.auto {
            self.held.pause();
            return None;
        }
        self.held.take_next()
    }

    /// Record what opening `id` gave (`None`: no answer in time); returns who
    /// to tell. A signer that did not open it leaves it held and stops the run.
    fn settle(&mut self, id: &str, job: Job, outcome: Option<Outcome>) -> Vec<Retry> {
        let Some(outcome) = outcome else {
            self.stop(job, Why::Unanswered);
            return Vec::new();
        };
        if let Err(NotOpened::Failed(e)) = &outcome {
            if matches!(**e, SignerGiftWrapError::Signer(_)) {
                self.no_nip44 = super::signer_lacks_nip44(e);
                self.stop(job, Why::Refused);
                return Vec::new();
            }
        }
        self.held.opened();
        self.done.insert(id.to_string(), outcome);
        self.waiting.remove(id).map(|w| w.retry).unwrap_or_default()
    }

    fn status(&self) -> Status {
        Status {
            messages: self.waiting.len(),
            requests: self.waiting.values().map(|w| w.requests).sum(),
            stage: self.held.status().stage,
            no_nip44: self.no_nip44,
            extension: self.extension,
            auto: self.auto,
            turned_off: self.turned_off,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Status {
    messages: usize,
    requests: usize,
    stage: Stage,
    no_nip44: bool,
    extension: bool,
    auto: bool,
    turned_off: Option<Why>,
}

/// How long the extension may take over one message before the run stops: as
/// long as it gets to sign in to the relay.
pub const ANSWER_TIMEOUT_MS: i32 = crate::relay::sign_in::ASK_AGAIN_AFTER_MS;

/// The member's choice on this device, by account.
#[cfg(target_arch = "wasm32")]
mod choice {
    use gloo::storage::{LocalStorage, Storage};

    fn id(account: &str) -> String {
        format!("nostr_bbs_open_messages:v1:{account}")
    }
    pub fn load(account: &str) -> bool {
        LocalStorage::get::<bool>(id(account)).unwrap_or(false)
    }
    pub fn save(account: &str, on: bool) {
        if on {
            let _ = LocalStorage::set(id(account), true);
        } else {
            LocalStorage::delete(id(account));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod choice {
    use std::cell::RefCell;
    use std::collections::HashSet;

    thread_local!(static ON: RefCell<HashSet<String>> = RefCell::default());

    pub fn load(account: &str) -> bool {
        ON.with(|s| s.borrow().contains(account))
    }
    pub fn save(account: &str, on: bool) {
        ON.with(|s| {
            let mut s = s.borrow_mut();
            if on {
                s.insert(account.to_string());
            } else {
                s.remove(account);
            }
        });
    }
}

thread_local! {
    static BOOK: RefCell<Book> = RefCell::default();
    static STATUS: ArcRwSignal<Status> = ArcRwSignal::new(Status::default());
}

/// Change the book, then tell the pages if the status changed.
fn with_book<T>(f: impl FnOnce(&mut Book) -> T) -> T {
    let (out, status) = BOOK.with(|b| {
        let mut b = b.borrow_mut();
        let out = f(&mut b);
        (out, b.status())
    });
    STATUS.with(|s| {
        if s.get_untracked() != status {
            s.set(status);
        }
    });
    out
}

async fn ask(event: &NostrEvent, peer: &str, signer: &dyn Signer) -> Outcome {
    let failed = |e| NotOpened::Failed(Rc::new(e));
    if event.kind == KIND_GIFT_WRAP {
        unwrap_gift_with_signer(event, signer)
            .await
            .map(|g| Opened::Gift(Rc::new(g)))
            .map_err(failed)
    } else {
        signer
            .nip04_decrypt(peer, &event.content)
            .await
            .map(|t| Opened::Legacy(t.into()))
            .map_err(|e| failed(SignerGiftWrapError::Signer(e)))
    }
}

/// Open `event`, or hold it when `signer` may ask the member. `peer` is the
/// other party of a legacy message (unused for a gift wrap). `retry` runs
/// once a held message has been opened; asking again then gives the result.
pub async fn open(
    event: &NostrEvent,
    peer: &str,
    signer: &Rc<dyn Signer>,
    retry: impl Fn() + 'static,
) -> Outcome {
    if signer.raw_key_bytes().is_some() {
        return ask(event, peer, signer.as_ref()).await;
    }
    with_book(|b| {
        b.for_account(signer.public_key());
        if let Some(done) = b.done.get(&event.id) {
            return done.clone();
        }
        let now = b.hold(
            Job {
                event: event.clone(),
                peer: peer.to_string(),
                signer: signer.clone(),
            },
            Rc::new(retry),
        );
        if now {
            run_soon();
        }
        Err(NotOpened::Held)
    })
}

/// Start a run the member did not press the button for.
fn run_soon() {
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(open_held(false));
}

/// `wrap_id` is our own copy of a message sent from this page.
pub fn note_sent(account: &str, wrap_id: &str) {
    with_book(|b| {
        b.for_account(account);
        b.sent.insert(wrap_id.to_string());
    });
}

/// Whether [`note_sent`] was called for `wrap_id`.
pub fn sent_here(wrap_id: &str) -> bool {
    BOOK.with(|b| b.borrow().sent.contains(wrap_id))
}

async fn in_time(job: &Job) -> Option<Outcome> {
    let answer = ask(&job.event, &job.peer, job.signer.as_ref());
    #[cfg(target_arch = "wasm32")]
    return crate::zone_crypto::store::with_timeout(answer, ANSWER_TIMEOUT_MS).await;
    #[cfg(not(target_arch = "wasm32"))]
    Some(answer.await)
}

/// Open the held messages, one at a time, until one is not opened. One run at
/// a time; messages that arrive meanwhile join it.
async fn open_held(by_member: bool) {
    if !with_book(|b| (by_member || b.auto) && b.held.start()) {
        return;
    }
    let account = BOOK.with(|b| b.borrow().account.clone());
    while let Some((id, job)) = with_book(|b| b.take_next(by_member)) {
        let outcome = in_time(&job).await;
        let retry = with_book(|b| (b.account == account).then(|| b.settle(&id, job, outcome)));
        let Some(retry) = retry else {
            return; // another account's page now
        };
        for f in retry {
            f();
        }
    }
}

/// The button that opens the held messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Button {
    /// The label, which says what it may cost.
    pub label: String,
    /// Whether pressing it does something.
    pub can_ask: bool,
}

/// The line as it reads now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The explanation; empty when there is nothing to say.
    pub text: String,
    /// The button, while messages are held.
    pub button: Option<Button>,
    /// Whether messages are opened as they arrive: the state of the switch.
    pub auto: bool,
}

/// The label of the switch.
pub const AUTO_LABEL: &str = "Open new messages automatically on this device";

fn shown(s: Status) -> Option<Shown> {
    if !s.extension {
        return None;
    }
    let messages = match s.messages {
        1 => "1 private message".to_string(),
        n => format!("{n} private messages"),
    };
    let times = match s.requests {
        1 => "once".to_string(),
        n => format!("up to {n} times"),
    };
    let them = if s.messages == 1 { "it" } else { "them" };
    let mut text = match s.stage {
        _ if s.messages == 0 => String::new(),
        Stage::Offered => {
            format!("{messages} to open. Your signing extension has to open each one.")
        }
        Stage::Running => {
            "Opening your messages. Your signing extension may ask you about each one.".to_string()
        }
        Stage::Stopped if s.no_nip44 => format!("{messages} not opened. Your signing extension doesn't support NIP-44 encryption, which they need. Update it, or sign in with a key kept on this device."),
        Stage::Stopped => format!("{messages} not opened. Your signing extension may be locked, or the request was refused."),
    };
    if let Some(why) = s.turned_off {
        let why = match why {
            Why::Refused => "your signing extension did not open a message",
            Why::Unanswered => "your signing extension did not answer",
        };
        text.push_str(&format!(
            " Opening new messages automatically was turned off, because {why}."
        ));
    }
    Some(Shown {
        text: text.trim_start().to_string(),
        button: (s.messages > 0).then(|| match s.stage {
            Stage::Running => Button {
                label: format!("Opening, {} left", s.messages),
                can_ask: false,
            },
            _ => Button {
                label: format!("Open {them} (may ask your extension {times})"),
                can_ask: true,
            },
        }),
        auto: s.auto,
    })
}

/// The line for the message pages. See [`use_open_messages_line`].
#[derive(Clone, Copy)]
pub struct OpenMessagesLine {
    /// The line, or `None` for an account whose key the page holds.
    pub shown: Memo<Option<Shown>>,
}

impl OpenMessagesLine {
    /// Open the held messages. Does nothing while that runs.
    pub fn open(self) {
        wasm_bindgen_futures::spawn_local(open_held(true));
    }

    /// The member's choice to open messages as they arrive, for this account
    /// on this device. Turning it on opens those held now.
    pub fn set_auto(self, on: bool) {
        with_book(|b| b.set_auto(on));
        if on {
            self.open();
        }
    }
}

/// Follow the held messages for the current component.
pub fn use_open_messages_line() -> OpenMessagesLine {
    let status = STATUS.with(Clone::clone);
    OpenMessagesLine {
        shown: Memo::new(move |_| shown(status.get())),
    }
}

/// How many messages wait to be opened, for a count beside the link to them.
pub fn use_held_count() -> Memo<u32> {
    let status = STATUS.with(Clone::clone);
    Memo::new(move |_| u32::try_from(status.get().messages).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use futures::executor::block_on;
    use nostr_bbs_core::gift_wrap::gift_wrap_with_signer;
    use nostr_bbs_core::keys::generate_keypair;
    use nostr_bbs_core::signer::{PrfSigner, SignerError};
    use nostr_bbs_core::UnsignedEvent;
    use std::cell::Cell;

    /// Stands in for an extension: keeps the key to itself, counts what it is
    /// asked, and refuses from the `refuse_from`th request on.
    struct Extension {
        key: PrfSigner,
        asked: Rc<Cell<usize>>,
        refuse_from: Rc<Cell<usize>>,
    }

    #[async_trait(?Send)]
    impl Signer for Extension {
        fn public_key(&self) -> &str {
            self.key.public_key()
        }
        async fn sign_event(&self, u: UnsignedEvent) -> Result<NostrEvent, SignerError> {
            self.key.sign_event(u).await
        }
        async fn nip44_encrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            self.key.nip44_encrypt(p, t).await
        }
        async fn nip44_decrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            self.asked.set(self.asked.get() + 1);
            if self.asked.get() >= self.refuse_from.get() {
                return Err(SignerError::SigningFailed("refused".into()));
            }
            self.key.nip44_decrypt(p, t).await
        }
        async fn nip04_encrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            self.key.nip04_encrypt(p, t).await
        }
        async fn nip04_decrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            self.asked.set(self.asked.get() + 1);
            self.key.nip04_decrypt(p, t).await
        }
    }

    struct Setup {
        signer: Rc<dyn Signer>,
        asked: Rc<Cell<usize>>,
        refuse_from: Rc<Cell<usize>>,
        told: Rc<Cell<usize>>,
    }

    fn extension() -> Setup {
        let (asked, refuse_from) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(usize::MAX)));
        Setup {
            signer: Rc::new(Extension {
                key: PrfSigner::new(generate_keypair().unwrap()),
                asked: asked.clone(),
                refuse_from: refuse_from.clone(),
            }),
            asked,
            refuse_from,
            told: Rc::default(),
        }
    }

    impl Setup {
        fn mail(&self, text: &str) -> NostrEvent {
            let from = PrfSigner::new(generate_keypair().unwrap());
            block_on(gift_wrap_with_signer(&from, self.signer.public_key(), text)).unwrap()
        }
        fn open(&self, ev: &NostrEvent) -> Outcome {
            let told = self.told.clone();
            block_on(open(ev, "", &self.signer, move || told.set(told.get() + 1)))
        }
        fn status(&self) -> (usize, usize, Stage) {
            let s = BOOK.with(|b| b.borrow().status());
            (s.messages, s.requests, s.stage)
        }
    }

    fn text(o: Outcome) -> String {
        match o {
            Ok(Opened::Gift(g)) => g.rumor.content.clone(),
            Ok(Opened::Legacy(t)) => t.to_string(),
            Err(e) => panic!("{e:?}"),
        }
    }

    #[test]
    fn a_key_in_the_page_opens_at_once() {
        let me: Rc<dyn Signer> = Rc::new(PrfSigner::new(generate_keypair().unwrap()));
        let from = PrfSigner::new(generate_keypair().unwrap());
        let ev = block_on(gift_wrap_with_signer(&from, me.public_key(), "hi")).unwrap();
        assert_eq!(text(block_on(open(&ev, "", &me, || {}))), "hi");
        assert_eq!(BOOK.with(|b| b.borrow().status()), Status::default());
    }

    #[test]
    fn an_extension_is_asked_for_nothing_until_the_member_says_so() {
        let s = extension();
        let mail = [s.mail("a"), s.mail("b"), s.mail("c")];
        for ev in mail.iter().chain(&mail) {
            assert!(matches!(s.open(ev), Err(NotOpened::Held)));
        }
        assert_eq!(s.asked.get(), 0);
        assert_eq!(s.status(), (3, 6, Stage::Offered));
        block_on(open_held(true));
        assert_eq!(s.asked.get(), 6);
        assert_eq!(s.told.get(), 6, "every caller, for each message");
        assert_eq!(s.status(), (0, 0, Stage::Offered));
        // A second subscription or page costs nothing more.
        assert_eq!(text(s.open(&mail[1])), "b");
        assert_eq!(s.asked.get(), 6);
    }

    #[test]
    fn the_first_refusal_stops_the_run_and_the_rest_wait() {
        let s = extension();
        let mail = [s.mail("a"), s.mail("b"), s.mail("c")];
        for ev in &mail {
            let _ = s.open(ev);
        }
        s.refuse_from.set(3);
        block_on(open_held(true));
        assert_eq!(s.asked.get(), 3, "one message, then one refusal");
        assert_eq!(s.status(), (2, 4, Stage::Stopped));
        s.refuse_from.set(usize::MAX);
        block_on(open_held(true));
        assert_eq!(s.asked.get(), 7);
        assert_eq!(s.status().0, 0);
        assert_eq!(text(s.open(&mail[0])), "a");
    }

    #[test]
    fn a_wrap_that_is_no_message_is_asked_about_once() {
        let s = extension();
        let mut ev = s.mail("a");
        ev.sig = "0".repeat(128);
        let _ = s.open(&ev);
        block_on(open_held(true));
        assert!(matches!(s.open(&ev), Err(NotOpened::Failed(_))));
        assert_eq!((s.asked.get(), s.status().0), (0, 0));
    }

    #[test]
    fn a_legacy_message_costs_one_request() {
        let s = extension();
        let from = PrfSigner::new(generate_keypair().unwrap());
        let content = block_on(from.nip04_encrypt(s.signer.public_key(), "old")).unwrap();
        let ev = NostrEvent {
            kind: 4,
            content,
            ..s.mail("x")
        };
        let peer = from.public_key().to_string();
        assert!(block_on(open(&ev, &peer, &s.signer, || {})).is_err());
        assert_eq!(s.status(), (1, 1, Stage::Offered));
        block_on(open_held(true));
        assert_eq!(text(block_on(open(&ev, &peer, &s.signer, || {}))), "old");
        assert_eq!(s.asked.get(), 1);
    }

    #[test]
    fn another_account_starts_with_nothing_held_or_opened() {
        let (a, b) = (extension(), extension());
        let ev = a.mail("for a");
        let _ = a.open(&ev);
        note_sent(a.signer.public_key(), "w");
        assert!(sent_here("w"));
        let _ = b.open(&b.mail("for b"));
        assert_eq!(b.status().0, 1);
        assert!(!sent_here("w"));
        block_on(open_held(true));
        assert_eq!((a.asked.get(), b.asked.get()), (0, 2));
    }

    impl Setup {
        fn choose(&self, on: bool) {
            with_book(|b| {
                b.for_account(self.signer.public_key());
                b.set_auto(on);
            });
        }
        fn auto(&self) -> (bool, Option<Why>, bool) {
            let s = BOOK.with(|b| b.borrow().status());
            (s.auto, s.turned_off, choice::load(self.signer.public_key()))
        }
    }

    #[test]
    fn nothing_opens_by_itself_until_that_is_chosen() {
        let s = extension();
        let _ = s.open(&s.mail("a"));
        assert_eq!(s.auto(), (false, None, false));
        block_on(open_held(false));
        assert_eq!((s.asked.get(), s.status().0), (0, 1));
        s.choose(true);
        block_on(open_held(false));
        assert_eq!((s.asked.get(), s.status().0), (2, 0));
        // Remembered: the next page of this account starts with it on.
        BOOK.with(|b| *b.borrow_mut() = Book::default());
        let _ = s.open(&s.mail("b"));
        assert_eq!(s.auto(), (true, None, true));
        block_on(open_held(false));
        assert_eq!((s.asked.get(), s.status().0), (4, 0));
    }

    #[test]
    fn the_choice_is_one_accounts_own() {
        let (a, b) = (extension(), extension());
        a.choose(true);
        let _ = b.open(&b.mail("x"));
        assert_eq!(b.auto(), (false, None, false));
        assert!(choice::load(a.signer.public_key()));
    }

    #[test]
    fn a_locked_extension_is_asked_once_and_the_choice_goes_off() {
        let s = extension();
        s.choose(true);
        for t in ["a", "b", "c"] {
            let _ = s.open(&s.mail(t));
        }
        s.refuse_from.set(1);
        block_on(open_held(false));
        assert_eq!(s.asked.get(), 1);
        assert_eq!(s.auto(), (false, Some(Why::Refused), false));
        assert_eq!(
            s.status(),
            (3, 6, Stage::Stopped),
            "it says they were not opened"
        );
        // More mail, and nothing more is asked without the member.
        let _ = s.open(&s.mail("d"));
        block_on(open_held(false));
        assert_eq!(s.asked.get(), 1);
        // Opening by hand works and leaves the choice off, and the reason up.
        s.refuse_from.set(usize::MAX);
        block_on(open_held(true));
        assert_eq!((s.asked.get(), s.status().0), (9, 0));
        assert_eq!(s.auto(), (false, Some(Why::Refused), false));
        s.choose(true);
        assert_eq!(s.auto(), (true, None, true));
    }

    #[test]
    fn no_answer_turns_the_choice_off_too() {
        let s = extension();
        s.choose(true);
        let _ = s.open(&s.mail("a"));
        assert!(with_book(|b| b.held.start()));
        let (id, job) = with_book(|b| b.take_next(false)).unwrap();
        assert!(with_book(|b| b.settle(&id, job, None)).is_empty());
        assert_eq!(s.auto(), (false, Some(Why::Unanswered), false));
        assert_eq!(s.status(), (1, 2, Stage::Stopped));
    }

    #[test]
    fn turning_the_choice_off_ends_the_run_it_started() {
        let s = extension();
        s.choose(true);
        for t in ["a", "b"] {
            let _ = s.open(&s.mail(t));
        }
        assert!(with_book(|b| b.held.start()));
        let (id, job) = with_book(|b| b.take_next(false)).unwrap();
        s.choose(false);
        let out = block_on(ask(&job.event, "", job.signer.as_ref()));
        with_book(|b| b.settle(&id, job, Some(out)));
        assert!(with_book(|b| b.take_next(false)).is_none());
        assert_eq!(s.status(), (1, 2, Stage::Offered));
        assert_eq!(s.auto(), (false, None, false));
    }

    #[test]
    fn the_line_says_how_many_and_what_it_may_cost() {
        let s = |messages, requests, stage| Status {
            messages,
            requests,
            stage,
            extension: true,
            ..Status::default()
        };
        let label = |st| shown(st).unwrap().button.unwrap().label;
        assert_eq!(shown(Status::default()), None, "a key in the page");
        let l = shown(s(3, 6, Stage::Offered)).unwrap();
        assert!(l.text.starts_with("3 private messages to open."));
        assert_eq!(
            label(s(3, 6, Stage::Offered)),
            "Open them (may ask your extension up to 6 times)"
        );
        assert_eq!(
            label(s(1, 1, Stage::Offered)),
            "Open it (may ask your extension once)"
        );
        let running = shown(s(2, 4, Stage::Running)).unwrap();
        assert!(!running.button.unwrap().can_ask);
        let stopped = shown(s(2, 4, Stage::Stopped)).unwrap();
        assert!(stopped.text.contains("refused") && stopped.button.unwrap().can_ask);
        let old = Status {
            no_nip44: true,
            ..s(2, 4, Stage::Stopped)
        };
        assert!(shown(old).unwrap().text.contains("NIP-44"));
        // Nothing held: the switch stays, and so does why it went off.
        let off = Status {
            turned_off: Some(Why::Unanswered),
            ..s(0, 0, Stage::Offered)
        };
        let off = shown(off).unwrap();
        assert_eq!(off.button, None);
        assert_eq!(off.text, "Opening new messages automatically was turned off, because your signing extension did not answer.");
    }
}
