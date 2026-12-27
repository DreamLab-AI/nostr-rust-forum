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
//! opened as they arrive, still one at a time. The first refusal, or no
//! answer within [`ANSWER_TIMEOUT_MS`], turns the choice off again, and
//! nothing more is asked until the member does something.
//!
//! An extension reports a refusal and a message it cannot decrypt in words of
//! its own, which say too little to tell them apart. So after a failure it is
//! asked for one more thing: a short text encrypted to the member here, which
//! any working extension opens. If it does, the message is at fault: it is set
//! aside and the run goes on. If not, that is a refusal. An extension that is
//! missing or fails for a reason of its own fails the test as well, and
//! counts as a refusal, because the next message would fare no better.
//!
//! The text is sent through NIP-44 whatever the message was, since that is
//! what nearly every message needs: an extension that refuses only the older
//! NIP-04 still works. One without NIP-44 gets it through NIP-04. It can open
//! no gift wrap, so those are set aside for as long as the page is open and
//! the rest of the run goes on.
//!
//! Messages set aside are remembered on the device (ids only), are not
//! counted with the others and are tried again only when the member asks for
//! that.
//!
//! What was opened stays in the page's memory, so another subscription or
//! another page asking for the same message costs no second prompt. Signing
//! out loads a new page, and a different account clears it.
//!
//! The zone-key sync looks at the same messages, since a key grant looks like
//! any other until it is open. It asks through here too ([`open_for_keys`]),
//! so one opening serves both. What the extension returned for each layer is
//! kept, and each reader unwraps the message with that, through
//! the same checks as with a key in the page.
//!
//! A held wrap may turn out to be a zone key or table traffic: that cannot be
//! seen from outside, so the count is of messages to open, not of mail.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use async_trait::async_trait;
use leptos::prelude::*;
use nostr_bbs_core::gift_wrap::{
    unwrap_gift_with_signer, SignerGiftWrapError, UnwrappedGift, KIND_GIFT_WRAP,
};
use nostr_bbs_core::keys::generate_keypair;
use nostr_bbs_core::signer::{PrfSigner, Signer, SignerError};
use nostr_bbs_core::{NostrEvent, UnsignedEvent};
use serde::{Deserialize, Serialize};

use crate::zone_crypto::key_check::{self, KeyCheck, Stage};
use crate::zone_crypto::sign_out;

/// The kind of the seal inside a gift wrap (NIP-59).
const KIND_SEAL: u64 = 13;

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

/// A signer that keeps what the extension returned for each layer it opened,
/// and answers with that when asked again. Once sealed it asks nothing more:
/// a layer it does not have is an error.
struct Layers {
    inner: Rc<dyn Signer>,
    /// By the layer's sender and ciphertext.
    text: RefCell<HashMap<(String, String), String>>,
    sealed: Cell<bool>,
}

impl Layers {
    fn new(inner: Rc<dyn Signer>) -> Rc<Self> {
        Rc::new(Self {
            inner,
            text: RefCell::default(),
            sealed: Cell::new(false),
        })
    }
}

#[async_trait(?Send)]
impl Signer for Layers {
    fn public_key(&self) -> &str {
        self.inner.public_key()
    }
    async fn sign_event(&self, unsigned: UnsignedEvent) -> Result<NostrEvent, SignerError> {
        self.inner.sign_event(unsigned).await
    }
    async fn nip44_encrypt(&self, to: &str, text: &str) -> Result<String, SignerError> {
        self.inner.nip44_encrypt(to, text).await
    }
    async fn nip44_decrypt(&self, from: &str, sealed: &str) -> Result<String, SignerError> {
        let layer = (from.to_string(), sealed.to_string());
        let known = self.text.borrow().get(&layer).cloned();
        if let Some(text) = known {
            return Ok(text);
        }
        if self.sealed.get() {
            return Err(SignerError::KeyUnavailable(
                "this layer was not opened".to_string(),
            ));
        }
        let text = self.inner.nip44_decrypt(from, sealed).await?;
        self.text.borrow_mut().insert(layer, text.clone());
        Ok(text)
    }
    async fn nip04_encrypt(&self, to: &str, text: &str) -> Result<String, SignerError> {
        self.inner.nip04_encrypt(to, text).await
    }
    async fn nip04_decrypt(&self, from: &str, text: &str) -> Result<String, SignerError> {
        self.inner.nip04_decrypt(from, text).await
    }
}

/// `signer`, keeping each layer it opens so that none is asked about twice.
pub fn remembering(signer: Rc<dyn Signer>) -> Rc<dyn Signer> {
    Layers::new(signer)
}

struct Job {
    event: NostrEvent,
    /// The other party, for a legacy message.
    peer: String,
    signer: Rc<Layers>,
}

struct Waiting {
    /// Requests the extension gets for it.
    requests: usize,
    /// The message list's readers; none for a message only the key sync
    /// wants.
    mail: Vec<Retry>,
    /// The key sync, the latest time it asked.
    keys: Option<Retry>,
    /// Someone sees it for the first time. A message the key sync dealt with
    /// before and only looks at again is not opened by the switch.
    fresh: bool,
}

/// Who wants a held message.
enum Reader {
    Mail(Retry),
    Keys { again: bool, retry: Retry },
}

/// What a run opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Run {
    /// The member asked for their messages.
    Mail,
    /// The member asked for their keys.
    Keys,
    /// New messages, by the member's standing choice.
    Auto,
}

impl Run {
    fn wants(self, w: &Waiting) -> bool {
        match self {
            Run::Mail => !w.mail.is_empty(),
            Run::Keys => w.keys.is_some(),
            Run::Auto => w.fresh,
        }
    }
}

struct Done {
    outcome: Outcome,
    layers: Rc<Layers>,
}

/// What asking for one message gave.
enum Answer {
    /// Opened, or it is not a message to show.
    Done(Outcome),
    /// The extension works and cannot open this one.
    Damaged,
    /// The extension has no NIP-44, which this one needs.
    Unsupported,
    Refused,
    Unanswered,
}

/// A message that was not opened, by its event id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    id: String,
    /// When, in Unix seconds.
    at: u64,
    /// Set aside. Otherwise it went unanswered once: it is tried last, and
    /// set aside if that happens again.
    aside: bool,
}

/// The messages an account's extension did not open on this device, oldest
/// first. An entry goes when the message is opened after all, when it is
/// older than [`Marks::MAX_AGE_SECS`], or when there are too many.
#[derive(Default)]
struct Marks(Vec<Mark>);

impl Marks {
    const MAX: usize = 500;
    const MAX_AGE_SECS: u64 = 90 * 24 * 60 * 60;

    fn load(account: &str) -> Self {
        let mut marks = Self(marks_store::load(account));
        let now = now_secs();
        marks
            .0
            .retain(|m| now.saturating_sub(m.at) < Self::MAX_AGE_SECS);
        marks
    }

    fn get(&self, id: &str) -> Option<&Mark> {
        self.0.iter().find(|m| m.id == id)
    }

    /// Record `id`, or forget it (`None`). Read again first: another tab may
    /// have added its own.
    fn set(&mut self, account: &str, id: &str, aside: Option<bool>) {
        if aside.is_none() && self.get(id).is_none() {
            return;
        }
        *self = Self::load(account);
        self.0.retain(|m| m.id != id);
        if let Some(aside) = aside {
            self.0.push(Mark {
                id: id.to_string(),
                at: now_secs(),
                aside,
            });
        }
        let over = self.0.len().saturating_sub(Self::MAX);
        self.0.drain(..over);
        marks_store::save(account, &self.0);
    }
}

/// The messages held and those opened, for one account.
#[derive(Default)]
struct Book {
    account: String,
    held: KeyCheck<Job>,
    /// Every message not dealt with: held, being opened, or set aside.
    waiting: HashMap<String, Waiting>,
    /// Those set aside: damaged, or not for this extension.
    aside: BTreeMap<String, Job>,
    marks: Marks,
    done: HashMap<String, Done>,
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
    /// A run the member started is on, the extras at its end included.
    pressed: bool,
    /// What the last such run could not do.
    extra_failed: Option<Extra>,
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
                marks: Marks::load(account),
                ..Book::default()
            };
        }
    }

    /// Hold a message. Returns whether to open it without asking the member.
    fn hold(&mut self, job: Job, reader: Reader) -> bool {
        self.extension = true;
        self.refresh_auto();
        let id = job.event.id.clone();
        // A wrap, then the seal in it; a legacy message has one layer.
        let requests = if job.event.kind == KIND_GIFT_WRAP {
            2
        } else {
            1
        };
        if !self.waiting.contains_key(&id) {
            match self.marks.get(&id).map(|m| m.aside) {
                Some(true) => {
                    self.aside.insert(id.clone(), job);
                }
                Some(false) => self.held.hold_last(&id, job),
                None => self.held.hold(&id, job),
            }
        }
        let open = !self.aside.contains_key(&id);
        let waiting = self.waiting.entry(id).or_insert_with(|| Waiting {
            requests,
            mail: Vec::new(),
            keys: None,
            fresh: false,
        });
        match reader {
            Reader::Mail(retry) => {
                waiting.mail.push(retry);
                waiting.fresh = true;
            }
            Reader::Keys { again, retry } => {
                waiting.keys = Some(retry);
                waiting.fresh |= !again;
            }
        }
        self.auto && waiting.fresh && open
    }

    fn set_aside(&mut self, id: &str, job: Job) {
        self.held.opened();
        self.aside.insert(id.to_string(), job);
    }

    /// Read the member's choice again: another tab may have changed it.
    fn refresh_auto(&mut self) {
        self.auto = choice::load(&self.account);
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
    /// it started, or a sign-out has begun.
    fn take_next(&mut self, run: Run) -> Option<(String, Job)> {
        self.refresh_auto();
        if sign_out::has_begun() || (run == Run::Auto && !self.auto) {
            self.held.pause();
            return None;
        }
        let waiting = &self.waiting;
        self.held
            .take_next(|id| waiting.get(id).is_some_and(|w| run.wants(w)))
    }

    /// Start a run if there is something for it to open. When nothing else is
    /// left, the button for messages is for those set aside.
    fn start(&mut self, run: Run) -> bool {
        self.refresh_auto();
        if run == Run::Mail && self.wanted(run, false).next().is_none() {
            for (id, job) in std::mem::take(&mut self.aside) {
                self.held.hold(&id, job);
            }
        }
        (run != Run::Auto || self.auto)
            && self.wanted(run, false).next().is_some()
            && self.held.start()
    }

    /// Record what asking for `id` gave; returns who to tell. A refusal or no
    /// answer leaves it held and stops the run.
    fn settle(&mut self, id: &str, job: Job, answer: Answer) -> Vec<Retry> {
        match answer {
            Answer::Done(outcome) => {
                self.marks.set(&self.account, id, None);
                self.held.opened();
                if job.event.kind == KIND_GIFT_WRAP && outcome.is_ok() {
                    self.no_nip44 = false;
                }
                let layers = job.signer;
                layers.sealed.set(true);
                self.done.insert(id.to_string(), Done { outcome, layers });
                return self
                    .waiting
                    .remove(id)
                    .map(|w| w.mail.into_iter().chain(w.keys).collect())
                    .unwrap_or_default();
            }
            Answer::Damaged => {
                self.marks.set(&self.account, id, Some(true));
                self.set_aside(id, job);
            }
            // Not remembered: another extension may open it.
            Answer::Unsupported => {
                self.no_nip44 = true;
                self.set_aside(id, job);
            }
            Answer::Refused => self.stop(job, Why::Refused),
            // Once is the extension's silence; the same message twice may be
            // the message, which must not turn the choice off each time.
            Answer::Unanswered if self.marks.get(id).is_some() => {
                self.marks.set(&self.account, id, Some(true));
                self.set_aside(id, job);
                self.held.pause();
            }
            Answer::Unanswered => {
                self.marks.set(&self.account, id, Some(false));
                self.stop(job, Why::Unanswered);
            }
        }
        Vec::new()
    }

    /// The messages `run` would open; `aside`: of those set aside.
    fn wanted(&self, run: Run, aside: bool) -> impl Iterator<Item = &Waiting> {
        self.waiting
            .iter()
            .filter(move |(id, w)| run.wants(w) && self.aside.contains_key(*id) == aside)
            .map(|(_, w)| w)
    }

    fn status(&self) -> Status {
        let cost = |aside| {
            self.wanted(Run::Mail, aside)
                .map(|w| w.requests)
                .sum::<usize>()
        };
        // Without NIP-44 the extension is not even asked for a gift wrap.
        let unasked: usize = match self.no_nip44 {
            false => 0,
            true => self
                .aside
                .iter()
                .filter(|(_, job)| job.event.kind == KIND_GIFT_WRAP)
                .filter_map(|(id, _)| self.waiting.get(id))
                .filter(|w| Run::Mail.wants(w))
                .map(|w| w.requests)
                .sum(),
        };
        Status {
            messages: self.wanted(Run::Mail, false).count(),
            requests: cost(false),
            aside: self.wanted(Run::Mail, true).count(),
            aside_requests: cost(true) - unasked,
            for_keys: self.wanted(Run::Keys, false).count(),
            stage: if self.pressed {
                Stage::Running
            } else {
                self.held.status().stage
            },
            extras: extras_cost(&self.account),
            extra_failed: self.extra_failed,
            no_nip44: self.no_nip44,
            extension: self.extension,
            auto: self.auto,
            turned_off: self.turned_off,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Status {
    /// Messages to open, without those set aside.
    messages: usize,
    requests: usize,
    aside: usize,
    aside_requests: usize,
    /// Messages the key sync waits for, without those set aside.
    for_keys: usize,
    /// Requests for what a run does after the messages.
    extras: Extras,
    extra_failed: Option<Extra>,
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

    const PREFIX: &str = "nostr_bbs_open_messages:v1:";

    fn id(account: &str) -> String {
        format!("{PREFIX}{account}")
    }
    /// Show a change made in another tab, once per page.
    pub fn follow_other_tabs() {
        thread_local!(static FOLLOWED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        if !FOLLOWED.replace(true) {
            crate::utils::on_cross_tab_storage_prefix_write(PREFIX, || {
                super::with_book(super::Book::refresh_auto)
            });
        }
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

#[cfg(target_arch = "wasm32")]
use crate::stores::deletion_sync::now_secs;

#[cfg(not(target_arch = "wasm32"))]
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The marks on this device, by account.
#[cfg(target_arch = "wasm32")]
mod marks_store {
    use gloo::storage::{LocalStorage, Storage};

    fn id(account: &str) -> String {
        format!("nostr_bbs_unopened_messages:v1:{account}")
    }
    pub(super) fn load(account: &str) -> Vec<super::Mark> {
        LocalStorage::get(id(account)).unwrap_or_default()
    }
    pub(super) fn save(account: &str, marks: &[super::Mark]) {
        if marks.is_empty() {
            LocalStorage::delete(id(account));
        } else {
            let _ = LocalStorage::set(id(account), marks);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod marks_store {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local!(static MARKS: RefCell<HashMap<String, Vec<super::Mark>>> = RefCell::default());

    pub(super) fn load(account: &str) -> Vec<super::Mark> {
        MARKS.with(|m| m.borrow().get(account).cloned().unwrap_or_default())
    }
    pub(super) fn save(account: &str, marks: &[super::Mark]) {
        MARKS.with(|m| m.borrow_mut().insert(account.to_string(), marks.to_vec()));
    }
}

thread_local! {
    static BOOK: RefCell<Book> = RefCell::default();
    static STATUS: ArcRwSignal<Status> = ArcRwSignal::new(Status::default());
    static OFFERS: RefCell<Vec<Offer>> = RefCell::default();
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
            return done.outcome.clone();
        }
        let now = b.hold(
            Job {
                event: event.clone(),
                peer: peer.to_string(),
                signer: Layers::new(signer.clone()),
            },
            Reader::Mail(Rc::new(retry)),
        );
        if now {
            run_soon();
        }
        Err(NotOpened::Held)
    })
}

/// The key sync's way to a gift wrap addressed to an extension's account: a
/// signer that opens `event` from what the extension returned before, without
/// asking it, or `None` while the wrap waits to be opened. `retry` then runs
/// once it has been; a later call replaces it. `again` marks a wrap that was
/// dealt with before: the switch leaves it alone, the member can ask for it.
pub fn open_for_keys(
    event: &NostrEvent,
    signer: &Rc<dyn Signer>,
    again: bool,
    retry: impl Fn() + 'static,
) -> Option<Rc<dyn Signer>> {
    let retry = Rc::new(retry);
    layers_or_hold(event, signer, Reader::Keys { again, retry })
}

fn layers_or_hold(
    event: &NostrEvent,
    signer: &Rc<dyn Signer>,
    reader: Reader,
) -> Option<Rc<dyn Signer>> {
    with_book(|b| {
        b.for_account(signer.public_key());
        if let Some(done) = b.done.get(&event.id) {
            return Some(done.layers.clone() as Rc<dyn Signer>);
        }
        let now = b.hold(
            Job {
                event: event.clone(),
                peer: String::new(),
                signer: Layers::new(signer.clone()),
            },
            reader,
        );
        if now {
            run_soon();
        }
        None
    })
}

/// As [`open`], for a reader that unwraps the message itself: a signer that
/// opens `event` without asking, or `None` while it waits. A page that uses
/// this shows the line for the message pages, or nothing would open.
pub fn open_for_reader(
    event: &NostrEvent,
    signer: &Rc<dyn Signer>,
    retry: impl Fn() + 'static,
) -> Option<Rc<dyn Signer>> {
    if signer.raw_key_bytes().is_some() {
        return Some(signer.clone());
    }
    layers_or_hold(event, signer, Reader::Mail(Rc::new(retry)))
}

/// A signer that opens the wrap `id` without asking, if `account` had it
/// opened on this page.
pub fn opened_before(account: &str, id: &str) -> Option<Rc<dyn Signer>> {
    BOOK.with(|b| {
        let b = b.borrow();
        let done = b.done.get(id).filter(|_| b.account == account)?;
        Some(done.layers.clone() as Rc<dyn Signer>)
    })
}

/// Whether the wrap `id` was set aside on this device, because `account`'s
/// extension could not open it.
pub fn set_aside_before(account: &str, id: &str) -> bool {
    Marks::load(account).get(id).is_some_and(|m| m.aside)
}

/// The messages the key sync waits for, and where the run is. Reactive.
pub fn key_check_status() -> key_check::Status {
    let s = STATUS.with(Clone::clone).get();
    key_check::Status {
        left: s.for_keys,
        extras: s.extras.total(),
        stage: s.stage,
    }
}

/// Whether the key sync waits for a message that was not set aside. Not
/// reactive.
pub fn keys_wait() -> bool {
    BOOK.with(|b| b.borrow().wanted(Run::Keys, false).next().is_some())
}

/// The member asked for their keys: open the messages the key sync waits for.
pub fn check_keys() {
    crate::utils::host::spawn_local(press(Run::Keys));
}

/// The member pressed the button for messages.
#[cfg(test)]
pub(crate) async fn open_for_tests() {
    press(Run::Mail).await;
}

/// The member's switch, for `account`.
#[cfg(test)]
pub(crate) fn set_auto_for_tests(account: &str, on: bool) {
    with_book(|b| {
        b.for_account(account);
        b.set_auto(on);
    });
}

/// Set the wrap `id` aside for `account`, as a failure does.
#[cfg(test)]
pub(crate) fn set_aside_for_tests(account: &str, id: &str) {
    Marks::load(account).set(account, id, Some(true));
}

/// Start a run the member did not press the button for.
pub(crate) fn run_soon() {
    crate::utils::host::spawn_local(open_held(Run::Auto));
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

/// `answer`, or `None` when the extension takes too long.
pub(crate) async fn in_time<T>(answer: impl Future<Output = T>) -> Option<T> {
    #[cfg(target_arch = "wasm32")]
    return crate::zone_crypto::store::with_timeout(answer, ANSWER_TIMEOUT_MS).await;
    #[cfg(not(target_arch = "wasm32"))]
    Some(answer.await)
}

/// Said to the extension after a failure; it may show it to the member.
const TEST_TEXT: &str = "A test: your extension can open messages.";

/// Whether the extension opens a text encrypted to the member just now by a
/// throwaway key.
async fn opens_a_test(job: &Job) -> bool {
    let Ok(key) = generate_keypair() else {
        return false;
    };
    let from = PrfSigner::new(key);
    let me = job.signer.public_key();
    let Ok(text) = from.nip44_encrypt(me, TEST_TEXT).await else {
        return false;
    };
    let mut opened = in_time(job.signer.inner.nip44_decrypt(from.public_key(), &text)).await;
    if matches!(&opened, Some(Err(e)) if super::lacks_nip44(e)) {
        let Ok(text) = from.nip04_encrypt(me, TEST_TEXT).await else {
            return false;
        };
        opened = in_time(job.signer.inner.nip04_decrypt(from.public_key(), &text)).await;
    }
    matches!(opened, Some(Ok(t)) if t == TEST_TEXT)
}

/// Ask the extension to open one message.
async fn ask_extension(job: &Job) -> Answer {
    let Some(outcome) = in_time(ask(&job.event, &job.peer, job.signer.as_ref())).await else {
        return Answer::Unanswered;
    };
    let Err(NotOpened::Failed(e)) = &outcome else {
        return Answer::Done(outcome);
    };
    match &**e {
        SignerGiftWrapError::Signer(e) if super::lacks_nip44(e) => Answer::Unsupported,
        SignerGiftWrapError::Signer(_) => {
            if opens_a_test(job).await {
                Answer::Damaged
            } else {
                Answer::Refused
            }
        }
        // Another kind of content is a zone key or table traffic, and a wrap
        // with a bad signature is never shown to the extension.
        SignerGiftWrapError::InvalidKind { expected, .. } if *expected != KIND_SEAL => {
            Answer::Done(outcome)
        }
        SignerGiftWrapError::WrapVerification(_) => Answer::Done(outcome),
        _ => Answer::Damaged,
    }
}

/// A run the member asked for: the messages it is for, then the extras
/// ([`Extra`]), unless the extension did not open a message. One at a time.
async fn press(run: Run) {
    let begun = with_book(|b| {
        let free = !b.pressed && b.held.status().stage != Stage::Running;
        b.pressed |= free;
        free
    });
    if !begun {
        return;
    }
    let account = BOOK.with(|b| b.borrow().account.clone());
    let had_some = with_book(|b| b.start(run));
    if had_some {
        open_started(run).await;
    }
    let stopped = had_some && BOOK.with(|b| b.borrow().held.status().stage == Stage::Stopped);
    if !stopped {
        do_extras().await;
    }
    with_book(|b| {
        if b.account == account {
            b.pressed = false;
        }
    });
}

/// Open the held messages, one at a time, until the extension refuses or does
/// not answer. One run at a time; messages that arrive meanwhile join it.
async fn open_held(run: Run) {
    if with_book(|b| b.start(run)) {
        open_started(run).await;
    }
}

async fn open_started(mut run: Run) {
    let account = BOOK.with(|b| b.borrow().account.clone());
    loop {
        let Some((id, job)) = with_book(|b| b.take_next(run)) else {
            // What arrived meanwhile and this run was not for.
            if run != Run::Auto && with_book(|b| b.start(Run::Auto)) {
                run = Run::Auto;
                continue;
            }
            return;
        };
        let answer = ask_extension(&job).await;
        let retry = with_book(|b| (b.account == account).then(|| b.settle(&id, job, answer)));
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
    /// The button, while messages are held or set aside.
    pub button: Option<Button>,
    /// Whether messages are opened as they arrive: the state of the switch.
    pub auto: bool,
}

/// Said beside the line at a live poker table.
pub const AT_THE_TABLE: &str = "The house's moves reach you as private messages. To play without pressing the button for each, let new messages open automatically. At a group table the house checks or folds for a member who takes longer than 90 seconds.";

/// The label of the switch.
pub const AUTO_LABEL: &str = "Open new messages automatically on this device";

/// Said under the switch.
pub const AUTO_NOTE: &str = "It also keeps your read marks and followed topics the same on all your devices. While it is off, they are only brought up to date when you press the button that opens your messages.";

/// Whether an extension may be asked for `account` without a press: for the
/// member's synced copies (read marks, followed topics) and an administrator's
/// notices. A key the page holds asks nobody. For an `extension` it waits for
/// the switch, or for a run the member starts ([`Extra`]).
pub fn may_ask_unpressed(account: &str, extension: bool) -> bool {
    !extension || choice::load(account)
}

/// What a run the member starts does after the messages, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Extra {
    /// The member's first profile, when the relay said that there is none.
    FirstProfile,
    /// Their read marks, kept the same on all their devices.
    ReadMarks,
    /// Their followed topics, likewise.
    FollowedTopics,
    /// An administrator's look at who has joined.
    NewMembers,
}

/// Requests the extras take now, for the words of the line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Extras {
    profile: usize,
    copies: usize,
    members: usize,
}

impl Extras {
    fn total(self) -> usize {
        self.profile + self.copies + self.members
    }

    /// What a button for the extras alone does.
    fn label(self) -> String {
        let parts: Vec<&str> = [
            (self.profile, "publish your profile"),
            (self.copies, "sync read marks and followed topics"),
            (self.members, "check for new members"),
        ]
        .into_iter()
        .filter_map(|(cost, what)| (cost > 0).then_some(what))
        .collect();
        let label = parts.join(", ");
        label[..1].to_uppercase() + &label[1..]
    }
}

/// An extra of `account`, for the runs the member starts.
struct Offer {
    extra: Extra,
    account: String,
    /// The most requests it takes now; 0 when nothing is pending.
    cost: usize,
    /// Does it; `false` stops the run.
    act: Act,
}

/// Does an extra. What takes too long counts as failed.
pub type Act = Rc<dyn Fn() -> Pin<Box<dyn Future<Output = bool>>>>;

/// Do `extra` for `account` at the end of the next run the member starts, at
/// a cost of at most `cost` requests. Replaces the last offer of it.
pub(crate) fn offer_extra(extra: Extra, account: &str, cost: usize, act: Act) {
    OFFERS.with(|o| {
        let mut o = o.borrow_mut();
        o.retain(|offer| offer.extra != extra);
        o.push(Offer {
            extra,
            account: account.to_string(),
            cost,
            act,
        });
        o.sort_by_key(|offer| offer.extra);
    });
    with_book(|b| {
        b.for_account(account);
        b.extension = true;
    });
}

/// Nothing is pending for `extra` any more.
pub(crate) fn withdraw_extra(extra: Extra) {
    OFFERS.with(|o| o.borrow_mut().retain(|offer| offer.extra != extra));
    with_book(|_| ());
}

/// The requests the extras of `account` take now.
fn extras_cost(account: &str) -> Extras {
    let mut sum = Extras::default();
    OFFERS.with(|o| {
        for offer in o.borrow().iter().filter(|o| o.account == account) {
            *match offer.extra {
                Extra::FirstProfile => &mut sum.profile,
                Extra::ReadMarks | Extra::FollowedTopics => &mut sum.copies,
                Extra::NewMembers => &mut sum.members,
            } += offer.cost;
        }
    });
    sum
}

/// The end of a run the member started: do the extras, one after another.
async fn do_extras() {
    let account = BOOK.with(|b| b.borrow().account.clone());
    let jobs: Vec<(Extra, Act)> = OFFERS.with(|o| {
        o.borrow()
            .iter()
            .filter(|offer| offer.account == account && offer.cost > 0)
            .map(|offer| (offer.extra, offer.act.clone()))
            .collect()
    });
    if jobs.is_empty() {
        return;
    }
    let mut failed = None;
    for (extra, act) in jobs {
        if sign_out::has_begun() || BOOK.with(|b| b.borrow().account != account) {
            break;
        }
        if !act().await {
            failed = Some(extra);
            break;
        }
    }
    with_book(|b| {
        if b.account == account {
            b.extra_failed = failed;
        }
    });
}

/// Follow the switch, for what starts once it is turned on.
pub fn use_auto() -> Memo<bool> {
    let status = STATUS.with(Clone::clone);
    Memo::new(move |_| status.get().auto)
}

fn shown(s: Status) -> Option<Shown> {
    if !s.extension {
        return None;
    }
    let count = |n| match n {
        1 => "1 private message".to_string(),
        n => format!("{n} private messages"),
    };
    let times = |n| match n {
        1 => "once".to_string(),
        n => format!("up to {n} times"),
    };
    let them = |n| if n == 1 { "it" } else { "them" };
    let messages = count(s.messages);
    let mut text = match s.stage {
        Stage::Running if s.messages == 0 && s.aside == 0 => {
            "Working. Your signing extension may ask you.".to_string()
        }
        _ if s.messages == 0 => String::new(),
        Stage::Offered => {
            format!("{messages} to open. Your signing extension has to open each one. One that cannot be opened costs one more request.")
        }
        Stage::Running => {
            "Opening your messages. Your signing extension may ask you about each one.".to_string()
        }
        Stage::Stopped => format!("{messages} not opened. Your signing extension may be locked, or the request was refused."),
    };
    if s.aside > 0 {
        text.push_str(&format!(
            " {} could not be opened{}",
            count(s.aside),
            if s.no_nip44 {
                ". Your signing extension doesn't support NIP-44 encryption, which private messages need. Update it, or sign in with a key kept on this device."
            } else {
                " and may be damaged."
            }
        ));
    }
    if let Some(extra) = s.extra_failed {
        text.push_str(match extra {
            Extra::FirstProfile => " Your profile could not be published.",
            Extra::ReadMarks | Extra::FollowedTopics => {
                " Your read marks and followed topics could not be synced."
            }
            Extra::NewMembers => " The check for new members did not go through.",
        });
        text.push_str(" The relay may not have answered, or your signing extension may be locked or have refused.");
    }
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
        button: match s.stage {
            Stage::Running if s.messages == 0 => Some(Button {
                label: "Working".to_string(),
                can_ask: false,
            }),
            _ if s.messages == 0 && s.aside == 0 && s.extras.total() == 0 => None,
            _ if s.messages == 0 && s.aside == 0 => Some(Button {
                label: format!(
                    "{} (may ask your extension {})",
                    s.extras.label(),
                    times(s.extras.total())
                ),
                can_ask: true,
            }),
            Stage::Running => Some(Button {
                label: format!("Opening, {} left", s.messages),
                can_ask: false,
            }),
            _ if s.messages == 0 && s.aside_requests + s.extras.total() == 0 => Some(Button {
                label: format!("Try {} again", them(s.aside)),
                can_ask: true,
            }),
            _ if s.messages == 0 => Some(Button {
                label: format!(
                    "Try {} again (may ask your extension {})",
                    them(s.aside),
                    times(s.aside_requests + s.extras.total())
                ),
                can_ask: true,
            }),
            _ => Some(Button {
                label: format!(
                    "Open {} (may ask your extension {})",
                    them(s.messages),
                    times(s.requests + s.extras.total())
                ),
                can_ask: true,
            }),
        },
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
    /// Open the held messages, or try those set aside once more when there are
    /// no others. Does nothing while a run is on.
    pub fn open(self) {
        crate::utils::host::spawn_local(press(Run::Mail));
    }

    /// The member's choice to open messages as they arrive, for this account
    /// on this device. Turning it on opens those held now.
    pub fn set_auto(self, on: bool) {
        with_book(|b| b.set_auto(on));
        if on {
            run_soon();
        }
    }
}

/// Follow the held messages for the current component.
pub fn use_open_messages_line() -> OpenMessagesLine {
    #[cfg(target_arch = "wasm32")]
    choice::follow_other_tabs();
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
    use crate::utils::host::virtual_time as clock;
    use futures::executor::block_on;
    use nostr_bbs_core::gift_wrap::gift_wrap_with_signer;

    /// Stands in for an extension: keeps the key to itself, counts what it is
    /// asked, and refuses from the `refuse_from`th request on.
    struct Extension {
        key: PrfSigner,
        asked: Rc<Cell<usize>>,
        refuse_from: Rc<Cell<usize>>,
        during: During,
        lacks: Rc<Cell<Lacks>>,
        refusal: Rc<Cell<&'static str>>,
    }

    /// A method the extension does not offer, or always refuses.
    #[derive(Clone, Copy, Default, PartialEq)]
    enum Lacks {
        #[default]
        Nothing,
        Nip04,
        RefusesNip04,
        Nip44,
    }

    /// Runs once, while the extension is being asked.
    type During = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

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
            if self.lacks.get() == Lacks::Nip44 {
                return Err(SignerError::DecryptionFailed(
                    "window.nostr.nip44 not supported by this extension".into(),
                ));
            }
            self.asked.set(self.asked.get() + 1);
            if let Some(f) = self.during.borrow_mut().take() {
                f();
            }
            if self.asked.get() >= self.refuse_from.get() {
                return Err(SignerError::DecryptionFailed(self.refusal.get().into()));
            }
            self.key.nip44_decrypt(p, t).await
        }
        async fn nip04_encrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            self.key.nip04_encrypt(p, t).await
        }
        async fn nip04_decrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
            if self.lacks.get() == Lacks::Nip04 {
                // The page then tries NIP-44, which cannot open it.
                return self.nip44_decrypt(p, t).await;
            }
            self.asked.set(self.asked.get() + 1);
            if self.lacks.get() == Lacks::RefusesNip04 {
                return Err(SignerError::DecryptionFailed("denied".into()));
            }
            self.key.nip04_decrypt(p, t).await
        }
    }

    struct Setup {
        signer: Rc<dyn Signer>,
        asked: Rc<Cell<usize>>,
        refuse_from: Rc<Cell<usize>>,
        told: Rc<Cell<usize>>,
        during: During,
        lacks: Rc<Cell<Lacks>>,
        refusal: Rc<Cell<&'static str>>,
    }

    fn extension() -> Setup {
        let (asked, refuse_from) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(usize::MAX)));
        let during = During::default();
        let lacks = Rc::<Cell<Lacks>>::default();
        let refusal = Rc::new(Cell::new("refused"));
        Setup {
            during: during.clone(),
            lacks: lacks.clone(),
            refusal: refusal.clone(),
            signer: Rc::new(Extension {
                key: PrfSigner::new(generate_keypair().unwrap()),
                asked: asked.clone(),
                refuse_from: refuse_from.clone(),
                during,
                lacks,
                refusal,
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
    fn an_extension_is_asked_unpressed_only_with_the_switch_on() {
        let account = "cc".repeat(32);
        assert!(may_ask_unpressed(&account, false), "a key the page holds");
        assert!(!may_ask_unpressed(&account, true));
        choice::save(&account, true);
        assert!(may_ask_unpressed(&account, true));
        assert!(!may_ask_unpressed(&"dd".repeat(32), true), "by account");
        choice::save(&account, false);
        assert!(!may_ask_unpressed(&account, true));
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
        block_on(open_held(Run::Mail));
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
        block_on(open_held(Run::Mail));
        assert_eq!(s.asked.get(), 4, "one message, one refusal, the test");
        assert_eq!(s.status(), (2, 4, Stage::Stopped));
        s.refuse_from.set(usize::MAX);
        block_on(open_held(Run::Mail));
        assert_eq!(s.asked.get(), 8);
        assert_eq!(s.status().0, 0);
        assert_eq!(text(s.open(&mail[0])), "a");
    }

    #[test]
    fn a_wrap_that_is_no_message_is_asked_about_once() {
        let s = extension();
        let mut ev = s.mail("a");
        ev.sig = "0".repeat(128);
        let _ = s.open(&ev);
        block_on(open_held(Run::Mail));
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
        block_on(open_held(Run::Mail));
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
        block_on(open_held(Run::Mail));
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
        block_on(open_held(Run::Auto));
        assert_eq!((s.asked.get(), s.status().0), (0, 1));
        s.choose(true);
        block_on(open_held(Run::Auto));
        assert_eq!((s.asked.get(), s.status().0), (2, 0));
        // Remembered: the next page of this account starts with it on.
        BOOK.with(|b| *b.borrow_mut() = Book::default());
        let _ = s.open(&s.mail("b"));
        assert_eq!(s.auto(), (true, None, true));
        block_on(open_held(Run::Auto));
        assert_eq!((s.asked.get(), s.status().0), (4, 0));
    }

    #[test]
    fn another_tab_turning_the_choice_off_counts_here_too() {
        let s = extension();
        s.choose(true);
        let _ = s.open(&s.mail("a"));
        choice::save(s.signer.public_key(), false);
        block_on(open_held(Run::Auto));
        assert_eq!((s.asked.get(), s.auto().0), (0, false));
    }

    #[test]
    fn a_message_set_aside_is_not_offered_as_a_key() {
        let me = extension();
        let bad = me.unreadable();
        assert!(me.sync(&bad, false).is_none());
        assert!(keys_wait());
        block_on(open_held(Run::Keys));
        assert!(!keys_wait());
        me.reload();
        assert!(me.sync(&bad, false).is_none());
        assert!(!keys_wait());
        assert_eq!(BOOK.with(|b| b.borrow().status()).for_keys, 0);
    }

    #[test]
    fn a_reader_that_unwraps_for_itself_waits_like_the_others() {
        let s = extension();
        let ev = s.mail("a");
        let told = Rc::new(Cell::new(0));
        let ask = || {
            let told = told.clone();
            open_for_reader(&ev, &s.signer, move || told.set(told.get() + 1))
        };
        assert!(ask().is_none());
        assert_eq!((s.asked.get(), s.status().0), (0, 1));
        block_on(open_held(Run::Mail));
        assert_eq!(told.get(), 1);
        let signer = ask().unwrap();
        assert!(block_on(unwrap_gift_with_signer(&ev, &*signer)).is_ok());
        assert_eq!(s.asked.get(), 2);
        // With the key in the page there is nothing to wait for.
        let me: Rc<dyn Signer> = Rc::new(PrfSigner::new(generate_keypair().unwrap()));
        assert!(open_for_reader(&ev, &me, || {}).is_some());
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
    fn a_locked_extension_stops_at_the_first_and_the_choice_goes_off() {
        let s = extension();
        s.choose(true);
        for t in ["a", "b", "c"] {
            let _ = s.open(&s.mail(t));
        }
        s.refuse_from.set(1);
        block_on(open_held(Run::Auto));
        assert_eq!(s.asked.get(), 2, "the message and the test");
        assert_eq!(s.auto(), (false, Some(Why::Refused), false));
        assert_eq!(
            s.status(),
            (3, 6, Stage::Stopped),
            "it says they were not opened"
        );
        // More mail, and nothing more is asked without the member.
        let _ = s.open(&s.mail("d"));
        block_on(open_held(Run::Auto));
        assert_eq!(s.asked.get(), 2);
        // Opening by hand works and leaves the choice off, and the reason up.
        s.refuse_from.set(usize::MAX);
        block_on(open_held(Run::Mail));
        assert_eq!((s.asked.get(), s.status().0), (10, 0));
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
        let (id, job) = with_book(|b| b.take_next(Run::Auto)).unwrap();
        assert!(with_book(|b| b.settle(&id, job, Answer::Unanswered)).is_empty());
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
        let (id, job) = with_book(|b| b.take_next(Run::Auto)).unwrap();
        s.choose(false);
        let out = block_on(ask_extension(&job));
        with_book(|b| b.settle(&id, job, out));
        assert!(with_book(|b| b.take_next(Run::Auto)).is_none());
        assert_eq!(s.status(), (1, 2, Stage::Offered));
        assert_eq!(s.auto(), (false, None, false));
    }

    impl Setup {
        /// A well-formed gift wrap whose content was not made for this account.
        fn unreadable(&self) -> NostrEvent {
            let from = PrfSigner::new(generate_keypair().unwrap());
            let other = PrfSigner::new(generate_keypair().unwrap());
            self.wrap_of(
                &from,
                block_on(from.nip44_encrypt(other.public_key(), "x")).unwrap(),
            )
        }
        /// A gift wrap that opens, with an unreadable seal in it.
        fn unreadable_inside(&self) -> NostrEvent {
            let (from, to) = (
                PrfSigner::new(generate_keypair().unwrap()),
                self.signer.public_key(),
            );
            let mut seal = self.unreadable();
            seal = block_on(from.sign_event(UnsignedEvent {
                pubkey: from.public_key().into(),
                created_at: seal.created_at,
                kind: 13,
                tags: vec![],
                content: seal.content,
            }))
            .unwrap();
            let json = serde_json::to_string(&seal).unwrap();
            self.wrap_of(&from, block_on(from.nip44_encrypt(to, &json)).unwrap())
        }
        fn wrap_of(&self, from: &PrfSigner, content: String) -> NostrEvent {
            block_on(from.sign_event(UnsignedEvent {
                pubkey: from.public_key().into(),
                created_at: 1_790_000_000,
                kind: KIND_GIFT_WRAP,
                tags: vec![vec!["p".into(), self.signer.public_key().into()]],
                content,
            }))
            .unwrap()
        }
        fn reload(&self) {
            BOOK.with(|b| *b.borrow_mut() = Book::default());
        }
    }

    #[test]
    fn a_message_that_cannot_be_opened_does_not_keep_the_others_closed() {
        // Tried last to first: the unreadable ones first, last, between.
        for order in ["ggb", "bgg", "gbg", "bbbbbgg", "ggbbbbb", "bgbgb", "isgsi"] {
            let s = extension();
            let mut good = Vec::new();
            for c in order.chars() {
                let ev = match c {
                    'g' => s.mail("hi"),
                    'i' => s.unreadable_inside(),
                    's' => NostrEvent {
                        kind: 4,
                        ..s.unreadable()
                    },
                    _ => s.unreadable(),
                };
                let _ = s.open(&ev);
                if c == 'g' {
                    good.push(ev);
                }
            }
            block_on(open_held(Run::Mail));
            for ev in &good {
                assert_eq!(text(s.open(ev)), "hi", "{order}");
            }
            assert_eq!(s.status().0, 0, "{order}: nothing left to open");
        }
    }

    #[test]
    fn a_message_that_cannot_be_opened_leaves_the_choice_on() {
        let s = extension();
        s.choose(true);
        let (bad, good) = (s.unreadable(), s.mail("a"));
        let _ = s.open(&bad);
        block_on(open_held(Run::Auto));
        assert_eq!(s.auto(), (true, None, true));
        let _ = s.open(&good);
        block_on(open_held(Run::Auto));
        assert_eq!(text(s.open(&good)), "a");
    }

    impl Setup {
        /// A legacy message this account can open.
        fn legacy(&self, text: &str) -> (NostrEvent, String) {
            let from = PrfSigner::new(generate_keypair().unwrap());
            let content = block_on(from.nip04_encrypt(self.signer.public_key(), text)).unwrap();
            let ev = NostrEvent {
                kind: 4,
                content,
                ..self.mail("x")
            };
            (ev, from.public_key().to_string())
        }
        fn open_legacy(&self, (ev, peer): &(NostrEvent, String)) -> Outcome {
            block_on(open(ev, peer, &self.signer, || {}))
        }
        /// The messages set aside.
        fn aside(&self) -> usize {
            BOOK.with(|b| b.borrow().status()).aside
        }
    }

    #[test]
    fn an_old_legacy_message_does_not_stop_an_extension_without_nip04() {
        for lacks in [Lacks::Nip04, Lacks::RefusesNip04] {
            let s = extension();
            s.lacks.set(lacks);
            s.choose(true);
            let (good, old) = (s.mail("a"), s.legacy("old"));
            let _ = s.open(&good);
            // Tried first.
            let _ = s.open_legacy(&old);
            block_on(open_held(Run::Auto));
            assert_eq!(text(s.open(&good)), "a");
            assert_eq!(s.auto(), (true, None, true));
            assert_eq!(s.aside(), 1);
            s.reload();
            let _ = s.open_legacy(&old);
            assert_eq!(s.status().0, 0, "not asked about again");
        }
    }

    /// Three messages, and an extension that refuses all with `words`, as
    /// `auth::nip07` passes on what an extension throws.
    fn refuses_with(words: &'static str) {
        let s = extension();
        s.choose(true);
        for t in ["a", "b", "c"] {
            let _ = s.open(&s.mail(t));
        }
        s.refusal.set(words);
        s.refuse_from.set(1);
        block_on(open_held(Run::Auto));
        assert_eq!(s.asked.get(), 2, "the message and the test");
        assert_eq!(s.auto(), (false, Some(Why::Refused), false));
        assert_eq!((s.status(), s.aside()), ((3, 6, Stage::Stopped), 0));
        let line = shown(BOOK.with(|b| b.borrow().status())).unwrap().text;
        assert!(!line.contains("NIP-44"), "{line}");
    }

    #[test]
    fn a_refusal_whose_words_name_nip44_is_a_refusal() {
        refuses_with(
            "nip44.decrypt() rejected: JsValue(Error: window.nostr.nip44.decrypt was denied)",
        );
    }

    #[test]
    fn a_refusal_whose_stack_names_nip44_is_a_refusal() {
        refuses_with("nip44.decrypt() rejected: JsValue(Error: denied\nError: denied\n    at window.nostr.nip44.decrypt (chrome-extension://a/b.js:1:2))");
    }

    #[test]
    fn a_refusal_in_our_own_words_is_a_refusal() {
        refuses_with("nip44.decrypt() rejected: JsValue(\"window.nostr.nip44 not supported by this extension\")");
        refuses_with("nip44.decrypt() rejected: JsValue(Error: nip44 not supported while locked)");
        refuses_with(
            "nip44.decrypt() call failed: window.nostr.nip44 not supported by this extension",
        );
    }

    #[test]
    fn what_an_extension_without_nip44_is_told_ends_when_a_wrap_opens() {
        let s = extension();
        let wrap = s.mail("a");
        s.lacks.set(Lacks::Nip44);
        let _ = s.open(&wrap);
        block_on(open_held(Run::Mail));
        let status = || BOOK.with(|b| b.borrow().status());
        assert!(status().no_nip44);
        let again = shown(status()).unwrap().button.unwrap().label;
        assert_eq!(again, "Try it again", "it costs no request");
        s.lacks.set(Lacks::Nothing);
        block_on(open_held(Run::Mail));
        assert_eq!(text(s.open(&wrap)), "a");
        assert!(!status().no_nip44);
    }

    #[test]
    fn an_extension_without_nip44_still_opens_what_it_can() {
        let s = extension();
        s.lacks.set(Lacks::Nip44);
        s.choose(true);
        let (wrap, old) = (s.mail("a"), s.legacy("old"));
        let damaged = (
            NostrEvent {
                kind: 4,
                ..s.unreadable()
            },
            wrap.pubkey.clone(),
        );
        let _ = s.open_legacy(&old);
        let _ = s.open_legacy(&damaged);
        let _ = s.open(&wrap);
        block_on(open_held(Run::Auto));
        assert_eq!(text(s.open_legacy(&old)), "old");
        assert_eq!(s.auto(), (true, None, true));
        assert_eq!((s.status().0, s.aside()), (0, 2));
        assert_eq!(s.asked.get(), 3, "each legacy message, and the test");
        let line = shown(BOOK.with(|b| b.borrow().status())).unwrap().text;
        assert!(line.contains("doesn't support NIP-44"), "{line}");
        // The wrap is not at fault: with an extension that can, it opens.
        s.lacks.set(Lacks::Nothing);
        s.reload();
        let _ = s.open(&wrap);
        block_on(open_held(Run::Auto));
        assert_eq!(text(s.open(&wrap)), "a");
    }

    #[test]
    fn a_message_that_opens_and_is_wrong_inside_is_damaged_and_no_refusal() {
        let s = extension();
        let from = PrfSigner::new(generate_keypair().unwrap());
        let me = s.signer.public_key().to_string();
        let wrapped = |inside: &str| {
            let content = block_on(from.nip44_encrypt(&me, inside)).unwrap();
            s.wrap_of(&from, content)
        };
        let seal = |kind, content: &str| UnsignedEvent {
            pubkey: from.public_key().into(),
            created_at: 1_790_000_000,
            kind,
            tags: vec![],
            content: block_on(from.nip44_encrypt(&me, content)).unwrap(),
        };
        let signed = |u| block_on(from.sign_event(u)).unwrap();
        let mut forged = signed(seal(13, "{}"));
        forged.sig = "0".repeat(128);
        let other = PrfSigner::new(generate_keypair().unwrap());
        let anothers = serde_json::json!({
            "pubkey": other.public_key(), "created_at": 1, "kind": 14, "tags": [], "content": "x",
        });
        let json = |ev: &NostrEvent| serde_json::to_string(ev).unwrap();
        for (what, inside, asked) in [
            ("no JSON", "x".to_string(), 1),
            ("no seal", json(&signed(seal(1, "{}"))), 1),
            ("a forged seal", json(&forged), 1),
            ("no message in the seal", json(&signed(seal(13, "x"))), 2),
            (
                "another author",
                json(&signed(seal(13, &anothers.to_string()))),
                2,
            ),
        ] {
            s.reload();
            s.asked.set(0);
            s.choose(true);
            let _ = s.open(&wrapped(&inside));
            block_on(open_held(Run::Auto));
            assert_eq!(s.auto(), (true, None, true), "{what}");
            assert_eq!((s.status().0, s.aside()), (0, 1), "{what}");
            assert_eq!(s.asked.get(), asked, "{what}: it answered, so no test");
        }
    }

    #[test]
    fn a_message_that_could_not_be_opened_is_not_asked_about_again_after_a_reload() {
        let s = extension();
        s.choose(true);
        let bad = s.unreadable();
        let _ = s.open(&bad);
        block_on(open_held(Run::Auto));
        let asked = s.asked.get();
        s.reload();
        let good = s.mail("a");
        for ev in [&good, &bad] {
            let _ = s.open(ev);
        }
        assert_eq!(
            s.status(),
            (1, 2, Stage::Offered),
            "only the good one counts"
        );
        block_on(open_held(Run::Auto));
        assert_eq!(text(s.open(&good)), "a");
        assert_eq!(s.asked.get(), asked + 2);
        // Another account on this device is asked for its own.
        let b = extension();
        let _ = b.open(&bad);
        assert_eq!(b.status().0, 1);
    }

    #[test]
    fn a_message_set_aside_can_be_tried_again_when_the_member_asks() {
        let s = extension();
        // Declined once, then the test accepted: it only looks damaged.
        let ev = s.mail("a");
        let _ = s.open(&ev);
        with_book(|b| {
            let (id, job) = b
                .held
                .start()
                .then(|| b.held.take_next(|_| true))
                .flatten()
                .unwrap();
            b.settle(&id, job, Answer::Damaged);
            assert!(b.held.take_next(|_| true).is_none());
        });
        let status = BOOK.with(|b| b.borrow().status());
        assert_eq!(
            (status.messages, status.aside, status.aside_requests),
            (0, 1, 2)
        );
        assert_eq!(
            shown(status).unwrap().button.unwrap().label,
            "Try it again (may ask your extension up to 2 times)"
        );
        // Not with new mail, and not by itself.
        let _ = s.open(&s.mail("b"));
        block_on(open_held(Run::Mail));
        assert_eq!(s.asked.get(), 2);
        s.choose(true);
        block_on(open_held(Run::Auto));
        assert_eq!(s.asked.get(), 2);
        block_on(open_held(Run::Mail));
        assert_eq!(text(s.open(&ev)), "a");
        assert!(marks_store::load(s.signer.public_key()).is_empty());
    }

    #[test]
    fn one_message_left_unanswered_turns_the_choice_off_once() {
        let s = extension();
        let silent = s.mail("a");
        let run = |s: &Setup| {
            s.choose(true);
            assert!(with_book(|b| b.start(Run::Auto)));
            let (id, job) = with_book(|b| b.take_next(Run::Auto)).unwrap();
            with_book(|b| b.settle(&id, job, Answer::Unanswered));
            assert!(
                with_book(|b| b.take_next(Run::Mail)).is_none(),
                "the run ended"
            );
        };
        let _ = s.open(&silent);
        run(&s);
        assert!(!s.auto().0);
        s.reload();
        let _ = s.open(&silent);
        run(&s);
        assert_eq!(s.auto(), (true, None, true));
        assert_eq!(s.status(), (0, 0, Stage::Offered));
        // The second silence is remembered: it costs no more minutes.
        s.reload();
        let _ = s.open(&silent);
        assert_eq!((s.status().0, s.aside()), (0, 1));
        // One that was unanswered once is tried after the others.
        let late = s.mail("b");
        with_book(|b| b.marks.set(s.signer.public_key(), &late.id, Some(false)));
        s.reload();
        for ev in [&s.mail("c"), &late, &s.mail("d")] {
            let _ = s.open(ev);
        }
        let order: Vec<String> = with_book(|b| {
            b.start(Run::Mail);
            std::iter::from_fn(|| b.held.take_next(|_| true).map(|(id, _)| id)).collect()
        });
        assert_eq!(order.last(), Some(&late.id));
    }

    #[test]
    fn the_marks_are_bounded_in_number_and_age() {
        let mut marks = Marks::default();
        for i in 0..Marks::MAX + 3 {
            marks.set("bounded", &i.to_string(), Some(true));
        }
        assert_eq!(marks.0.len(), Marks::MAX);
        assert!(marks.get("2").is_none() && marks.get("3").is_some());
        let mut stored = marks_store::load("bounded");
        stored[0].at -= Marks::MAX_AGE_SECS;
        marks_store::save("bounded", &stored);
        assert!(Marks::load("bounded").get("3").is_none());
        assert_eq!(Marks::load("bounded").0.len(), Marks::MAX - 1);
    }

    #[test]
    fn what_was_not_opened_still_says_so_after_a_run_nobody_asked_for() {
        let s = extension();
        let _ = s.open(&s.mail("a"));
        s.refuse_from.set(1);
        block_on(open_held(Run::Mail));
        assert_eq!(s.status().2, Stage::Stopped);
        block_on(open_held(Run::Auto));
        assert_eq!(s.status().2, Stage::Stopped);
    }

    #[test]
    fn an_answer_that_lands_after_the_account_changed_is_dropped() {
        let (a, b) = (extension(), extension());
        let ev = a.mail("for a");
        let _ = a.open(&ev);
        let other = b.signer.public_key().to_string();
        *a.during.borrow_mut() = Some(Box::new(move || {
            with_book(|b| b.for_account(&other));
        }));
        block_on(open_held(Run::Mail));
        assert_eq!(BOOK.with(|b| b.borrow().done.len()), 0);
        assert_eq!(a.told.get(), 0);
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
            aside: 2,
            aside_requests: 4,
            ..s(0, 0, Stage::Offered)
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

    type Done = Rc<RefCell<Vec<Extra>>>;

    /// Offers an extra that notes itself when done, and then costs nothing.
    fn offer(me: &str, extra: Extra, cost: usize, ok: bool, to: &Done) {
        let (account, to) = (me.to_string(), to.clone());
        offer_extra(
            extra,
            me,
            cost,
            Rc::new(move || {
                let (account, to) = (account.clone(), to.clone());
                Box::pin(async move {
                    assert_eq!(key_check_status().stage, Stage::Running);
                    to.borrow_mut().push(extra);
                    if ok {
                        offer(&account, extra, 0, ok, &to);
                    }
                    ok
                })
            }),
        );
    }

    fn button() -> Option<String> {
        shown(BOOK.with(|b| b.borrow().status()))?
            .button
            .map(|b| b.label)
    }

    #[test]
    fn a_run_the_member_starts_ends_with_their_synced_copies() {
        for run in [Run::Mail, Run::Keys] {
            let me = extension();
            let account = me.signer.public_key().to_string();
            let done = Done::default();
            offer(&account, Extra::ReadMarks, 3, true, &done);
            offer(&account, Extra::FollowedTopics, 1, true, &done);
            let ev = me.mail("hello");
            assert!(me.sync(&ev, false).is_none());
            let _ = me.open(&ev);
            assert_eq!(
                button().unwrap(),
                "Open it (may ask your extension up to 6 times)"
            );
            assert_eq!(key_check_status().extras, 4);
            block_on(open_held(Run::Auto));
            assert!(done.borrow().is_empty(), "nothing without a press");
            block_on(press(run));
            assert_eq!(me.asked.get(), 2);
            assert_eq!(*done.borrow(), [Extra::ReadMarks, Extra::FollowedTopics]);
            assert_eq!(button(), None);
            // Later changes have a button of their own.
            offer(&account, Extra::ReadMarks, 2, true, &done);
            assert_eq!(
                button().unwrap(),
                "Sync read marks and followed topics (may ask your extension up to 2 times)"
            );
            block_on(press(Run::Mail));
            assert_eq!(done.borrow().len(), 3, "only what is pending");
        }
    }

    #[test]
    fn the_button_names_what_it_does_and_does_it_in_order() {
        let me = extension();
        let account = me.signer.public_key().to_string();
        let done = Done::default();
        offer(&account, Extra::NewMembers, 1, true, &done);
        assert_eq!(
            button().unwrap(),
            "Check for new members (may ask your extension once)"
        );
        offer(&account, Extra::ReadMarks, 3, true, &done);
        offer(&account, Extra::FirstProfile, 1, true, &done);
        assert_eq!(
            button().unwrap(),
            "Publish your profile, sync read marks and followed topics, check for new members (may ask your extension up to 5 times)"
        );
        block_on(press(Run::Mail));
        assert_eq!(
            *done.borrow(),
            [Extra::FirstProfile, Extra::ReadMarks, Extra::NewMembers]
        );
        offer(&account, Extra::NewMembers, 1, true, &done);
        withdraw_extra(Extra::NewMembers);
        assert_eq!(button(), None);
    }

    #[test]
    fn a_refusal_ends_the_run_before_the_next_copy() {
        let me = extension();
        let account = me.signer.public_key().to_string();
        let done = Done::default();
        offer(&account, Extra::ReadMarks, 3, false, &done);
        offer(&account, Extra::FollowedTopics, 1, true, &done);
        block_on(press(Run::Mail));
        assert_eq!(*done.borrow(), [Extra::ReadMarks]);
        let line = shown(BOOK.with(|b| b.borrow().status())).unwrap();
        assert!(line.text.contains("could not be synced"));
        assert!(line.button.unwrap().can_ask, "they can ask again");
        // Another account's page shows and syncs none of it.
        let other = extension();
        let _ = other.open(&other.mail("x"));
        assert_eq!(BOOK.with(|b| b.borrow().status()).extras.total(), 0);
    }

    #[test]
    fn a_message_not_opened_leaves_the_copies_alone() {
        let me = extension();
        let done = Done::default();
        offer(me.signer.public_key(), Extra::ReadMarks, 3, true, &done);
        let _ = me.open(&me.mail("x"));
        me.refuse_from.set(1);
        block_on(press(Run::Mail));
        assert!(done.borrow().is_empty());
        assert!(!BOOK.with(|b| b.borrow().pressed));
    }

    impl Setup {
        /// The key sync's look at `ev`.
        fn sync(&self, ev: &NostrEvent, again: bool) -> Option<Rc<dyn Signer>> {
            let told = self.told.clone();
            open_for_keys(ev, &self.signer, again, move || told.set(told.get() + 1))
        }
        fn grant(&self) -> NostrEvent {
            let admin = PrfSigner::new(generate_keypair().unwrap());
            let to = self.signer.public_key();
            block_on(nostr_bbs_core::gift_wrap::gift_wrap_with_signer_kind(
                &admin,
                to,
                crate::zone_crypto::KIND_ZONE_KEY_GRANT,
                "a key",
            ))
            .unwrap()
        }
        fn for_keys(&self) -> usize {
            BOOK.with(|b| b.borrow().status().for_keys)
        }
    }

    #[test]
    fn one_opening_serves_the_message_list_and_the_key_sync() {
        for run in [Run::Mail, Run::Keys] {
            let me = extension();
            let ev = me.mail("hello");
            assert!(me.sync(&ev, false).is_none());
            assert!(matches!(me.open(&ev), Err(NotOpened::Held)));
            assert_eq!((me.asked.get(), me.for_keys(), me.status().0), (0, 1, 1));
            block_on(open_held(run));
            assert_eq!((me.asked.get(), me.told.get()), (2, 2), "both are told");
            let signer = me.sync(&ev, false).expect("opened");
            let again = block_on(unwrap_gift_with_signer(&ev, &*signer)).unwrap();
            assert_eq!(again.rumor.content, "hello");
            assert_eq!(text(me.open(&ev)), "hello");
            assert_eq!(me.asked.get(), 2, "asked once for both");
            assert_eq!((me.for_keys(), me.status().0), (0, 0));
        }
    }

    #[test]
    fn a_key_grant_the_list_cannot_show_still_reaches_the_sync() {
        use crate::zone_crypto::grant_backlog::{Attempt, SignerKind};
        let me = extension();
        let ev = me.grant();
        assert!(matches!(me.open(&ev), Err(NotOpened::Held)));
        assert!(me.sync(&ev, false).is_none());
        block_on(open_held(Run::Mail));
        assert!(matches!(me.open(&ev), Err(NotOpened::Failed(_))));
        let signer = me.sync(&ev, false).expect("opened");
        let look = crate::zone_crypto::inbox_key::open_for_sync(
            &ev,
            None,
            &*signer,
            SignerKind::Local,
            Attempt::First,
        );
        let (_, rumor, _) = block_on(look).unwrap();
        assert_eq!(rumor.content, "a key");
        assert_eq!(me.asked.get(), 2);
    }

    #[test]
    fn each_button_opens_only_what_it_is_for() {
        let me = extension();
        let (mail, old) = (me.mail("new"), me.mail("dealt with before"));
        let _ = me.open(&mail);
        assert!(me.sync(&old, true).is_none());
        assert_eq!((me.status().0, me.for_keys()), (1, 1));
        block_on(open_held(Run::Mail));
        assert!(me.sync(&old, true).is_none(), "still held");
        assert_eq!((me.asked.get(), me.for_keys()), (2, 1));
        block_on(open_held(Run::Keys));
        assert!(me.sync(&old, true).is_some());
        assert_eq!(me.asked.get(), 4);
    }

    #[test]
    fn the_switch_opens_new_messages_not_those_looked_at_again() {
        let me = extension();
        let _ = me.open(&me.mail("first"));
        with_book(|b| b.set_auto(true));
        let (old, new) = (me.mail("old"), me.grant());
        assert!(me.sync(&old, true).is_none());
        assert!(me.sync(&new, false).is_none());
        block_on(open_held(Run::Auto));
        assert_eq!(me.asked.get(), 4);
        assert!(me.sync(&new, false).is_some());
        assert!(me.sync(&old, true).is_none());
        // Once a reader sees it for the first time, it is new.
        let _ = me.open(&old);
        block_on(open_held(Run::Auto));
        assert_eq!(me.asked.get(), 6);
    }

    #[test]
    fn nothing_is_opened_once_a_sign_out_has_begun() {
        let me = extension();
        me.choose(true);
        let _ = me.open(&me.mail("first"));
        sign_out::set_begun(true);
        for run in [Run::Auto, Run::Mail, Run::Keys] {
            block_on(open_held(run));
        }
        // The key sync looks at its grants again when the keys have gone.
        assert!(me.sync(&me.grant(), false).is_none());
        block_on(open_held(Run::Auto));
        assert_eq!(me.asked.get(), 0);
        // The member stayed.
        sign_out::set_begun(false);
        let _ = me.open(&me.mail("last"));
        *me.during.borrow_mut() = Some(Box::new(|| sign_out::set_begun(true)));
        block_on(open_held(Run::Auto));
        assert_eq!(me.asked.get(), 2, "a run that was going ends");
        clock::settle();
        assert_eq!(me.asked.get(), 2, "nothing is left to start by itself");
        sign_out::set_begun(false);
        clock::settle();
        assert_eq!((me.asked.get(), me.status().0), (6, 0));
    }

    #[test]
    fn nothing_is_opened_in_a_page_that_signed_out() {
        let me = extension();
        me.choose(true);
        let _ = me.open(&me.mail("late"));
        sign_out::set_begun(false);
        crate::auth::set_signed_out_here_for_tests(true);
        for run in [Run::Auto, Run::Mail, Run::Keys] {
            block_on(open_held(run));
        }
        crate::auth::set_signed_out_here_for_tests(false);
        assert_eq!(me.asked.get(), 0);
    }

    #[test]
    fn another_tabs_change_of_the_switch_ends_a_run_that_was_going() {
        let me = extension();
        me.choose(true);
        let _ = me.open(&me.mail("a"));
        let _ = me.open(&me.mail("b"));
        let account = me.signer.public_key().to_string();
        *me.during.borrow_mut() = Some(Box::new(move || choice::save(&account, false)));
        block_on(open_held(Run::Auto));
        assert_eq!((me.asked.get(), me.status().0), (2, 1));
    }

    #[test]
    fn why_the_switch_was_turned_off_is_not_told_to_another_account() {
        let (a, b) = (extension(), extension());
        a.choose(true);
        a.refuse_from.set(0);
        let _ = a.open(&a.mail("x"));
        block_on(open_held(Run::Auto));
        assert_eq!(a.auto(), (false, Some(Why::Refused), false));
        let _ = b.open(&b.mail("y"));
        assert_eq!(b.auto(), (false, None, false));
    }

    #[test]
    fn a_key_grant_that_opens_leaves_the_nip44_line() {
        let me = extension();
        me.lacks.set(Lacks::Nip44);
        let _ = me.open(&me.mail("a"));
        block_on(open_held(Run::Mail));
        let line = || BOOK.with(|b| b.borrow().status()).no_nip44;
        assert!(line());
        me.lacks.set(Lacks::Nothing);
        // As the message list sees it: a wrap that opens and is no message.
        let _ = me.open(&me.grant());
        block_on(open_held(Run::Mail));
        assert_eq!(me.asked.get(), 2);
        assert!(line(), "only a private message shows that it is over");
    }

    #[test]
    fn a_legacy_message_set_aside_counts_in_the_cost() {
        let me = extension();
        me.lacks.set(Lacks::Nip44);
        let wrong = (
            NostrEvent {
                kind: 4,
                ..me.unreadable()
            },
            me.mail("x").pubkey.clone(),
        );
        let _ = me.open_legacy(&wrong);
        let _ = me.open(&me.mail("a"));
        block_on(open_held(Run::Mail));
        let status = BOOK.with(|b| b.borrow().status());
        assert!(status.no_nip44);
        assert_eq!((status.aside, status.aside_requests), (2, 1));
        let label = shown(status).unwrap().button.unwrap().label;
        assert!(label.contains("may ask your extension once"), "{label}");
    }

    #[test]
    fn a_run_goes_on_with_new_messages_when_the_switch_is_on() {
        let me = extension();
        let (old, new) = (me.mail("old"), me.mail("new"));
        assert!(me.sync(&old, true).is_none());
        with_book(|b| b.set_auto(true));
        let _ = me.open(&new);
        block_on(open_held(Run::Keys));
        assert_eq!(text(me.open(&new)), "new");
        assert_eq!((me.asked.get(), me.status().2), (4, Stage::Offered));
    }

    #[test]
    fn a_layer_already_opened_is_not_asked_about_again() {
        let me = extension();
        let ev = me.mail("hello");
        let _ = me.open(&ev);
        me.refuse_from.set(2);
        block_on(open_held(Run::Mail));
        assert_eq!(me.status(), (1, 2, Stage::Stopped));
        me.refuse_from.set(usize::MAX);
        block_on(open_held(Run::Mail));
        assert_eq!(text(me.open(&ev)), "hello");
        assert_eq!(me.asked.get(), 4, "the wrap, the seal twice, the test");
    }

    #[test]
    fn what_was_opened_answers_for_that_message_only() {
        let me = extension();
        let (ev, other) = (me.mail("hello"), me.mail("other"));
        let _ = me.open(&ev);
        block_on(open_held(Run::Mail));
        let account = me.signer.public_key().to_string();
        let signer = opened_before(&account, &ev.id).unwrap();
        assert!(block_on(unwrap_gift_with_signer(&other, &*signer)).is_err());
        assert_eq!(me.asked.get(), 2, "and asks nothing");
        assert!(opened_before(&account, &other.id).is_none());
        assert!(opened_before(&"0".repeat(64), &ev.id).is_none());
    }
}
