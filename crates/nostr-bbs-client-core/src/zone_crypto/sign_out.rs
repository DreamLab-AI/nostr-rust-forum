//! Signing out, with the account's stored zone keys (ADR-2016, "Stored keys
//! when signing out").
//!
//! [`SignOut::request`] is what every sign-out button calls. It confirms which
//! of the account's keys the relay would give back, removes those, and signs
//! out. When some cannot be confirmed, or when confirming would ask a signing
//! extension, it opens a dialog first; both clients render [`Dialog`].
//! [`SignOut::switch_to`] does the same before it signs another account in.
//!
//! [`super::log_out`] decides what may go. This module asks the relay, runs
//! the dialog, and hands the decision to storage. Whatever goes wrong on the
//! way (no relay, no answer, a refusal, a storage error), the keys stay.
//!
//! Storage never holds a sign-out up: every step has five seconds, and
//! when one fails or takes longer the member is signed out at once. The page
//! that loads next says that the keys are still on the device.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;

use crate::utils::host::spawn_local;
use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::NostrEvent;

use super::grant_backlog::{Attempt, SignerKind, WrapOutcome};
use super::inbox_key::{self, Opener};
use super::key_owner::{Owner, RefusedKey};
use super::log_out::{ask, plan, Ask, InboxCopy, Plan, Served};
use super::store::{fetch_is_admin, with_timeout, ZoneKeyStore, ADMIN_CHECK_TIMEOUT_MS};
use crate::auth::{AuthStore, LogoutOutcome};
use crate::dm::opening;
use crate::relay::{Filter, OneShot, RelayConnection};
use crate::stores::indexed_db::{ForumDb, StoredZoneKey};

/// How long reading, or removing, the stored keys may take. A database that
/// another tab holds back can keep a request waiting for ever.
const STORAGE_LIMIT_MS: i32 = 5_000;
/// How long the page shows nothing while the stored keys are read.
const QUIET_MS: i32 = 400;
/// How long the relay may take over one page of messages.
const PAGE_WAIT_MS: i32 = 8_000;
/// How long confirming may take with a key held by the page.
const CONFIRM_LIMIT_MS: i32 = 20_000;
/// How long an extension may take over one message.
const ANSWER_LIMIT_MS: i32 = crate::relay::sign_in::ASK_AGAIN_AFTER_MS;
/// Most pages of messages read; keys whose grants lie beyond stay.
const MAX_PAGES: usize = 40;
/// Most wraps asked for by id at once.
pub(super) const IDS_PER_REQUEST: usize = 100;

/// What the member can answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Ask the extension, remove what is confirmed, then sign out.
    Check,
    /// Sign out; keys that were not confirmed stay on this device.
    Keep,
    /// Do nothing.
    Stay,
    /// The member has read what the last sign-out left.
    Close,
}

/// Where the sign-out is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Confirming.
    Checking,
    /// Removing: there is no way back from here, so no button.
    Removing,
    /// An extension would be asked: say so first.
    Offer { keys: usize, requests: usize },
    /// Some keys were not confirmed.
    Left {
        /// Keys that will be removed.
        going: usize,
        only_copy: usize,
        undelivered: usize,
    },
    /// Said after signing out: the stored keys could not be read or removed.
    Stayed,
    /// The same of the installed app's key.
    AppKeyStayed,
}

/// The dialog as it reads now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dialog {
    /// Its heading.
    pub title: &'static str,
    /// Its paragraphs.
    pub text: Vec<String>,
    /// Its buttons, in order.
    pub buttons: Vec<(Choice, &'static str)>,
}

/// Said wherever keys stay.
const NOT_ENCRYPTED: &str = "Keys left on this device are not encrypted. No other account is shown them, but someone with this device could read them.";

/// Said wherever keys are removed: what brings them back, and what would not.
const FETCHED_AGAIN: &str = "Keys that are removed are fetched again when you sign in; with a signing extension, once you press \"Check my keys\". That needs the message that brought them to be there still, from someone who is an admin then. Otherwise an admin has to send them to you again.";

fn count(n: usize) -> String {
    match n {
        1 => "1 key".to_string(),
        n => format!("{n} keys"),
    }
}

fn dialog(step: &Step) -> Dialog {
    let stay = (Choice::Stay, "Stay signed in");
    let keep = (Choice::Keep, "Sign out and keep the keys on this device");
    match *step {
        Step::Checking => Dialog {
            title: "Signing out",
            text: vec![
                "Checking that your keys can be restored when you sign in again.".into(),
                FETCHED_AGAIN.into(),
            ],
            buttons: vec![stay],
        },
        Step::Removing => Dialog {
            title: "Signing out",
            text: vec![
                "Removing your keys from this device.".into(),
                FETCHED_AGAIN.into(),
            ],
            buttons: Vec::new(),
        },
        Step::Offer { keys, requests } => Dialog {
            title: "Remove your keys from this device?",
            text: vec![
                format!(
                    "This device stores {} for reading encrypted posts. Before a key is removed, your signing extension has to open the message that brings it back. Checking {} may ask your extension up to {}.",
                    count(keys),
                    if keys == 1 { "it" } else { "them" },
                    if requests == 1 { "once".to_string() } else { format!("{requests} times") },
                ),
                FETCHED_AGAIN.into(),
                NOT_ENCRYPTED.into(),
            ],
            buttons: vec![(Choice::Check, "Check, remove and sign out"), keep, stay],
        },
        Step::Left {
            going,
            only_copy,
            undelivered,
        } => {
            let mut text = Vec::new();
            if only_copy > 0 {
                text.push(if only_copy == 1 {
                    "1 key on this device could not be confirmed and may be the only copy. Without it, some encrypted posts could never be read again, so it is not removed.".to_string()
                } else {
                    format!("{only_copy} keys on this device could not be confirmed and may be the only copies. Without them, some encrypted posts could never be read again, so they are not removed.")
                });
            }
            if undelivered > 0 {
                text.push(format!(
                    "{} made on this device {} not been delivered to every member yet. You can deliver from the zone encryption page before you sign out.",
                    count(undelivered),
                    if undelivered == 1 { "has" } else { "have" }
                ));
            }
            if going > 0 {
                text.push(format!("{} will be removed. {FETCHED_AGAIN}", count(going)));
            }
            text.push(NOT_ENCRYPTED.into());
            Dialog {
                title: "Some keys would stay on this device",
                text,
                buttons: vec![keep, stay],
            }
        }
        Step::Stayed => Dialog {
            title: "Your keys are still on this device",
            text: vec![
                "You are signed out. This browser did not let the page read or remove your stored keys, so they were not removed. To try again, close other tabs of this site, sign in and sign out once more.".into(),
                NOT_ENCRYPTED.into(),
            ],
            buttons: vec![(Choice::Close, "Close")],
        },
        Step::AppKeyStayed => Dialog {
            title: "The installed app's key is still on this device",
            text: vec![
                "You are signed out, but this browser has not removed the installed app's key yet: no app opens with it, and clearing this site's data in the browser's settings removes it.".into(),
            ],
            buttons: vec![(Choice::Close, "Close")],
        },
    }
}

/// What the account has stored here.
pub struct Held {
    rows: Vec<StoredZoneKey>,
    refused: Vec<RefusedKey>,
    inbox: Option<String>,
    /// Whether recipient keys are on. While they are off, a sign-in neither
    /// restores the inbox key nor reads what was sent to it, so neither counts
    /// as something the relay gives back.
    recipient_keys: bool,
}

impl Held {
    async fn read(owner: &Owner) -> Option<Self> {
        let db = ForumDb::open().await.ok()?;
        let rows = db.zone_key_rows().await.ok()?;
        let inbox = match db
            .get_zone_kv(&inbox_key::local_id(owner.as_str()))
            .await
            .ok()?
        {
            Some(json) => Some(
                serde_json::from_str::<inbox_key::LocalInbox>(&json)
                    .ok()?
                    .sk_hex,
            ),
            None => None,
        };
        Some(Self {
            rows: rows
                .into_iter()
                .filter(|r| r.owner.as_deref() == Some(owner.as_str()))
                .collect(),
            refused: db.refused_keys_strict(owner).await.ok()?,
            inbox,
            recipient_keys: inbox_key::recipient_keys_enabled(),
        })
    }

    /// Read `owner`'s keys, or `None` when that fails or takes longer than
    /// `limit_ms`.
    pub async fn read_within(owner: &Owner, limit_ms: i32) -> Option<Self> {
        with_timeout(Self::read(owner), limit_ms).await.flatten()
    }

    /// How many keys there are, the inbox key included.
    pub fn keys(&self) -> usize {
        self.rows.len() + self.refused.len() + usize::from(self.inbox.is_some())
    }

    fn inbox_copy(&self) -> InboxCopy {
        match self.inbox {
            Some(_) => InboxCopy::Unconfirmed,
            None => InboxCopy::Absent,
        }
    }
}

thread_local! {
    static STEP: ArcRwSignal<Option<Step>> = ArcRwSignal::new(None);
    /// Counts sign-outs asked for: one the member left does nothing more.
    static RUN: Cell<u32> = const { Cell::new(0) };
    /// A sign-out was asked for, and the member has not stayed.
    static BEGUN: Cell<bool> = const { Cell::new(false) };
    static ANSWER: RefCell<Option<Rc<OneShot<Choice>>>> = const { RefCell::new(None) };
}

/// Whether a sign-out has begun. Its dialog says what the extension may be
/// asked, so nothing else opens messages then, nor once the account is gone.
pub(crate) fn has_begun() -> bool {
    BEGUN.with(Cell::get) || crate::auth::signed_out_here()
}

/// Note whether a sign-out has begun. When the member stays, messages that
/// open by themselves do so again.
pub(crate) fn set_begun(begun: bool) {
    if BEGUN.with(|b| b.replace(begun)) && !begun {
        opening::run_soon();
    }
}

fn show(step: Option<Step>) {
    STEP.with(|s| s.set(step));
}

/// Remove what `plan` says. False when that failed or took longer than
/// `limit_ms`; then nothing was removed.
pub async fn remove_within(owner: &Owner, plan: &Plan, limit_ms: i32) -> bool {
    let work = async {
        let db = ForumDb::open().await?;
        db.remove_confirmed_keys(owner, plan).await
    };
    matches!(with_timeout(work, limit_ms).await, Some(Ok(())))
}

/// Whether `ask` says yes. No answer, an answer that says nothing, or none
/// within `limit_ms` is a no.
pub async fn says_yes_within(ask: impl Future<Output = Option<bool>>, limit_ms: i32) -> bool {
    with_timeout(ask, limit_ms).await.flatten() == Some(true)
}

/// The note for the page after the sign-out, in this tab only.
mod stayed_note {
    const ID: &str = "nostr_bbs_keys_stayed";

    fn storage() -> Option<web_sys::Storage> {
        // Native builds (the unit tests) have no window to ask.
        if cfg!(not(target_arch = "wasm32")) {
            return None;
        }
        web_sys::window()?.session_storage().ok()?
    }
    pub fn leave() {
        if let Some(s) = storage() {
            let _ = s.set_item(ID, "1");
        }
    }
    pub fn is_there() -> bool {
        storage().is_some_and(|s| matches!(s.get_item(ID), Ok(Some(_))))
    }
    pub fn clear() {
        if let Some(s) = storage() {
            let _ = s.remove_item(ID);
        }
    }
}

/// Say what the last sign-out left, if it left anything. For the dialog, when
/// the page starts.
pub fn show_what_stayed() {
    if stayed_note::is_there() {
        show(Some(Step::Stayed));
    }
}

/// Say that the last sign-out left the installed app's key, or no longer say it.
pub(crate) fn app_key_stays(stays: bool) {
    let said = STEP.with(|s| s.with_untracked(|s| *s == Some(Step::AppKeyStayed)));
    if stays {
        show(Some(Step::AppKeyStayed));
    } else if said {
        show(None);
    }
}

/// Leave the sign-out where it is. Returns false while keys are being removed:
/// the member could not stay signed in with them.
fn leave() -> bool {
    if STEP.with(|s| s.with_untracked(|s| *s == Some(Step::Removing))) {
        return false;
    }
    // Whatever is still being asked, its result is not used.
    RUN.with(|r| r.set(r.get().wrapping_add(1)));
    show(None);
    set_begun(false);
    true
}

/// Show `step` and wait for the member.
async fn answer(step: Step) -> Choice {
    let slot = OneShot::new();
    ANSWER.with(|a| *a.borrow_mut() = Some(slot.clone()));
    show(Some(step));
    slot.wait().await
}

/// How to sign out. See [`use_sign_out`].
#[derive(Clone, Copy)]
pub struct SignOut {
    auth: AuthStore,
    store: Option<ZoneKeyStore>,
    /// The dialog, while there is one.
    pub dialog: Memo<Option<Dialog>>,
}

/// Sign-out for the current component.
pub fn use_sign_out() -> SignOut {
    let step = STEP.with(Clone::clone);
    SignOut {
        auth: crate::auth::use_auth(),
        store: super::store::try_use_zone_key_store(),
        dialog: Memo::new(move |_| step.with(|s| s.as_ref().map(dialog))),
    }
}

impl SignOut {
    /// Sign out and load `dest`. `done` hears how the sign-out itself went; it
    /// is not called when the member stays.
    pub fn request(self, dest: String, done: impl Fn(LogoutOutcome) + 'static) {
        self.settled(false, move || done(self.auth.logout_to(&dest)));
    }

    /// Sign out and load `dest` signed in with `key`, now that the member has
    /// `agreed`. `done` hears whether that went ahead. Whoever holds the code
    /// need not be the member who is signed in, so there is no dialog about that
    /// one's keys: those the relay has just given back go, the others stay, and
    /// an extension is asked nothing.
    pub fn switch_to(
        self,
        key: zeroize::Zeroizing<String>,
        agreed: crate::auth::Agreed,
        dest: String,
        done: impl Fn(Result<(), String>) + 'static,
    ) {
        self.settled(true, move || {
            done(self.auth.switch_to_local_key(&key, agreed, &dest))
        });
    }

    /// Settle the stored keys, `quietly` or with the dialog, then `sign_out`,
    /// unless the member stays.
    fn settled(self, quietly: bool, sign_out: impl FnOnce() + 'static) {
        if STEP.with(|s| s.with_untracked(Option::is_some)) {
            return;
        }
        let run = RUN.with(|r| {
            r.set(r.get().wrapping_add(1));
            r.get()
        });
        set_begun(true);
        spawn_local(async move {
            let go = self.settle_keys(run, quietly).await;
            if RUN.with(Cell::get) != run {
                return;
            }
            show(None);
            if go {
                sign_out();
            }
            // Not when the account has gone: the member stayed, or the
            // sign-out itself failed.
            if !crate::auth::signed_out_here() {
                set_begun(false);
            }
        });
    }

    /// Answer the dialog.
    pub fn choose(self, choice: Choice) {
        if matches!(choice, Choice::Stay | Choice::Close) {
            if !leave() {
                return;
            }
            stayed_note::clear();
        }
        if let Some(slot) = ANSWER.with(|a| a.borrow_mut().take()) {
            slot.fill(choice);
        }
    }

    /// Remove what may go. Returns whether to sign out.
    async fn settle_keys(self, run: u32, quietly: bool) -> bool {
        let show = |step: Step| {
            if !quietly {
                show(Some(step));
            }
        };
        let leave_note = || {
            if !quietly {
                stayed_note::leave();
            }
        };
        let live = move || RUN.with(Cell::get) == run;
        let me = self.auth.pubkey().get_untracked();
        let Some(owner) = me.as_deref().and_then(Owner::parse) else {
            return true;
        };
        let mut read = std::pin::pin!(Held::read_within(&owner, STORAGE_LIMIT_MS));
        let held = match with_timeout(&mut read, QUIET_MS).await {
            Some(held) => held,
            None => {
                show(Step::Checking);
                read.await
            }
        };
        if !live() {
            return false;
        }
        let Some(held) = held else {
            leave_note();
            return true;
        };
        if held.keys() == 0 {
            return true;
        }
        show(Step::Checking);
        let ground = self.store.and_then(|s| s.sign_out_ground(&owner));
        let found = Found {
            served: Rc::default(),
            inbox: Rc::new(Cell::new(held.inbox_copy())),
        };
        if let Some((relay, signer)) = ground {
            let wraps = fetch_wraps(&relay, &owner, &held).await;
            let backup = fetch_backup(&relay, &owner, &held).await;
            let is_admin = |pubkey: String| async move { fetch_is_admin(&pubkey).await };
            if !live() {
                return false;
            }
            let held = &held;
            let offer = |requests| async move {
                if quietly {
                    return Choice::Keep;
                }
                let keys = held.keys();
                answer(Step::Offer { keys, requests }).await
            };
            let backup = backup.as_ref();
            match check(
                &signer, &owner, held, &wraps, backup, is_admin, &found, offer,
            )
            .await
            {
                Choice::Stay | Choice::Close => return false,
                // Asked for as it is: nothing is confirmed, nothing goes.
                Choice::Keep => return true,
                Choice::Check => {}
            }
        }
        if !live() {
            return false;
        }
        let plan = plan(
            &owner,
            &held.rows,
            &held.refused,
            found.inbox.get(),
            &found.served.borrow(),
        );
        if plan.kept() > 0 {
            let left = Step::Left {
                going: plan.rows.len() + plan.refused.len() + usize::from(plan.inbox),
                only_copy: plan.only_copy,
                undelivered: plan.undelivered,
            };
            if !quietly && answer(left).await != Choice::Keep {
                return false;
            }
        }
        show(Step::Removing);
        // The sync must not store a key again after it was removed, nor write
        // back the list of wraps it has dealt with.
        if let Some(store) = self.store {
            store.end_for_sign_out(&plan.unmark);
        }
        if !remove_within(&owner, &plan, STORAGE_LIMIT_MS).await {
            leave_note();
        }
        true
    }
}

/// What confirming found so far; kept when time runs out.
struct Found {
    served: Rc<RefCell<Vec<Served>>>,
    inbox: Rc<Cell<InboxCopy>>,
}

fn inbox_signer(held: &Held) -> Option<nostr_bbs_core::signer::PrfSigner> {
    held.inbox
        .as_deref()
        .and_then(|sk| inbox_key::inbox_signer(sk).ok())
}

/// The most requests an extension gets: two for each wrap it still has to
/// open, one for the inbox key's backup.
fn requests_for(wraps: &[NostrEvent], held: &Held, owner: &Owner, backup: bool) -> usize {
    let inbox = inbox_signer(held);
    let inbox_pk = inbox.as_ref().map(|s| s.public_key());
    let to_identity = wraps
        .iter()
        .filter(|w| inbox_key::opener_for(w, inbox_pk, owner.as_str()) == Some(Opener::Identity))
        .filter(|w| opening::opened_before(owner.as_str(), &w.id).is_none())
        .count();
    to_identity * 2 + usize::from(backup)
}

async fn page(relay: &RelayConnection, filter: Filter) -> Option<Vec<NostrEvent>> {
    let slot: Rc<OneShot<()>> = OneShot::new();
    let got: Rc<RefCell<Vec<NostrEvent>>> = Rc::default();
    let (sink, done) = (got.clone(), slot.clone());
    let sub = relay.subscribe(
        vec![filter],
        Rc::new(move |ev| sink.borrow_mut().push(ev)),
        Some(Rc::new(move || done.fill(()))),
    );
    let ended = with_timeout(slot.wait(), PAGE_WAIT_MS).await;
    relay.unsubscribe(&sub);
    ended?;
    let out = got.borrow().clone();
    Some(out)
}

/// The inbox key's backup, while that counts ([`Held::recipient_keys`]).
async fn fetch_backup(relay: &RelayConnection, owner: &Owner, held: &Held) -> Option<NostrEvent> {
    if held.inbox.is_none() || !held.recipient_keys {
        return None;
    }
    let filter = Filter {
        authors: Some(vec![owner.as_str().to_string()]),
        kinds: Some(vec![inbox_key::KIND_APP_DATA]),
        d_tags: Some(vec![inbox_key::BACKUP_D_TAG.to_string()]),
        ..Default::default()
    };
    let events = page(relay, filter).await?;
    inbox_key::pick_backup(&events, owner.as_str()).cloned()
}

/// The wraps that could confirm the keys. What the relay did not deliver is
/// simply missing, and its keys stay; so is one the extension could not open
/// before, which would only end the check.
async fn fetch_wraps(relay: &RelayConnection, owner: &Owner, held: &Held) -> Vec<NostrEvent> {
    let inbox = inbox_signer(held);
    let to =
        inbox_key::subscription_targets(owner.as_str(), inbox.as_ref().map(|s| s.public_key()));
    let mut out: Vec<NostrEvent> = Vec::new();
    match ask(owner, &held.rows, &held.refused) {
        Ask::Nothing => {}
        Ask::ByIds(ids) => {
            for ids in ids.chunks(IDS_PER_REQUEST) {
                let filter = Filter {
                    ids: Some(ids.to_vec()),
                    ..super::store::wrap_filter(to.clone(), None)
                };
                match page(relay, filter).await {
                    Some(evs) => out.extend(evs),
                    None => break,
                }
            }
        }
        Ask::All => {
            let mut until = None;
            for _ in 0..MAX_PAGES {
                let filter = super::store::wrap_filter(to.clone(), until);
                let Some(evs) = page(relay, filter).await else {
                    break;
                };
                let before = out.len();
                for ev in evs {
                    if !out.iter().any(|o| o.id == ev.id) {
                        out.push(ev);
                    }
                }
                if out.len() == before {
                    break;
                }
                until = out.iter().map(|e| e.created_at).min();
            }
        }
    }
    out.retain(|w| !opening::set_aside_before(owner.as_str(), &w.id));
    out
}

/// Confirm the keys, after `offer` has told an extension member how many
/// requests that takes. Without any, because everything was opened on this
/// page before, there is nothing to ask the member. Returns their choice.
#[allow(clippy::too_many_arguments)]
async fn check<A, O>(
    signer: &Rc<dyn Signer>,
    owner: &Owner,
    held: &Held,
    wraps: &[NostrEvent],
    backup: Option<&NostrEvent>,
    is_admin: impl Fn(String) -> A,
    found: &Found,
    offer: impl FnOnce(usize) -> O,
) -> Choice
where
    A: Future<Output = Option<bool>>,
    O: Future<Output = Choice>,
{
    let extension = signer.raw_key_bytes().is_none();
    let requests = requests_for(wraps, held, owner, backup.is_some());
    if extension && requests > 0 {
        let choice = offer(requests).await;
        if choice != Choice::Check {
            return choice;
        }
        show(Some(Step::Checking));
    }
    let work = confirm(signer, owner, held, wraps, backup, is_admin, found);
    if extension {
        work.await;
    } else {
        let _ = with_timeout(work, CONFIRM_LIMIT_MS).await;
    }
    Choice::Check
}

/// Open the wraps one at a time and note what they yield, until every key is
/// confirmed or the extension does not open one. `is_admin` asks the relay
/// whether a public key is an admin's now.
async fn confirm<A>(
    signer: &Rc<dyn Signer>,
    owner: &Owner,
    held: &Held,
    wraps: &[NostrEvent],
    backup: Option<&NostrEvent>,
    is_admin: impl Fn(String) -> A,
    found: &Found,
) where
    A: Future<Output = Option<bool>>,
{
    let extension = signer.raw_key_bytes().is_none();
    let kind = if extension {
        SignerKind::CanRefuse
    } else {
        SignerKind::Local
    };
    if let (Some(sk), Some(ev), true) = (&held.inbox, backup, held.recipient_keys) {
        let opened = with_timeout(inbox_key::open_backup(&**signer, ev), ANSWER_LIMIT_MS).await;
        match opened {
            Some(Ok(b)) if b.sk_hex.eq_ignore_ascii_case(sk) => {
                found.inbox.set(InboxCopy::Confirmed)
            }
            Some(Ok(_)) => {}
            _ if extension => return,
            _ => {}
        }
    }
    let inbox = inbox_signer(held);
    let inbox = inbox.as_ref().map(|s| s as &dyn Signer);
    let mut admins: HashMap<String, bool> = HashMap::new();
    for wrap in wraps {
        let now = plan(
            owner,
            &held.rows,
            &held.refused,
            found.inbox.get(),
            &found.served.borrow(),
        );
        let inbox_left = usize::from(found.inbox.get() == InboxCopy::Unconfirmed);
        if now.only_copy == inbox_left {
            return; // every zone key is confirmed
        }
        // What was opened on this page before is not asked about again, nor is
        // a ticket's second look at the same layers.
        let signer = opening::opened_before(owner.as_str(), &wrap.id)
            .unwrap_or_else(|| opening::remembering(signer.clone()));
        let opened = inbox_key::open_for_sync(wrap, inbox, &*signer, kind, Attempt::First);
        let (sealer, rumor, opener) = match with_timeout(opened, ANSWER_LIMIT_MS).await {
            Some(Ok(v)) => v,
            Some(Err(WrapOutcome::Unreadable | WrapOutcome::Settled)) => continue,
            _ if extension => return,
            _ => continue,
        };
        let groups = super::tickets::zone_groups_enabled();
        let key = match super::tickets::route(rumor.kind, groups) {
            super::tickets::Route::Ignore => None,
            super::tickets::Route::Grant => {
                // Asked now: an answer from earlier in the session may be old.
                let admin = match admins.get(&sealer) {
                    Some(a) => *a,
                    None => {
                        let ask = is_admin(sealer.clone());
                        let a = says_yes_within(ask, ADMIN_CHECK_TIMEOUT_MS).await;
                        admins.insert(sealer.clone(), a);
                        a
                    }
                };
                super::validate_grant(&rumor, &sealer, admin, 0).ok()
            }
            super::tickets::Route::Ticket => {
                let again = async {
                    let _ = super::tickets::ensure_bindings_loaded().await;
                    super::tickets::open_ticket(wrap, inbox, &*signer).await
                };
                let Some(ticket) = with_timeout(again, ANSWER_LIMIT_MS).await else {
                    return;
                };
                match super::tickets::ticket_verdict(
                    ticket,
                    owner.as_str(),
                    super::tickets::loaded_bindings().as_ref(),
                    super::store::now_secs(),
                ) {
                    super::tickets::TicketVerdict::Accept(key) => Some(*key),
                    _ => None,
                }
            }
        };
        if let Some(key) = key {
            found.served.borrow_mut().push(Served {
                wrap_id: wrap.id.clone(),
                key,
                via_inbox: opener == Opener::Inbox,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asking_to_sign_out_holds_every_message_until_the_member_stays() {
        use crate::utils::host::virtual_time as clock;
        leptos::prelude::Owner::new().with(|| {
            let out = SignOut {
                auth: AuthStore::for_tests(),
                store: None,
                dialog: Memo::new(|_| None),
            };
            assert!(!has_begun());
            let left = Rc::new(Cell::new(false));
            let told = left.clone();
            out.request("/".into(), move |_| told.set(true));
            assert!(has_begun(), "from the press on");
            out.choose(Choice::Stay);
            assert!(!has_begun());
            clock::settle();
            assert!(!left.get() && !has_begun());
        });
    }

    #[test]
    fn signing_out_does_not_ask_about_a_message_set_aside() {
        use crate::utils::host::{spawn_local, virtual_time as clock};
        leptos::prelude::Owner::new().with(|| {
            let owner = Owner::parse(&"ab".repeat(32)).unwrap();
            let row = |grant: &str| -> StoredZoneKey {
                serde_json::from_value(serde_json::json!({
                    "id": grant, "zone": "z", "epoch": 1, "secret": "", "pubkey": "",
                    "granted_by": "", "received_at": 1, "owner": owner.as_str(),
                    "grant_id": grant,
                }))
                .unwrap()
            };
            let held = Held {
                rows: vec![row("opens"), row("aside")],
                refused: Vec::new(),
                inbox: None,
                recipient_keys: false,
            };
            opening::set_aside_for_tests(owner.as_str(), "aside");
            let relay = RelayConnection::for_tests();
            let found: Rc<RefCell<Option<Vec<String>>>> = Rc::default();
            let (out, r) = (found.clone(), relay.clone());
            spawn_local(async move {
                let wraps = fetch_wraps(&r, &owner, &held).await;
                *out.borrow_mut() = Some(wraps.iter().map(|w| w.id.clone()).collect());
            });
            clock::settle();
            let (sub, _) = relay.test_subscriptions().remove(0);
            for id in ["opens", "aside"] {
                let wrap = serde_json::json!({
                    "id": id, "pubkey": "", "created_at": 1, "kind": 1059, "tags": [],
                    "content": "", "sig": "",
                });
                relay.test_deliver(&sub, serde_json::from_value(wrap).unwrap());
            }
            relay.test_receipt(&sub, true);
            clock::settle();
            assert_eq!(*found.borrow(), Some(vec!["opens".to_string()]));
        });
    }

    fn choices(step: Step) -> Vec<Choice> {
        dialog(&step).buttons.iter().map(|(c, _)| *c).collect()
    }

    #[test]
    fn an_extension_member_is_told_the_cost_before_anything_is_asked() {
        let step = Step::Offer {
            keys: 3,
            requests: 6,
        };
        let d = dialog(&step);
        assert!(d.text[0].contains("stores 3 keys"));
        assert!(d.text[0].contains("may ask your extension up to 6 times"));
        assert_eq!(d.text[1..], [FETCHED_AGAIN, NOT_ENCRYPTED]);
        assert_eq!(choices(step), [Choice::Check, Choice::Keep, Choice::Stay]);
    }

    #[test]
    fn keys_that_may_be_the_only_copy_are_named_and_never_offered_for_removal() {
        let step = |only_copy, undelivered| Step::Left {
            going: 0,
            only_copy,
            undelivered,
        };
        let one = dialog(&step(1, 0));
        assert!(one.text[0].starts_with("1 key on this device could not be confirmed"));
        assert!(one.text[0].ends_with("it is not removed."));
        let two = dialog(&step(2, 1));
        assert!(two.text[0].contains("2 keys") && two.text[0].ends_with("they are not removed."));
        assert!(two.text[1].starts_with("1 key made on this device has not been delivered"));
        for s in [step(1, 0), step(0, 1), step(2, 2)] {
            assert_eq!(choices(s.clone()), [Choice::Keep, Choice::Stay]);
            assert_eq!(dialog(&s).text.last().unwrap(), NOT_ENCRYPTED);
        }
    }

    #[test]
    fn the_member_can_leave_while_it_checks() {
        assert_eq!(choices(Step::Checking), [Choice::Stay]);
        let run = RUN.with(Cell::get);
        show(Some(Step::Checking));
        assert!(leave());
        assert_ne!(RUN.with(Cell::get), run, "what is still asked is not used");
        assert!(STEP.with(|s| s.with_untracked(Option::is_none)));
    }

    #[test]
    fn there_is_no_way_back_once_keys_are_being_removed() {
        assert!(choices(Step::Removing).is_empty());
        let run = RUN.with(Cell::get);
        show(Some(Step::Removing));
        assert!(!leave());
        assert_eq!(RUN.with(Cell::get), run);
        assert!(STEP.with(|s| s.with_untracked(Option::is_some)));
        show(None);
    }

    #[test]
    fn the_app_s_key_that_stayed_is_told_in_one_sentence_until_it_goes() {
        let shown = || STEP.with(|s| s.with_untracked(Clone::clone));
        app_key_stays(true);
        let said = dialog(&shown().unwrap());
        assert_eq!(said.text.len(), 1);
        assert_eq!(said.text[0].matches('.').count(), 1, "{}", said.text[0]);
        app_key_stays(false);
        assert_eq!(shown(), None);
        // Nothing else that is shown goes with it.
        show(Some(Step::Stayed));
        app_key_stays(false);
        assert_eq!(shown(), Some(Step::Stayed));
        show(None);
    }

    #[test]
    fn the_member_is_told_what_brings_removed_keys_back() {
        for step in [
            Step::Checking,
            Step::Removing,
            Step::Offer {
                keys: 1,
                requests: 2,
            },
            Step::Left {
                going: 1,
                only_copy: 1,
                undelivered: 0,
            },
        ] {
            let said = dialog(&step).text.join(" ");
            assert!(said.contains(FETCHED_AGAIN), "{step:?}");
        }
        assert!(FETCHED_AGAIN.contains("an admin has to send them to you again"));
        assert_eq!(choices(Step::Stayed), [Choice::Close]);
        assert!(dialog(&Step::Stayed).text[0].starts_with("You are signed out."));
    }

    // -- Confirming, with stand-ins for the relay's answers ------------------

    use crate::zone_crypto::grant_sync_sim::Ext;
    use crate::zone_crypto::{build_grant_wrap, ZoneKey};
    use futures::executor::block_on;
    use nostr_bbs_core::keys::{generate_keypair, pubkey_hex};
    use nostr_bbs_core::signer::PrfSigner;

    fn new_key(epoch: u32) -> ZoneKey {
        let pair = generate_keypair().unwrap();
        let secret = hex::encode(pair.secret.as_bytes());
        ZoneKey {
            zone: "z".into(),
            epoch,
            pubkey: pair.public.to_hex(),
            secret,
            granted_by: String::new(),
            received_at: 1,
            group: None,
            pending_delivery: false,
        }
    }

    struct Member {
        admin: PrfSigner,
        me: Rc<dyn Signer>,
        owner: Owner,
        keys: Vec<ZoneKey>,
        wraps: Vec<NostrEvent>,
        inbox: Option<String>,
        recipient_keys: bool,
    }

    /// A member with `n` keys, each with a grant to their identity.
    fn member(me: Rc<dyn Signer>, n: u32) -> Member {
        let admin = PrfSigner::new(generate_keypair().unwrap());
        let keys: Vec<ZoneKey> = (1..=n).map(new_key).collect();
        let wraps = keys
            .iter()
            .map(|k| block_on(build_grant_wrap(&admin, me.public_key(), k, 1)).unwrap())
            .collect();
        Member {
            owner: Owner::parse(me.public_key()).unwrap(),
            admin,
            me,
            keys,
            wraps,
            inbox: None,
            recipient_keys: false,
        }
    }

    impl Member {
        fn held(&self) -> Held {
            Held {
                rows: self
                    .keys
                    .iter()
                    .map(|k| StoredZoneKey::owned(&self.owner, k))
                    .collect(),
                refused: Vec::new(),
                inbox: self.inbox.clone(),
                recipient_keys: self.recipient_keys,
            }
        }
        /// What a sign-out would do when the relay answers `admin`.
        fn plan(&self, backup: Option<&NostrEvent>, admin: Option<bool>) -> Plan {
            let held = self.held();
            let found = Found {
                served: Rc::default(),
                inbox: Rc::new(Cell::new(held.inbox_copy())),
            };
            block_on(confirm(
                &self.me,
                &self.owner,
                &held,
                &self.wraps,
                backup,
                |pk| {
                    assert_eq!(pk, self.admin.public_key());
                    async move { admin }
                },
                &found,
            ));
            let served = found.served.borrow();
            plan(&self.owner, &held.rows, &[], found.inbox.get(), &served)
        }
    }

    fn in_the_page() -> Rc<dyn Signer> {
        Rc::new(PrfSigner::new(generate_keypair().unwrap()))
    }

    #[test]
    fn a_key_goes_only_when_the_relay_says_its_sender_is_an_admin_now() {
        let m = member(in_the_page(), 2);
        let yes = m.plan(None, Some(true));
        assert_eq!((yes.rows.len(), yes.kept()), (2, 0));
        for (answer, what) in [(Some(false), "not an admin"), (None, "no answer")] {
            let p = m.plan(None, answer);
            assert_eq!((p.rows.len(), p.kept()), (0, 2), "{what}");
        }
    }

    #[test]
    fn keys_whose_grants_are_all_open_already_are_confirmed_without_asking() {
        let me = PrfSigner::new(generate_keypair().unwrap());
        let ext = Rc::new(Ext::new(me, |_, _| false));
        let m = member(ext.clone(), 2);
        let held = m.held();
        let run = |choice: Choice| {
            let found = Found {
                served: Rc::default(),
                inbox: Rc::new(Cell::new(held.inbox_copy())),
            };
            let offered = Cell::new(None);
            let made = block_on(check(
                &m.me,
                &m.owner,
                &held,
                &m.wraps,
                None,
                |_| async { Some(true) },
                &found,
                |requests| {
                    offered.set(Some(requests));
                    async move { choice }
                },
            ));
            let kept = plan(
                &m.owner,
                &held.rows,
                &[],
                found.inbox.get(),
                &found.served.borrow(),
            );
            (offered.get(), made, kept.rows.len(), kept.kept())
        };
        assert_eq!(run(Choice::Keep), (Some(4), Choice::Keep, 0, 2));
        assert_eq!(ext.calls.get(), 0);
        for wrap in &m.wraps {
            let _ = opening::open_for_reader(wrap, &m.me, || {});
        }
        block_on(opening::open_for_tests());
        assert_eq!(ext.calls.get(), 4);
        assert_eq!(run(Choice::Stay), (None, Choice::Check, 2, 0));
        assert_eq!(ext.calls.get(), 4, "not asked again");
        show(None);
    }

    #[test]
    fn an_extension_that_refuses_is_not_asked_again() {
        let me = PrfSigner::new(generate_keypair().unwrap());
        let ext = Rc::new(Ext::new(me, |n, _| n >= 2));
        let m = member(ext.clone(), 3);
        let p = m.plan(None, Some(true));
        assert_eq!((p.rows.len(), p.kept()), (1, 2));
        assert_eq!(ext.calls.get(), 3, "one grant, then one refusal");
    }

    #[test]
    fn the_inbox_key_and_its_grants_count_only_while_recipient_keys_are_on() {
        let mut m = member(in_the_page(), 1);
        let inbox = PrfSigner::new(generate_keypair().unwrap());
        let sk = hex::encode(inbox.raw_key_bytes().unwrap());
        assert_eq!(
            pubkey_hex(&inbox.raw_key_bytes().unwrap()).unwrap(),
            inbox.public_key()
        );
        let to_inbox = new_key(9);
        m.wraps
            .push(block_on(build_grant_wrap(&m.admin, inbox.public_key(), &to_inbox, 1)).unwrap());
        m.keys.push(to_inbox);
        let backup = block_on(inbox_key::build_backup(&*m.me, &sk, 1)).unwrap();
        m.inbox = Some(sk);
        let off = m.plan(Some(&backup), Some(true));
        assert_eq!((off.rows.len(), off.inbox, off.only_copy), (1, false, 2));
        m.recipient_keys = true;
        let on = m.plan(Some(&backup), Some(true));
        assert_eq!((on.rows.len(), on.inbox, on.kept()), (2, true, 0));
        let lost = m.plan(None, Some(true));
        assert_eq!((lost.rows.len(), lost.inbox, lost.only_copy), (1, false, 2));
    }

    #[test]
    fn the_count_is_the_most_an_extension_may_be_asked() {
        let m = member(in_the_page(), 3);
        let held = m.held();
        assert_eq!(requests_for(&m.wraps, &held, &m.owner, false), 6);
        assert_eq!(requests_for(&m.wraps, &held, &m.owner, true), 7);
    }

    /// Storage needs a browser, so who may call it is checked in the text.
    #[test]
    fn keys_are_removed_nowhere_but_at_the_end_of_a_sign_out_the_member_asked_for() {
        let code = |src: &str| -> String {
            let src = src.split("#[cfg(test)]\nmod tests").next().unwrap();
            src.lines()
                .map(str::trim)
                .filter(|l| !l.starts_with("//"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        // The next sign-in asks for the grants by id, for both kinds of
        // address, and each stays noted until it is dealt with.
        let store = code(include_str!("store.rs"));
        assert_eq!(store.matches(".fetch_noted(").count(), 2);
        let dealt_with = store.split_once("async fn mark_processed(").unwrap().1;
        assert!(dealt_with.contains("db.looked_at_again(lease.owner(), wrap_id)"));
        let this = code(include_str!("sign_out.rs"));
        assert_eq!(this.matches("remove_confirmed_keys(").count(), 1);
        assert_eq!(
            this.matches("remove_within(").count(),
            2,
            "itself, one call"
        );
        for other in [
            include_str!("../auth/mod.rs"),
            include_str!("../auth/session.rs"),
            include_str!("store.rs"),
        ] {
            assert!(!code(other).contains("remove_confirmed_keys("));
        }
        // A sign-in puts the grants of removed keys back in line before it
        // reads which wraps, and how much of the backlog, are done.
        let load = code(include_str!("store.rs"));
        let again = load
            .find("db.look_again_at_removed(owner)")
            .expect("called");
        for read in [
            "ownerless_checked_id(owner)) .await",
            "db.get_zone_kv(&kv_processed())",
            "parse_marker(db.get_zone_kv(&id)",
        ] {
            assert!(again < load.find(read).expect(read), "{read}");
        }
        // Between planning and removing, the member has said yes to what stays.
        // What the checks are asked with: the real answers, not a constant.
        assert!(this.contains("recipient_keys: inbox_key::recipient_keys_enabled(),"));
        let settle = this.split_once("async fn settle_keys(").unwrap().1;
        assert!(settle.contains(
            "let is_admin = |pubkey: String| async move { fetch_is_admin(&pubkey).await };"
        ));
        let (before, after) = settle.split_once("remove_within(&owner, &plan").unwrap();
        assert!(
            before.contains("if !quietly && answer(left).await != Choice::Keep { return false; }")
        );
        assert!(before.contains("if !live() { return false; } let plan = plan("));
        // Storage that fails leaves a note and never the member signed in.
        assert!(before.contains("else { leave_note(); return true; }"));
        let end = "STORAGE_LIMIT_MS).await { leave_note(); } true }";
        assert!(after.trim_start_matches(", ").starts_with(end));
        // The sync ends first, and an extension is asked only after the offer.
        let last = before.rfind("show(Step::Removing)").unwrap();
        assert!(before[last..].contains("store.end_for_sign_out(&plan.unmark)"));
        assert!(before.contains("match check( &signer, &owner, held, &wraps, backup,"));
        assert!(!before.contains("confirm("));
        // A switch by a sign-in code says nothing about the first account's
        // keys: no step is shown, no extension asked, no note left.
        assert!(this.contains("self.settled(true, move || { done(self.auth.switch_to_local_key("));
        for quiet in [
            "let show = |step: Step| { if !quietly { show(Some(step)); } };",
            "let leave_note = || { if !quietly { stayed_note::leave(); } };",
            "if quietly { return Choice::Keep; }",
        ] {
            assert!(before.contains(quiet), "{quiet}");
        }
        assert_eq!(before.matches("show(Some(").count(), 1);
        assert_eq!(settle.matches("stayed_note::leave()").count(), 1);
    }
}
