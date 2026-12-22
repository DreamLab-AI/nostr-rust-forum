//! Signing out, with the account's stored zone keys (ADR-2016, "Stored keys
//! when signing out").
//!
//! [`SignOut::request`] is what every sign-out button calls. It confirms which
//! of the account's keys the relay would give back, removes those, and signs
//! out. When some cannot be confirmed, or when confirming would ask a signing
//! extension, it opens a dialog first; both clients render [`Dialog`].
//!
//! [`super::log_out`] decides what may go. This module asks the relay, runs
//! the dialog, and hands the decision to storage. Whatever goes wrong on the
//! way (no relay, no answer, a refusal, a storage error), the keys stay.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::NostrEvent;
use wasm_bindgen_futures::spawn_local;

use super::grant_backlog::{Attempt, SignerKind, WrapOutcome};
use super::inbox_key::{self, Opener};
use super::key_owner::{Owner, RefusedKey};
use super::log_out::{ask, plan, Ask, InboxCopy, Plan, Served};
use super::store::{fetch_is_admin, with_timeout, ZoneKeyStore, ADMIN_CHECK_TIMEOUT_MS};
use crate::auth::{AuthStore, LogoutOutcome};
use crate::relay::{Filter, OneShot, RelayConnection};
use crate::stores::indexed_db::{ForumDb, StoredZoneKey};

/// How long the relay may take over one page of messages.
const PAGE_WAIT_MS: i32 = 8_000;
/// How long confirming may take with a key held by the page.
const CONFIRM_LIMIT_MS: i32 = 20_000;
/// How long an extension may take over one message.
const ANSWER_LIMIT_MS: i32 = crate::relay::sign_in::ASK_AGAIN_AFTER_MS;
/// Most pages of messages read; keys whose grants lie beyond stay.
const MAX_PAGES: usize = 40;
/// Most wraps asked for by id at once.
const IDS_PER_REQUEST: usize = 100;

/// What the member can answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Ask the extension, remove what is confirmed, then sign out.
    Check,
    /// Sign out; keys that were not confirmed stay on this device.
    Keep,
    /// Do nothing.
    Stay,
}

/// Where the sign-out is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Confirming, or removing.
    Checking,
    /// An extension would be asked: say so first.
    Offer { keys: usize, requests: usize },
    /// Some keys were not confirmed.
    Left {
        only_copy: usize,
        undelivered: usize,
    },
    /// The stored keys could not be read or removed.
    Failed,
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
            text: vec!["Checking that your keys can be restored when you sign in again.".into()],
            buttons: vec![stay],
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
                NOT_ENCRYPTED.into(),
            ],
            buttons: vec![(Choice::Check, "Check, remove and sign out"), keep, stay],
        },
        Step::Left {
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
            text.push(NOT_ENCRYPTED.into());
            Dialog {
                title: "Some keys would stay on this device",
                text,
                buttons: vec![keep, stay],
            }
        }
        Step::Failed => Dialog {
            title: "Your keys could not be checked",
            text: vec![
                "This browser did not let the page read or remove your stored keys, so they stay on this device.".into(),
                NOT_ENCRYPTED.into(),
            ],
            buttons: vec![keep, stay],
        },
    }
}

/// What the account has stored here.
struct Held {
    rows: Vec<StoredZoneKey>,
    refused: Vec<RefusedKey>,
    inbox: Option<String>,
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
        })
    }

    fn keys(&self) -> usize {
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
    static ANSWER: RefCell<Option<Rc<OneShot<Choice>>>> = const { RefCell::new(None) };
}

fn show(step: Option<Step>) {
    STEP.with(|s| s.set(step));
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
        if STEP.with(|s| s.with_untracked(Option::is_some)) {
            return;
        }
        let run = RUN.with(|r| {
            r.set(r.get().wrapping_add(1));
            r.get()
        });
        spawn_local(async move {
            let go = self.settle_keys(run).await;
            if RUN.with(Cell::get) != run {
                return;
            }
            show(None);
            if go {
                done(self.auth.logout_to(&dest));
            }
        });
    }

    /// Answer the dialog.
    pub fn choose(self, choice: Choice) {
        if choice == Choice::Stay {
            // Whatever is still being asked, its result is not used.
            RUN.with(|r| r.set(r.get().wrapping_add(1)));
            show(None);
        }
        if let Some(slot) = ANSWER.with(|a| a.borrow_mut().take()) {
            slot.fill(choice);
        }
    }

    /// Remove what may go. Returns whether to sign out.
    async fn settle_keys(self, run: u32) -> bool {
        let live = move || RUN.with(Cell::get) == run;
        let me = self.auth.pubkey().get_untracked();
        let Some(owner) = me.as_deref().and_then(Owner::parse) else {
            return true;
        };
        let Some(held) = Held::read(&owner).await else {
            return answer(Step::Failed).await == Choice::Keep;
        };
        if held.keys() == 0 {
            return true;
        }
        show(Some(Step::Checking));
        let ground = self.store.and_then(|s| s.sign_out_ground(&owner));
        let mut found = Found {
            served: Rc::default(),
            inbox: Rc::new(Cell::new(held.inbox_copy())),
        };
        if let Some((relay, signer)) = ground {
            let wraps = fetch_wraps(&relay, &owner, &held).await;
            if !live() {
                return false;
            }
            if signer.raw_key_bytes().is_none() {
                let requests = requests_for(&wraps, &held, &owner);
                if requests > 0 {
                    let offer = Step::Offer {
                        keys: held.keys(),
                        requests,
                    };
                    match answer(offer).await {
                        Choice::Stay => return false,
                        // Asked for as it is: nothing is confirmed, nothing goes.
                        Choice::Keep => return true,
                        Choice::Check => show(Some(Step::Checking)),
                    }
                    confirm(&relay, &signer, &owner, &held, &wraps, &mut found).await;
                }
            } else {
                let work = confirm(&relay, &signer, &owner, &held, &wraps, &mut found);
                let _ = with_timeout(work, CONFIRM_LIMIT_MS).await;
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
                only_copy: plan.only_copy,
                undelivered: plan.undelivered,
            };
            if answer(left).await != Choice::Keep {
                return false;
            }
        }
        if self.remove(&owner, &plan).await {
            return true;
        }
        if answer(Step::Failed).await == Choice::Keep {
            return true;
        }
        // The key sync ended before the removal was tried: start it again.
        if let Some(w) = web_sys::window() {
            let _ = w.location().reload();
        }
        false
    }

    async fn remove(self, owner: &Owner, plan: &Plan) -> bool {
        // The sync must not store a key again after it was removed, nor write
        // back the list of wraps it has dealt with.
        if let Some(store) = self.store {
            store.end_for_sign_out(&plan.unmark);
        }
        match ForumDb::open().await {
            Ok(db) => db.remove_confirmed_keys(owner, plan).await.is_ok(),
            Err(_) => false,
        }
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

/// Requests an extension gets: two for each wrap it has to open, one for the
/// inbox key's backup.
fn requests_for(wraps: &[NostrEvent], held: &Held, owner: &Owner) -> usize {
    let inbox = inbox_signer(held);
    let inbox_pk = inbox.as_ref().map(|s| s.public_key());
    let to_identity = wraps
        .iter()
        .filter(|w| inbox_key::opener_for(w, inbox_pk, owner.as_str()) == Some(Opener::Identity))
        .count();
    to_identity * 2 + usize::from(held.inbox.is_some())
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

/// The wraps that could confirm the keys. What the relay did not deliver is
/// simply missing, and its keys stay.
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
    out
}

/// Open the wraps one at a time and note what they yield, until every key is
/// confirmed or the extension does not open one.
async fn confirm(
    relay: &RelayConnection,
    signer: &Rc<dyn Signer>,
    owner: &Owner,
    held: &Held,
    wraps: &[NostrEvent],
    found: &mut Found,
) {
    let extension = signer.raw_key_bytes().is_none();
    let kind = if extension {
        SignerKind::CanRefuse
    } else {
        SignerKind::Local
    };
    if let Some(sk) = &held.inbox {
        let filter = Filter {
            authors: Some(vec![owner.as_str().to_string()]),
            kinds: Some(vec![inbox_key::KIND_APP_DATA]),
            d_tags: Some(vec![inbox_key::BACKUP_D_TAG.to_string()]),
            ..Default::default()
        };
        let events = page(relay, filter).await.unwrap_or_default();
        if let Some(ev) = inbox_key::pick_backup(&events, owner.as_str()) {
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
        let opened = inbox_key::open_for_sync(wrap, inbox, &**signer, kind, Attempt::First);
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
                        let a = with_timeout(fetch_is_admin(&sealer), ADMIN_CHECK_TIMEOUT_MS)
                            .await
                            .flatten()
                            .unwrap_or(false);
                        admins.insert(sealer.clone(), a);
                        a
                    }
                };
                super::validate_grant(&rumor, &sealer, admin, 0).ok()
            }
            super::tickets::Route::Ticket => {
                let _ = super::tickets::ensure_bindings_loaded().await;
                let ticket = super::tickets::open_ticket(wrap, inbox, &**signer).await;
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
        assert_eq!(d.text[1], NOT_ENCRYPTED);
        assert_eq!(choices(step), [Choice::Check, Choice::Keep, Choice::Stay]);
    }

    #[test]
    fn keys_that_may_be_the_only_copy_are_named_and_never_offered_for_removal() {
        let step = |only_copy, undelivered| Step::Left {
            only_copy,
            undelivered,
        };
        let one = dialog(&step(1, 0));
        assert!(one.text[0].starts_with("1 key on this device could not be confirmed"));
        assert!(one.text[0].ends_with("it is not removed."));
        let two = dialog(&step(2, 1));
        assert!(two.text[0].contains("2 keys") && two.text[0].ends_with("they are not removed."));
        assert!(two.text[1].starts_with("1 key made on this device has not been delivered"));
        for s in [step(1, 0), step(0, 1), step(2, 2), Step::Failed] {
            assert_eq!(choices(s.clone()), [Choice::Keep, Choice::Stay]);
            assert_eq!(dialog(&s).text.last().unwrap(), NOT_ENCRYPTED);
        }
    }

    #[test]
    fn the_member_can_leave_while_it_checks() {
        assert_eq!(choices(Step::Checking), [Choice::Stay]);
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
        let this = code(include_str!("sign_out.rs"));
        assert_eq!(this.matches("remove_confirmed_keys(").count(), 1);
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
        let settle = this.split_once("async fn settle_keys(").unwrap().1;
        let (before, after) = settle.split_once("self.remove(&owner, &plan)").unwrap();
        assert!(before.contains("if answer(left).await != Choice::Keep { return false; }"));
        assert!(before.contains("if !live() { return false; } let plan = plan("));
        assert!(after.contains("answer(Step::Failed)"));
    }
}
