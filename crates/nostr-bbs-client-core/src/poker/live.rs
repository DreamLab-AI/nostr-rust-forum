//! The live table: a member's session with the forum's house seat
//! (`nostr-bbs-poker-citizen`), over NIP-59 gift wraps of kind
//! [`RUMOR_KIND`] on the forum relay.
//!
//! The house holds the hand; this store holds what the house showed us (our
//! seat view, the log), what it offered (tables, who is present), who has
//! challenged us, and the last finished hand with its verification and
//! settlement. When a hand ends the store replays it with the browser's own
//! engine ([`super::JsEngine`]) against the revealed secret and record
//! ([`nostr_bbs_poker::verify`]); a hand we lost is paid from the wallet at
//! once (`hand:<root>` beside the DREAM), a hand we won is marked paid when
//! the house says so or the chain shows the opponent's transfer.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::gift_wrap::{gift_wrap_with_signer_kind, unwrap_gift_with_signer_kind};
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::NostrEvent;
use nostr_bbs_poker::bind::{bind_settlement, Agreed, Bound, Reported};
use nostr_bbs_poker::group::{bind_group, BoundGroup, ReportedGroup, SignedJoin, Transfer};
use nostr_bbs_poker::protocol::{
    Asset, Debt, GroupTable, TableOffer, ToCitizen, ToHero, RUMOR_KIND, VERSION,
};
use nostr_bbs_poker::rules::{HandRecord, Settlement, Side};
use nostr_bbs_poker::verify::{own_actions_sent, verify, Claim};
use send_wrapper::SendWrapper;

use super::choices::{BrowserStorage, Choices};
use super::{
    action_for, fresh_seed, hand_name, legal_of_view, summarise_named, Choice, HandOutcome,
    HistoryRow, JsEngine, LogEntry, SeatView,
};
use crate::auth::AuthStore;
use crate::relay::{EventCallback, Filter, RelayConnection};
use crate::utils::host;
use crate::wallet::{chain, WalletStore};

/// How far back the inbox subscription looks, covering NIP-59's timestamp
/// jitter.
const LOOKBACK_SECS: u64 = 2 * 24 * 60 * 60 + 3_600;
/// Hands kept in the history card.
const HISTORY_LEN: usize = 20;
/// How often a queued payment looks for the change it waits on. The wallet
/// re-reads the chain every 20 s while a transfer is pending.
const QUEUE_POLL_MS: i32 = 5_000;
/// Looks before a queued payment gives up: ten minutes, well past a block
/// (a minute) plus the mirror's sync (about two).
const QUEUE_POLLS: u32 = 120;
/// How long the table waits for the house's offer before saying hello again.
/// A hello can land while the house is between connections; asking again is
/// harmless (the house answers each with the same offer). With a signing
/// extension only the member asks, the first time too: each hello is two
/// requests to it.
const HELLO_RETRY_MS: i32 = 8_000;

/// What the table waits for while it has no offer from the house.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwaitedOffer {
    /// Nothing: the member has yet to ask the house.
    NotAsked,
    /// The first hello has just gone out.
    Reaching,
    /// Unanswered; the page asks again by itself.
    Asking,
    /// Unanswered; the member can ask again.
    Silent,
    /// A message has come since the house was asked, which the member's
    /// extension has to open.
    Unopened,
}

impl AwaitedOffer {
    /// What to tell the member.
    pub fn line(self) -> &'static str {
        match self {
            Self::NotAsked => "Ask the house to see its tables, or to go on with a hand in play. Your signing extension is asked twice each time.",
            Self::Reaching => "Reaching the house…",
            Self::Asking => "The house is not answering yet. Still asking…",
            Self::Silent => "The house has not answered yet. You can ask it again. Your signing extension is asked twice each time.",
            Self::Unopened => "A private message has arrived since you asked the house. It is probably the house's answer. Open it with the button above to play.",
        }
    }

    /// What the button that asks the house says, when it is offered.
    pub fn button(self) -> Option<&'static str> {
        match self {
            Self::NotAsked => Some("Ask the house"),
            Self::Silent => Some("Ask the house again"),
            Self::Reaching | Self::Asking | Self::Unopened => None,
        }
    }
}

/// When the house sent a message, in seconds, and how many messages had come
/// before it. Messages are opened in no useful order; this tells which is
/// newer. Of two sent in one second the later to come counts: while the table
/// is open the relay passes them on as the house sent them. Stored ones it
/// lists by a time that says nothing, so there the older of two offers of one
/// second can win; the house then answers a deal with a new offer, and the
/// member deals again.
type Stamp = (u64, u64);

/// Whether nothing newer than `stamp` has been read about `about`; if so it
/// is noted in `newest`.
fn is_newest(newest: &mut HashMap<String, Stamp>, about: String, stamp: Stamp) -> bool {
    let newer = newest.get(&about).is_none_or(|last| stamp >= *last);
    if newer {
        newest.insert(about, stamp);
    }
    newer
}

/// What the house offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The house's pubkey.
    pub citizen: String,
    /// The house's receive script, hex.
    pub script: String,
    /// The house character's name.
    pub name: String,
    /// Its profile.
    pub profile: String,
    /// Tables on offer.
    pub tables: Vec<TableOffer>,
    /// The commitment for the next house hand.
    pub commit: String,
    /// What we still owe.
    pub owed: Vec<Debt>,
    /// What the house still owes us.
    pub owing: Vec<Debt>,
    /// What the house may still pay out today.
    pub daily_cap_left: u64,
    /// Other members at the table.
    pub present: Vec<String>,
    /// The most seats a group table holds; `0` when the house deals none.
    pub group_max: u32,
    /// Group tables taking members.
    pub groups: Vec<GroupTable>,
}

/// A hand in play, as the house shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveHand {
    /// The hand.
    pub commit: String,
    /// Our seat.
    pub seat: u32,
    /// The opponent's pubkey.
    pub opponent: String,
    /// Whether the opponent is the house bot.
    pub house: bool,
    /// Our view.
    pub view: SeatView,
    /// The log so far.
    pub log: Vec<LogEntry>,
    /// Every player in seat order, for a group hand; empty heads-up.
    pub players: Vec<String>,
}

/// A challenge another member sent us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    /// The challenge.
    pub commit: String,
    /// Who.
    pub from: String,
    /// The big blind.
    pub bb: u64,
    /// The buy-in.
    pub buyin: u64,
    /// When it lapses, unix seconds.
    pub expires: u64,
}

/// Our challenge waiting for its opponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The challenge.
    pub commit: String,
    /// The opponent.
    pub opponent: String,
    /// When it lapses.
    pub expires: u64,
}

/// Where a finished hand's settlement stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pay {
    /// We owe; not sent yet (or the wallet could not sign).
    Owed {
        /// The winner's script, hex.
        to_script: String,
        /// Base units.
        amount: u64,
        /// Why the last attempt failed, if it did.
        error: Option<String>,
    },
    /// We owe, and the change from our last transfer covers it: it goes
    /// out by itself once the chain shows that transfer.
    Queued {
        /// The winner's script, hex.
        to_script: String,
        /// Base units.
        amount: u64,
    },
    /// We paid.
    Sent(String),
    /// The opponent owes us; the chain has not shown it yet.
    Awaiting {
        /// Base units.
        amount: u64,
    },
    /// The opponent paid.
    Received(String),
    /// A split pot: nothing moves.
    Split,
    /// What the house reported does not match the verified hand, so
    /// nothing is paid. Carries why.
    Refused(String),
    /// A group hand (forum ADR-2041): every transfer that involves us, each
    /// with where it stands. What we pay goes out one transfer at a time.
    Group(Vec<Leg>),
}

/// One transfer of a group hand that involves us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg {
    /// `true` when we pay, `false` when we are paid.
    pub pays: bool,
    /// The other member: the payee when we pay, the payer when we are paid.
    pub who: String,
    /// Base units.
    pub amount: u64,
    /// Where it stands.
    pub status: LegStatus,
}

/// Where one transfer of a group hand stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegStatus {
    /// We owe it; not sent yet, with why the last try failed if it did.
    Owed(Option<String>),
    /// We owe it, and it goes out by itself when our last transfer's change
    /// lands.
    Queued,
    /// We paid it.
    Sent(String),
    /// We are owed it; the chain has not shown it yet.
    Awaiting,
    /// The chain shows it paid to us.
    Received(String),
}

impl Pay {
    /// Whether everything we owe for the hand has been sent (nothing is
    /// left owed or queued).
    pub fn all_sent(&self) -> bool {
        match self {
            Pay::Owed { .. } | Pay::Queued { .. } => false,
            Pay::Group(legs) => legs
                .iter()
                .all(|l| !l.pays || matches!(l.status, LegStatus::Sent(_))),
            _ => true,
        }
    }
}

/// The last finished hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// The hand.
    pub commit: String,
    /// Our seat.
    pub seat: u32,
    /// The opponent.
    pub opponent: String,
    /// Whether the opponent was the house bot.
    pub house: bool,
    /// The final view.
    pub view: SeatView,
    /// The log.
    pub log: Vec<LogEntry>,
    /// Our net, base units.
    pub net: i64,
    /// One sentence about it.
    pub text: String,
    /// The record's root.
    pub root: String,
    /// The revealed seed.
    pub seed: String,
    /// The buy-in.
    pub buyin: u64,
    /// Every player in seat order, for a group hand; empty heads-up.
    pub players: Vec<String>,
    /// `Ok` when the replay matched and the house played by the book.
    pub verified: Result<(), String>,
    /// The settlement.
    pub pay: Pay,
}

/// The session with the house seat, provided to the table page.
#[derive(Clone, Copy)]
pub struct LiveStore {
    /// The house's offer.
    pub offer: RwSignal<Option<Offer>>,
    /// The hand in play.
    pub hand: RwSignal<Option<LiveHand>>,
    /// The last finished hand.
    pub finished: RwSignal<Option<Finished>>,
    /// Challenges waiting for our answer.
    pub challenges: RwSignal<Vec<Incoming>>,
    /// Our challenge waiting for its opponent.
    pub waiting: RwSignal<Option<Waiting>>,
    /// The group table we are waiting at.
    pub group: RwSignal<Option<GroupTable>>,
    /// Something the house said no to.
    pub error: RwSignal<Option<String>>,
    /// A passing remark (a declined challenge, a payment seen).
    pub notice: RwSignal<Option<String>>,
    /// Waiting for the house to answer.
    pub busy: RwSignal<bool>,
    /// A hello has gone unanswered.
    house_quiet: RwSignal<bool>,
    /// Whether a hello has gone out since the table was opened.
    house_asked: RwSignal<bool>,
    /// Messages that came after the stored ones and wait to be opened.
    unopened: RwSignal<HashSet<String>>,
    /// The stored messages have all been read.
    caught_up: StoredValue<bool>,
    /// The newest message of each kind the house sent, by what it is about.
    newest: StoredValue<HashMap<String, Stamp>>,
    /// How many messages have come.
    arrived: StoredValue<u64>,
    /// Hands finished this session.
    pub history: RwSignal<Vec<HistoryRow>>,
    /// Net over the session.
    pub session_net: RwSignal<i64>,
    /// Hands this session.
    pub hands_played: RwSignal<u32>,
    /// The big blind chosen.
    pub stake_bb: RwSignal<u64>,
    citizen: StoredValue<String>,
    me: StoredValue<String>,
    relay: StoredValue<RelayConnection>,
    signer: StoredValue<SendWrapper<Rc<dyn Signer>>>,
    auth: StoredValue<AuthStore>,
    wallet: StoredValue<Option<WalletStore>>,
    sub: StoredValue<Option<String>>,
    seen: StoredValue<HashSet<String>>,
    nonces: StoredValue<HashMap<String, String>>,
    /// What we chose to play, by the hand's commitment (or, until the
    /// house names it, `challenge:<opponent>`): the table, the opponent and
    /// the kind of hand. A finished hand's payment is held to this.
    agreed: StoredValue<HashMap<String, Agreed>>,
    /// Hands whose end this table has read.
    done: StoredValue<HashSet<String>>,
    /// The hand state shown, by when the house sent it.
    shown: StoredValue<Option<Shown>>,
    /// A group hand's payments are going out (one loop at a time).
    paying: StoredValue<bool>,
    /// The actions this page sent, by hand: a finished hand is paid only if
    /// the record charges us for nothing else (checks and folds aside).
    sent: StoredValue<HashMap<String, Vec<nostr_bbs_poker::engine::Action>>>,
    /// Our signed join proofs, by table, so a repeated join resends the same.
    joins: StoredValue<HashMap<String, SignedJoin>>,
    /// Tables whose join is still being signed.
    joining: StoredValue<HashSet<String>>,
}

/// Whether an offer sent at `at` shows that the hand last shown (sent at
/// `shown.at`) is over. A copy the relay replays from before the hand's
/// last state does not.
fn offer_ends_hand(shown: Option<&Shown>, at: u64) -> bool {
    shown.is_some_and(|s| at > s.at)
}

/// What playing at `bb` against `opponent` means, from the tables the house
/// offered: its blinds and buy-in, and whether the opponent is the house.
/// `None` when the offer has no such table.
fn agreed_for(tables: &[TableOffer], bb: u64, house: bool, opponent: &str) -> Option<Agreed> {
    tables.iter().find(|t| t.bb == bb).map(|t| Agreed {
        house,
        opponent: opponent.to_string(),
        bb: t.bb,
        sb: t.sb,
        buyin: t.buyin,
        group_max: 0,
    })
}

/// The settlement of a hand from what the replay bound, as the table shows
/// and pays it. The payee's script is the one its pubkey pays on every
/// chain; for the house the script it offered must be that same one, or
/// the offer is refused.
fn pay_from(bound: Result<Bound, String>, house: bool, offered_script: Option<&str>) -> Pay {
    let b = match bound {
        Ok(b) => b,
        Err(why) => return Pay::Refused(why),
    };
    match b.settlement {
        None => Pay::Split,
        Some(Settlement {
            from: Side::Hero,
            amount,
            ..
        }) => {
            let Some(payee) = b.payee.as_deref() else {
                return Pay::Refused("the verified hand names no one to pay".into());
            };
            let Some(script) = chain::script_of(payee) else {
                return Pay::Refused("the winner's key is not a valid pubkey".into());
            };
            let to_script = script.to_hex_string();
            if house
                && offered_script
                    .filter(|s| !s.is_empty())
                    .is_some_and(|s| !s.eq_ignore_ascii_case(&to_script))
            {
                return Pay::Refused("the house's offered script is not its key's".into());
            }
            Pay::Owed {
                to_script,
                amount,
                error: None,
            }
        }
        Some(Settlement { amount, .. }) => Pay::Awaiting { amount },
    }
}

/// What we agree to by joining a group table at big blind `bb` (or opening
/// one at that stake): the table the house really offers at that big blind,
/// its buy-in as the house named it, and the seat count it named. `None`
/// when the offer has no such table.
fn agreed_for_group(offer_tables: &[TableOffer], bb: u64, buyin: u64, max: u32) -> Option<Agreed> {
    agreed_for(offer_tables, bb, false, "")
        .filter(|a| a.buyin == buyin && max >= nostr_bbs_poker::group::MIN_SEATS)
        .map(|a| Agreed {
            group_max: max.min(nostr_bbs_poker::group::MAX_SEATS),
            ..a
        })
}

/// The settlement of a group hand from what the replay bound: every
/// transfer that involves us, ours to pay first.
fn pay_group_from(bound: Result<BoundGroup, String>) -> Pay {
    let b = match bound {
        Ok(b) => b,
        Err(why) => return Pay::Refused(why),
    };
    if b.pay.is_empty() && b.receive.is_empty() {
        return Pay::Split;
    }
    if b.pay.iter().any(|(who, _)| chain::script_of(who).is_none()) {
        return Pay::Refused("a winner's key is not a valid pubkey".into());
    }
    let legs = b
        .pay
        .into_iter()
        .map(|(who, amount)| Leg {
            pays: true,
            who,
            amount,
            status: LegStatus::Owed(None),
        })
        .chain(b.receive.into_iter().map(|(who, amount)| Leg {
            pays: false,
            who,
            amount,
            status: LegStatus::Awaiting,
        }))
        .collect();
    Pay::Group(legs)
}

/// Why a leg we paid is owed again: the chain refused the transfer.
const LOST: &str = "that payment never reached the chain (one of its coins had already been spent elsewhere), so nothing was paid; pay again";

/// Turn every leg we paid with `txid` back to owed, because that transfer
/// can no longer land. Whether any leg changed.
fn lose_payment(legs: &mut [Leg], txid: &str) -> bool {
    let mut changed = false;
    for l in legs
        .iter_mut()
        .filter(|l| l.pays && matches!(&l.status, LegStatus::Sent(t) if t == txid))
    {
        l.status = LegStatus::Owed(Some(LOST.into()));
        changed = true;
    }
    changed
}

/// Why a finished hand is not paid by itself when this page did not see it
/// from the start.
const UNSEEN: &str = "this page did not see the whole hand (it was reloaded), so it cannot confirm every action of yours in the record; read the hand log, then pay";

/// A signed event as the group module's join proof (the same NIP-01 shape).
fn signed_join_of(ev: &NostrEvent) -> Option<SignedJoin> {
    let mut proof: SignedJoin = serde_json::from_value(serde_json::to_value(ev).ok()?).ok()?;
    // only lowercase hex fixes a nonce (`group::sig_is_canonical`); a signer
    // that writes capitals signed the same bytes, so spell them canonically
    proof.id.make_ascii_lowercase();
    proof.pubkey.make_ascii_lowercase();
    proof.sig.make_ascii_lowercase();
    Some(proof)
}

/// Whether a join proof's id and signature are valid, by the forum's Nostr
/// library (`bind_group` checks what it says).
fn proof_signed(p: &SignedJoin) -> bool {
    serde_json::to_value(p)
        .ok()
        .and_then(|v| serde_json::from_value::<NostrEvent>(v).ok())
        .is_some_and(|ev| nostr_bbs_core::event::verify_event(&ev))
}

/// Whether the record charges us only for actions we sent (or checks and
/// folds a timeout could make). `None` when this page did not see the hand
/// from its start (a reload), so it cannot tell.
fn actions_check(
    record: &HandRecord,
    seat: u32,
    sent: Option<&Vec<nostr_bbs_poker::engine::Action>>,
) -> Option<Result<(), String>> {
    sent.map(|sent| {
        own_actions_sent(record, seat, sent).map_err(|(i, what)| {
            format!("the record has you {what} (action {i}), which this page never sent")
        })
    })
}

/// The latest transfer among `txs` that pays group hand `root` to `mine` (a
/// script, hex) tagged `from:<payer>` (a pubkey: the attribution the house's
/// ledger clears the debt by), once the chain shows at least `amount` paid
/// that way in all.
pub fn group_receipt(
    txs: &[chain::TxSummary],
    root: &str,
    payer: &str,
    mine: &str,
    amount: u64,
) -> Option<String> {
    let paying: Vec<&chain::TxSummary> = txs
        .iter()
        .filter(|t| {
            t.broken.is_none()
                && t.hand_root.as_deref() == Some(root)
                && t.hand_from.as_deref() == Some(payer)
        })
        .collect();
    let to_me = |t: &&chain::TxSummary| -> u64 {
        t.outs
            .iter()
            .filter(|o| o.script.eq_ignore_ascii_case(mine))
            .map(|o| o.asset)
            .sum()
    };
    let total: u64 = paying.iter().map(to_me).sum();
    (total >= amount && amount > 0)
        .then(|| paying.iter().rev().find(|t| to_me(t) > 0))
        .flatten()
        .map(|t| t.txid.clone())
}

/// The hand state on screen, for ordering what the relay replays.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    commit: String,
    at: u64,
    log_len: usize,
}

/// Whether a hand state the house sent at `at` should replace what is
/// shown. The relay re-streams the last minutes of the inbox in no useful
/// order (a gift wrap's own time is randomised), so an opening state can
/// arrive after its hand ended, or after the next hand began.
fn state_is_current(
    done: &HashSet<String>,
    shown: Option<&Shown>,
    commit: &str,
    at: u64,
    log_len: usize,
) -> bool {
    if done.contains(commit) {
        return false;
    }
    match shown {
        None => true,
        // within a hand the log only grows
        Some(s) if s.commit == commit => log_len >= s.log_len,
        // another hand: only a later one
        Some(s) => at >= s.at,
    }
}

/// What [`LiveStore::send`] carries into its task, read while the store is
/// alive. Generic only so tests can stand in for the relay and the signer,
/// which need a browser.
struct Outbox<S = SendWrapper<Rc<dyn Signer>>, R = RelayConnection> {
    citizen: String,
    signer: S,
    relay: R,
}

impl<S, R> Outbox<S, R>
where
    S: Clone + Send + Sync + 'static,
    R: Clone + Send + Sync + 'static,
{
    /// Read the three values now: `None` once their owner is disposed (the
    /// table has closed), where a plain read would panic.
    fn read(
        citizen: StoredValue<String>,
        signer: StoredValue<S>,
        relay: StoredValue<R>,
    ) -> Option<Self> {
        Some(Self {
            citizen: citizen.try_get_value()?,
            signer: signer.try_get_value()?,
            relay: relay.try_get_value()?,
        })
    }
}

impl LiveStore {
    /// A session as `me` with the house `citizen`.
    pub fn new(
        relay: RelayConnection,
        signer: Rc<dyn Signer>,
        auth: AuthStore,
        wallet: Option<WalletStore>,
        me: &str,
        citizen: &str,
    ) -> Self {
        // what we chose for hands still in flight survives a reload
        let (kept_nonces, kept_agreed, kept_joins, unreadable) =
            match Choices::load(&BrowserStorage, me, Self::now()) {
                Ok(c) => {
                    let (n, a) = c.maps();
                    (n, a, c.joins(), None)
                }
                Err(e) => (HashMap::new(), HashMap::new(), HashMap::new(), Some(e)),
            };
        let store = Self {
            offer: RwSignal::new(None),
            hand: RwSignal::new(None),
            finished: RwSignal::new(None),
            challenges: RwSignal::new(Vec::new()),
            waiting: RwSignal::new(None),
            group: RwSignal::new(None),
            error: RwSignal::new(None),
            notice: RwSignal::new(None),
            busy: RwSignal::new(false),
            house_quiet: RwSignal::new(false),
            house_asked: RwSignal::new(false),
            unopened: RwSignal::new(HashSet::new()),
            caught_up: StoredValue::new(false),
            newest: StoredValue::new(HashMap::new()),
            arrived: StoredValue::new(0),
            history: RwSignal::new(Vec::new()),
            session_net: RwSignal::new(0),
            hands_played: RwSignal::new(0),
            stake_bb: RwSignal::new(0),
            citizen: StoredValue::new(citizen.to_string()),
            me: StoredValue::new(me.to_string()),
            relay: StoredValue::new(relay),
            signer: StoredValue::new(SendWrapper::new(signer)),
            auth: StoredValue::new(auth),
            wallet: StoredValue::new(wallet),
            sub: StoredValue::new(None),
            seen: StoredValue::new(HashSet::new()),
            nonces: StoredValue::new(kept_nonces),
            agreed: StoredValue::new(kept_agreed),
            done: StoredValue::new(HashSet::new()),
            shown: StoredValue::new(None),
            paying: StoredValue::new(false),
            sent: StoredValue::new(HashMap::new()),
            joins: StoredValue::new(kept_joins),
            joining: StoredValue::new(HashSet::new()),
        };
        if let Some(why) = unreadable {
            store.notice.set(Some(format!(
                "This browser cannot keep the table's records ({why}). Play on, but do not reload during a hand: a reloaded table cannot check or pay for it."
            )));
        }
        store
    }

    /// Keep what we chose for the hands in flight, so a reload does not
    /// lose it. Says so, in words, when the browser will not keep it.
    fn remember_choices(&self) {
        self.remember_choices_dropping(&[]);
    }

    /// As [`LiveStore::remember_choices`], dropping the hands in `removed`
    /// from what is kept. Entries other tabs keep are left alone.
    fn remember_choices_dropping(&self, removed: &[&str]) {
        let (Some(me), Some(nonces), Some(agreed), Some(joins)) = (
            self.me.try_get_value(),
            self.nonces.try_get_value(),
            self.agreed.try_get_value(),
            self.joins.try_get_value(),
        ) else {
            return;
        };
        let now = Self::now();
        let mut kept = Choices::load(&BrowserStorage, &me, now).unwrap_or_default();
        kept.sync(&nonces, &agreed, removed, now);
        kept.sync_joins(&joins);
        if let Err(why) = kept.save(&BrowserStorage, &me) {
            self.error.try_set(Some(format!(
                "This browser will not keep the table's records ({why}). If you reload during this hand you will not be able to pay for it from here."
            )));
        }
    }

    /// Drop what we chose for `commit`: the hand is paid, split or voided.
    fn forget_choices(&self, commit: &str) {
        self.nonces.update_value(|n| {
            n.remove(commit);
        });
        self.agreed.update_value(|a| {
            a.remove(commit);
        });
        self.remember_choices_dropping(&[commit]);
    }

    /// The house's pubkey.
    pub fn citizen(&self) -> String {
        self.citizen.get_value()
    }

    /// Our pubkey.
    pub fn me(&self) -> String {
        self.me.get_value()
    }

    fn now() -> u64 {
        (host::now_ms() / 1000.0) as u64
    }

    /// Open the inbox, and say hello with a key the page holds. An extension
    /// is asked for nothing until the member asks the house.
    pub fn start(&self) {
        if self.sub.get_value().is_some() {
            return;
        }
        let store = *self;
        let on_event: EventCallback = Rc::new(move |event: NostrEvent| {
            let before = store.arrived.try_update_value(|n| {
                *n += 1;
                *n - 1
            });
            let Some(before) = before else {
                return;
            };
            host::spawn_local(async move {
                store.process(event, before).await;
            });
        });
        let on_stored = Rc::new(move |signed_in: bool| {
            if signed_in {
                store.caught_up.try_set_value(true);
            }
        });
        let filter = Filter {
            kinds: Some(vec![1059]),
            p_tags: Some(vec![self.me()]),
            since: Some(Self::now().saturating_sub(LOOKBACK_SECS)),
            ..Default::default()
        };
        let id = self
            .relay
            .with_value(|r| r.subscribe_with_receipt(vec![filter], on_event, on_stored));
        self.sub.set_value(Some(id));
        if !self.signer_asks() {
            self.hello();
            self.await_offer();
        }
    }

    /// What the table waits for, while there is no offer. Reactive.
    pub fn awaited_offer(&self) -> AwaitedOffer {
        if self.unopened.with(|u| !u.is_empty()) {
            AwaitedOffer::Unopened
        } else if !self.house_asked.get() {
            AwaitedOffer::NotAsked
        } else if !self.house_quiet.get() {
            AwaitedOffer::Reaching
        } else if self.signer_asks() {
            AwaitedOffer::Silent
        } else {
            AwaitedOffer::Asking
        }
    }

    /// Whether each message costs the member requests to an extension.
    fn signer_asks(&self) -> bool {
        self.signer
            .try_with_value(|s| s.raw_key_bytes().is_none())
            .unwrap_or(false)
    }

    /// Say hello because the member asks the house.
    pub fn ask_house(&self) {
        self.hello();
        // with a key held by the page the first wait is still running
        if self.signer_asks() {
            self.house_quiet.set(false);
            self.await_offer();
        }
    }

    /// Mark the house quiet when no offer comes within [`HELLO_RETRY_MS`],
    /// and with a key held by the page say hello again, until the house
    /// offers. Stops when the table is left or gone.
    fn await_offer(&self) {
        let store = *self;
        crate::utils::set_timeout_once(
            move || {
                let unanswered = store.offer.try_with_untracked(Option::is_none);
                let open = store.sub.try_with_value(Option::is_some);
                if unanswered != Some(true) || open != Some(true) {
                    return;
                }
                store.house_quiet.try_set(true);
                if store.signer_asks() {
                    return;
                }
                store.hello();
                store.await_offer();
            },
            HELLO_RETRY_MS,
        );
    }

    /// Close the inbox and leave the table. An extension is not asked to sign
    /// a goodbye that changes nothing: the house forgets a member who has not
    /// written for three minutes.
    pub fn stop(&self) {
        let commit = self.hand.get_untracked().map(|h| h.commit);
        let awaited = commit.is_some()
            || self.waiting.get_untracked().is_some()
            || self.group.get_untracked().is_some();
        if awaited || !self.signer_asks() {
            self.send(ToCitizen::Leave { commit });
        }
        if let Some(id) = self.sub.get_value() {
            self.relay.with_value(|r| r.unsubscribe(&id));
            self.sub.set_value(None);
        }
    }

    /// What a message to the house needs, read now: `None` once the table
    /// that owns this store is gone.
    fn outbox(&self) -> Option<Outbox> {
        Outbox::read(self.citizen, self.signer, self.relay)
    }

    fn send(&self, msg: ToCitizen) {
        // Read everything before the task: it runs after this call returns,
        // and the Leave sent from the table's cleanup runs after the store
        // is disposed, when reading it would panic.
        let Some(out) = self.outbox() else {
            return;
        };
        let error = self.error;
        host::spawn_local(async move {
            let json = msg.to_json();
            match gift_wrap_with_signer_kind(out.signer.as_ref(), &out.citizen, RUMOR_KIND, &json)
                .await
            {
                Ok(ev) => out.relay.publish(&ev),
                Err(e) => {
                    error.try_set(Some(format!("Could not reach the house: {e}")));
                }
            }
        });
    }

    /// Ask for an offer (also resumes a hand in play after a reload).
    fn hello(&self) {
        self.house_asked.set(true);
        self.busy.set(true);
        self.send(ToCitizen::Hello { v: VERSION });
    }

    /// Sit for one hand against the house at the chosen big blind.
    pub fn sit(&self) {
        let Some(offer) = self.offer.get_untracked() else {
            return;
        };
        let bb = self.stake_bb.get_untracked();
        let Some(nonce) = fresh_seed() else {
            self.error.set(Some(
                "This browser offers no secure random source, so no shuffle can be committed."
                    .into(),
            ));
            return;
        };
        let Some(agreed) = agreed_for(&offer.tables, bb, true, &self.citizen()) else {
            self.error
                .set(Some("The house offers no table at that stake.".into()));
            return;
        };
        self.nonces.update_value(|n| {
            n.insert(offer.commit.clone(), nonce.clone());
        });
        self.agreed.update_value(|a| {
            a.insert(offer.commit.clone(), agreed);
        });
        self.error.set(None);
        self.remember_choices();
        self.busy.set(true);
        self.send(ToCitizen::Sit {
            v: VERSION,
            commit: offer.commit,
            asset: Asset::Dream,
            bb,
            nonce,
        });
    }

    /// Act on our turn.
    pub fn act(&self, choice: Choice) {
        let Some(h) = self.hand.get_untracked() else {
            return;
        };
        let Some(l) = legal_of_view(&h.view) else {
            return;
        };
        let Some(action) = action_for(&l, choice) else {
            return;
        };
        self.busy.set(true);
        // a call is remembered with what it cost, so it cannot later stand
        // for a dearer one
        let mut kept = action.clone();
        if kept.action == "call" {
            kept.amount = Some(l.call_amount);
        }
        self.sent.update_value(|m| {
            if let Some(v) = m.get_mut(&h.commit) {
                v.push(kept);
            }
        });
        self.send(ToCitizen::Act {
            commit: h.commit,
            action,
            log_len: Some(h.log.len()),
        });
    }

    /// Act on our turn at a no-limit table: an aggressive choice bets or
    /// raises to `raise_to`, clamped to what is legal.
    pub fn act_to(&self, choice: Choice, raise_to: u64) {
        let Some(h) = self.hand.get_untracked() else {
            return;
        };
        let Some(l) = legal_of_view(&h.view) else {
            return;
        };
        // group tables are no-limit; heads-up tables fixed-limit
        let action = if matches!(choice, Choice::Aggressive) && !h.players.is_empty() {
            super::raise_action(&l, raise_to)
        } else {
            action_for(&l, choice)
        };
        let Some(action) = action else {
            return;
        };
        self.busy.set(true);
        // a call is remembered with what it cost, so it cannot later stand
        // for a dearer one
        let mut kept = action.clone();
        if kept.action == "call" {
            kept.amount = Some(l.call_amount);
        }
        self.sent.update_value(|m| {
            if let Some(v) = m.get_mut(&h.commit) {
                v.push(kept);
            }
        });
        self.send(ToCitizen::Act {
            commit: h.commit,
            action,
            log_len: Some(h.log.len()),
        });
    }

    /// Challenge a member present at the table.
    pub fn challenge(&self, opponent: &str) {
        let bb = self.stake_bb.get_untracked();
        let Some(agreed) = self
            .offer
            .get_untracked()
            .and_then(|o| agreed_for(&o.tables, bb, false, opponent))
        else {
            self.error
                .set(Some("The house offers no table at that stake.".into()));
            return;
        };
        let Some(nonce) = fresh_seed() else {
            return;
        };
        // the commitment is not known until the house answers: remember the
        // nonce and what we chose by opponent until the Waiting message
        // names the hand
        self.nonces.update_value(|n| {
            n.insert(format!("challenge:{opponent}"), nonce.clone());
        });
        self.agreed.update_value(|a| {
            a.insert(format!("challenge:{opponent}"), agreed);
        });
        self.remember_choices();
        self.error.set(None);
        self.send(ToCitizen::Challenge {
            v: VERSION,
            opponent: opponent.to_string(),
            bb,
            nonce,
        });
    }

    /// Accept a challenge.
    pub fn accept(&self, commit: &str) {
        // what we are agreeing to is what the challenge said, checked
        // against a table the house really offers
        let Some(incoming) = self
            .challenges
            .get_untracked()
            .into_iter()
            .find(|i| i.commit == commit)
        else {
            return;
        };
        let agreed = self
            .offer
            .get_untracked()
            .and_then(|o| agreed_for(&o.tables, incoming.bb, false, &incoming.from))
            .filter(|a| a.buyin == incoming.buyin);
        let Some(agreed) = agreed else {
            self.error.set(Some(
                "That challenge is not for a table the house offers.".into(),
            ));
            return;
        };
        let Some(nonce) = fresh_seed() else {
            return;
        };
        self.nonces.update_value(|n| {
            n.insert(commit.to_string(), nonce.clone());
        });
        self.agreed.update_value(|a| {
            a.insert(commit.to_string(), agreed);
        });
        self.remember_choices();
        self.challenges.update(|c| c.retain(|i| i.commit != commit));
        self.error.set(None);
        self.busy.set(true);
        self.send(ToCitizen::Accept {
            commit: commit.to_string(),
            nonce,
        });
    }

    /// Decline a challenge.
    pub fn decline(&self, commit: &str) {
        self.challenges.update(|c| c.retain(|i| i.commit != commit));
        self.send(ToCitizen::Decline {
            commit: commit.to_string(),
        });
    }

    /// Open a group table at the chosen big blind (forum ADR-2041). Only
    /// offered when the house's offer says it deals group tables.
    pub fn open_group(&self) {
        let Some(offer) = self.offer.get_untracked() else {
            return;
        };
        let bb = self.stake_bb.get_untracked();
        let agreed = offer
            .tables
            .iter()
            .find(|t| t.bb == bb)
            .and_then(|t| agreed_for_group(&offer.tables, bb, t.buyin, offer.group_max));
        self.join_with(offer.commit.clone(), bb, agreed);
    }

    /// Join the group table `commit` the offer lists.
    pub fn join_group(&self, commit: &str) {
        let Some(offer) = self.offer.get_untracked() else {
            return;
        };
        let Some(table) = offer.groups.iter().find(|g| g.commit == commit) else {
            self.error
                .set(Some("That table is no longer taking players.".into()));
            return;
        };
        // what we agree to is the table the house really offers at that
        // stake, with the seat count it named, never more than its offer's
        let agreed = agreed_for_group(
            &offer.tables,
            table.bb,
            table.buyin,
            table.max.min(offer.group_max),
        );
        self.join_with(commit.to_string(), table.bb, agreed);
    }

    fn join_with(&self, commit: String, bb: u64, agreed: Option<Agreed>) {
        let Some(agreed) = agreed else {
            self.error.set(Some(
                "The house offers no group table at that stake.".into(),
            ));
            return;
        };
        // A second click before the house answers resends the same join:
        // the house keeps the first, and the hand must check against its
        // nonce and the table agreed then.
        if self.group.get_untracked().is_some() {
            self.error
                .set(Some("You are already waiting at a group table.".into()));
            return;
        }
        if self.joining.with_value(|j| j.contains(&commit)) {
            return; // the first click's join is still being signed
        }
        if let Some(proof) = self.joins.with_value(|j| j.get(&commit).cloned()) {
            let agreed_bb = self
                .agreed
                .with_value(|a| a.get(&commit).map(|a| a.bb))
                .unwrap_or(bb);
            self.send_join(commit, agreed_bb, proof);
            return;
        }
        self.agreed.update_value(|a| {
            a.insert(commit.clone(), agreed);
        });
        self.joining.update_value(|j| {
            j.insert(commit.clone());
        });
        self.error.set(None);
        // The join carries our signed proof that this key joins this table,
        // and our nonce is the hash of its signature, so the house can
        // neither seat someone in our place nor choose our nonce (ADR-2042).
        let (Some(out), Some(me)) = (self.outbox(), self.me.try_get_value()) else {
            return;
        };
        let store = *self;
        host::spawn_local(async move {
            let unsigned = nostr_bbs_core::event::UnsignedEvent {
                pubkey: me,
                created_at: Self::now(),
                kind: nostr_bbs_poker::group::JOIN_PROOF_KIND,
                tags: vec![vec!["p".to_string(), out.citizen.clone()]],
                content: nostr_bbs_poker::group::join_proof_content(&commit),
            };
            let signed = out.signer.sign_event(unsigned).await;
            store.joining.try_update_value(|j| {
                j.remove(&commit);
            });
            let proof = match signed {
                Ok(ev) => signed_join_of(&ev),
                Err(e) => {
                    store
                        .error
                        .try_set(Some(format!("Could not sign your join: {e}")));
                    return;
                }
            };
            let Some(proof) = proof else { return };
            let nonce = nostr_bbs_poker::group::nonce_of(&proof);
            store.nonces.try_update_value(|n| {
                n.insert(commit.clone(), nonce);
            });
            store.joins.try_update_value(|j| {
                j.insert(commit.clone(), proof.clone());
            });
            store.remember_choices();
            store.send_join(commit, bb, proof);
        });
    }

    /// Send a join for `commit` carrying `proof` (its nonce is the proof's).
    fn send_join(&self, commit: String, bb: u64, proof: SignedJoin) {
        let nonce = nostr_bbs_poker::group::nonce_of(&proof);
        self.send(ToCitizen::Join {
            v: VERSION,
            commit,
            bb,
            nonce,
            proof: Some(proof),
        });
    }

    /// Leave the group table we are waiting at.
    pub fn leave_group(&self) {
        if let Some(g) = self.group.get_untracked() {
            self.send(ToCitizen::Leave {
                commit: Some(g.commit),
            });
        }
    }

    /// Fold out of the hand in play.
    pub fn leave_hand(&self) {
        if let Some(h) = self.hand.get_untracked() {
            self.send(ToCitizen::Leave {
                commit: Some(h.commit),
            });
        }
    }

    /// Pay (again) what the last hand owes.
    pub fn pay_now(&self) {
        let Some(f) = self.finished.get_untracked() else {
            return;
        };
        if let Pay::Group(_) = f.pay {
            let store = *self;
            host::spawn_local(async move {
                store.pay_group(&f.root).await;
            });
            return;
        }
        let Pay::Owed {
            to_script, amount, ..
        } = f.pay
        else {
            return;
        };
        let store = *self;
        host::spawn_local(async move {
            store.pay(&f.root, &to_script, amount).await;
        });
    }

    async fn pay(&self, root: &str, to_script: &str, amount: u64) {
        // the table may have closed before this task ran
        let (Some(wallet), Some(auth)) = (self.wallet.try_get_value(), self.auth.try_get_value())
        else {
            return;
        };
        let mine = self
            .me
            .try_get_value()
            .as_deref()
            .and_then(chain::script_of);
        if let (Some(w), Some(mine)) = (wallet.as_ref(), mine.as_ref()) {
            // never pay a hand twice: the relay replays a hand's end after a
            // reload, and this browser may already have paid it
            if let Some(txid) = w.paid_hand(mine, root) {
                self.set_pay(root, Pay::Sent(txid.clone()));
                self.send(ToCitizen::Paid {
                    root: root.to_string(),
                    txid,
                    to: None,
                });
                return;
            }
            // short only because our last transfer's change has not landed:
            // wait for it rather than fail (the producer takes no input
            // that is not yet in a block)
            if let Some((free, incoming)) = w.asset_now_and_incoming(mine) {
                if free < amount && free.saturating_add(incoming) >= amount {
                    self.set_pay(
                        root,
                        Pay::Queued {
                            to_script: to_script.to_string(),
                            amount,
                        },
                    );
                    self.pay_when_landed(root.to_string(), QUEUE_POLLS);
                    return;
                }
            }
        }
        let outcome = match (wallet, chain::script_of_hex(to_script)) {
            (Some(w), Some(to)) => w.send_asset_for_hand(&auth, to, amount, root).await,
            (None, _) => Err("The wallet is switched off.".into()),
            (_, None) => Err("The winner's script is not readable.".into()),
        };
        let root = root.to_string();
        self.finished.update(|f| {
            if let Some(f) = f.as_mut().filter(|f| f.root == root) {
                f.pay = match &outcome {
                    Ok(txid) => Pay::Sent(txid.clone()),
                    Err(e) => Pay::Owed {
                        to_script: to_script.to_string(),
                        amount,
                        error: Some(e.clone()),
                    },
                };
            }
        });
        if let Ok(txid) = outcome {
            // paid: what we chose for the hand has done its work
            if let Some(commit) = self
                .finished
                .get_untracked()
                .filter(|f| f.root == root)
                .map(|f| f.commit)
            {
                self.forget_choices(&commit);
            }
            self.send(ToCitizen::Paid {
                root,
                txid,
                to: None,
            });
        }
    }

    /// Set where leg `i` of group hand `root` stands, if it is still the
    /// last hand.
    fn set_leg(&self, root: &str, i: usize, status: LegStatus) {
        self.finished.try_update(|f| {
            if let Some(Finished {
                pay: Pay::Group(legs),
                ..
            }) = f.as_mut().filter(|f| f.root == root)
            {
                if let Some(l) = legs.get_mut(i) {
                    l.status = status;
                }
            }
        });
    }

    /// Pay what we owe for group hand `root`, one transfer at a time, each
    /// with `hand:<root>` and `from:<us>`. A transfer this browser or the
    /// chain already shows is not sent again; one our last transfer's
    /// change must cover waits for it (the producer takes no input not yet
    /// in a block) and goes out by itself once it lands.
    async fn pay_group(&self, root: &str) {
        if self.paying.try_get_value() != Some(false) {
            return;
        }
        self.paying.set_value(true);
        self.pay_group_steps(root).await;
        self.paying.try_set_value(false);
    }

    async fn pay_group_steps(&self, root: &str) {
        let (Some(wallet), Some(auth), Some(me)) = (
            self.wallet.try_get_value(),
            self.auth.try_get_value(),
            self.me.try_get_value(),
        ) else {
            return;
        };
        let Some(w) = wallet else {
            self.mark_group_owed(root, "The wallet is switched off.");
            return;
        };
        let Some(mine) = chain::script_of(&me) else {
            return;
        };
        loop {
            let Some(Some(f)) = self.finished.try_get_untracked() else {
                return;
            };
            let Pay::Group(legs) = &f.pay else { return };
            if f.root != root {
                return;
            }
            let Some((i, leg)) = legs
                .iter()
                .enumerate()
                .find(|(_, l)| l.pays && matches!(l.status, LegStatus::Owed(_)))
                .map(|(i, l)| (i, l.clone()))
            else {
                if f.pay.all_sent() {
                    self.forget_choices(&f.commit);
                }
                return;
            };
            let Some(to) = chain::script_of(&leg.who) else {
                self.set_leg(root, i, LegStatus::Owed(Some("not a valid pubkey".into())));
                return;
            };
            let to_hex = to.to_hex_string();
            // what this browser or the chain already shows sent for this
            // leg counts, and only the rest goes out
            let (sent_so_far, last) = w.hand_paid_to(&mine, &me, root, &to_hex);
            if sent_so_far >= leg.amount {
                let txid = last.unwrap_or_default();
                self.set_leg(root, i, LegStatus::Sent(txid.clone()));
                self.send(ToCitizen::Paid {
                    root: root.to_string(),
                    txid,
                    to: Some(leg.who.clone()),
                });
                continue;
            }
            let rest = leg.amount - sent_so_far;
            if let Some((free, incoming)) = w.asset_now_and_incoming(&mine) {
                if free < rest && free.saturating_add(incoming) >= rest {
                    self.set_leg(root, i, LegStatus::Queued);
                    self.pay_group_when_landed(root.to_string(), i, QUEUE_POLLS);
                    return;
                }
            }
            match w
                .send_asset_for_group_hand(&auth, to, rest, root, &me)
                .await
            {
                Ok(txid) => {
                    self.set_leg(root, i, LegStatus::Sent(txid.clone()));
                    self.send(ToCitizen::Paid {
                        root: root.to_string(),
                        txid,
                        to: Some(leg.who.clone()),
                    });
                }
                Err(e) => {
                    self.set_leg(root, i, LegStatus::Owed(Some(e)));
                    return;
                }
            }
        }
    }

    /// Every unpaid leg of group hand `root` back to owed, with `why`.
    fn mark_group_owed(&self, root: &str, why: &str) {
        self.finished.try_update(|f| {
            if let Some(Finished {
                pay: Pay::Group(legs),
                ..
            }) = f.as_mut().filter(|f| f.root == root)
            {
                for l in legs.iter_mut().filter(|l| l.pays) {
                    if matches!(l.status, LegStatus::Owed(_) | LegStatus::Queued) {
                        l.status = LegStatus::Owed(Some(why.to_string()));
                    }
                }
            }
        });
    }

    /// Look every [`QUEUE_POLL_MS`] for the change queued leg `i` of group
    /// hand `root` waits on, and carry on paying once it is spendable.
    fn pay_group_when_landed(&self, root: String, i: usize, polls: u32) {
        let store = *self;
        crate::utils::set_timeout_once(
            move || {
                let Some(Some(f)) = store.finished.try_get_untracked() else {
                    return;
                };
                let Pay::Group(legs) = &f.pay else { return };
                let Some(leg) = legs.get(i).filter(|l| l.status == LegStatus::Queued) else {
                    return;
                };
                if f.root != root {
                    return;
                }
                let me = store.me.try_get_value().unwrap_or_default();
                let wallet = store.wallet.try_get_value().flatten();
                let mine = chain::script_of(&me);
                // only what is still owed on this leg has to be spendable
                let sent_so_far = match (&wallet, &mine, chain::script_of(&leg.who)) {
                    (Some(w), Some(m), Some(to)) => {
                        w.hand_paid_to(m, &me, &root, &to.to_hex_string()).0
                    }
                    _ => 0,
                };
                let amount = leg.amount.saturating_sub(sent_so_far);
                let funds = wallet
                    .zip(mine)
                    .and_then(|(w, m)| w.asset_now_and_incoming(&m));
                match funds {
                    Some((free, _)) if free >= amount => {
                        store.set_leg(&root, i, LegStatus::Owed(None));
                        host::spawn_local(async move {
                            store.pay_group(&root).await;
                        });
                    }
                    Some((free, incoming)) if free + incoming >= amount && polls > 1 => {
                        store.pay_group_when_landed(root, i, polls - 1);
                    }
                    _ => store.set_leg(
                        &root,
                        i,
                        LegStatus::Owed(Some(
                            "Your last payment has not reached the chain yet. Try again in a minute."
                                .into(),
                        )),
                    ),
                }
            },
            QUEUE_POLL_MS,
        );
    }

    /// Our transfer `txid` for group hand `root` will never land: the
    /// chain refused it (the wallet saw one of its coins spent elsewhere).
    /// Its legs are owed again, and "Pay now" sends them afresh.
    pub fn payment_lost(&self, root: &str, txid: &str) {
        if txid.is_empty() {
            return;
        }
        self.finished.try_update(|f| {
            if let Some(Finished {
                pay: Pay::Group(legs),
                ..
            }) = f.as_mut().filter(|f| f.root == root)
            {
                lose_payment(legs, txid);
            }
        });
    }

    /// The chain shows `payer` paid us leg `i`'s amount for group hand `root`.
    pub fn received_group(&self, root: &str, payer: &str, txid: &str) {
        self.finished.update(|f| {
            if let Some(Finished {
                pay: Pay::Group(legs),
                ..
            }) = f.as_mut().filter(|f| f.root == root)
            {
                for l in legs
                    .iter_mut()
                    .filter(|l| !l.pays && l.who == payer && l.status == LegStatus::Awaiting)
                {
                    l.status = LegStatus::Received(txid.to_string());
                }
            }
        });
    }

    /// Set the settlement of the last hand, if it is still hand `root`.
    fn set_pay(&self, root: &str, pay: Pay) {
        self.finished.try_update(|f| {
            if let Some(f) = f.as_mut().filter(|f| f.root == root) {
                f.pay = pay;
            }
        });
    }

    /// Look every [`QUEUE_POLL_MS`] for the change a queued payment waits
    /// on, and pay once it is spendable. Gives up, back to "Pay now", when
    /// the change stops being due (its transfer was dropped) or after
    /// `polls` looks.
    fn pay_when_landed(&self, root: String, polls: u32) {
        let store = *self;
        crate::utils::set_timeout_once(
            move || {
                let Some(Some(f)) = store.finished.try_get_untracked() else {
                    return; // the table closed
                };
                let Pay::Queued { to_script, amount } = f.pay.clone() else {
                    return;
                };
                if f.root != root {
                    return;
                }
                let mine = store
                    .me
                    .try_get_value()
                    .as_deref()
                    .and_then(chain::script_of);
                let funds = store
                    .wallet
                    .try_get_value()
                    .flatten()
                    .zip(mine)
                    .and_then(|(w, m)| w.asset_now_and_incoming(&m));
                match funds {
                    Some((free, _)) if free >= amount => {
                        host::spawn_local(async move {
                            store.pay(&root, &to_script, amount).await;
                        });
                    }
                    Some((free, incoming)) if free + incoming >= amount && polls > 1 => {
                        store.pay_when_landed(root, polls - 1);
                    }
                    _ => store.set_pay(
                        &root,
                        Pay::Owed {
                            to_script,
                            amount,
                            error: Some(
                                "Your last payment has not reached the chain yet. Try again in a minute."
                                    .into(),
                            ),
                        },
                    ),
                }
            },
            QUEUE_POLL_MS,
        );
    }

    /// The chain shows the opponent's transfer for the last hand.
    pub fn received(&self, root: &str, txid: &str) {
        self.finished.update(|f| {
            if let Some(f) = f
                .as_mut()
                .filter(|f| f.root == root && matches!(f.pay, Pay::Awaiting { .. }))
            {
                f.pay = Pay::Received(txid.to_string());
            }
        });
    }

    /// Read `event`, which came after `before` others.
    async fn process(&self, event: NostrEvent, before: u64) {
        // an event already in flight when the table closed finds the store
        // gone, before or after the unwrap: drop it
        let Some(signer) = self.signer.try_get_value() else {
            return;
        };
        // an extension opens a message only when the member lets it
        let (store, again) = (*self, event.clone());
        let retry = move || {
            let event = again.clone();
            host::spawn_local(async move { store.process(event, before).await });
        };
        let Some(signer) = crate::dm::opening::open_for_reader(&event, &signer, retry) else {
            // What came before the member asked is not the house's answer.
            if self.caught_up.try_get_value() == Some(true)
                && self.house_asked.try_get_untracked() == Some(true)
            {
                self.unopened.try_update(|u| u.insert(event.id.clone()));
            }
            return;
        };
        if self.unopened.try_with_untracked(|u| u.contains(&event.id)) == Some(true) {
            self.unopened.try_update(|u| u.remove(&event.id));
        }
        let fresh = self.seen.try_update_value(|s| s.insert(event.id.clone()));
        if fresh != Some(true) {
            return;
        }
        let unwrapped = unwrap_gift_with_signer_kind(&event, signer.as_ref(), RUMOR_KIND).await;
        let Ok(unwrapped) = unwrapped else {
            return; // a DM or a zone-key grant: not ours
        };
        let Some(citizen) = self.citizen.try_get_value() else {
            return;
        };
        if unwrapped.sender_pubkey != citizen {
            return;
        }
        // the relay re-streams history: anything older than a hand's
        // possible life is stale
        if Self::now().saturating_sub(unwrapped.rumor.created_at) > 600 {
            return;
        }
        let msg = match ToHero::parse(&unwrapped.rumor.content) {
            Ok(m) => m,
            Err(e) => {
                host::warn(&format!("[table] {e}"));
                return;
            }
        };
        self.on_message(msg, (unwrapped.rumor.created_at, before));
    }

    /// Whether a message sent at `stamp` is the newest about `about`.
    fn newest(&self, about: String, stamp: Stamp) -> bool {
        self.newest
            .try_update_value(|n| is_newest(n, about, stamp))
            .unwrap_or(false)
    }

    fn on_message(&self, msg: ToHero, stamp: Stamp) {
        let at = stamp.0;
        match msg {
            ToHero::Offer {
                v,
                citizen,
                script,
                name,
                profile,
                tables,
                commit,
                owed,
                owing,
                daily_cap_left,
                present,
                group_max,
                groups,
                ..
            } => {
                if v != VERSION {
                    self.error.set(Some(format!(
                        "The house speaks protocol {v}; this page speaks {VERSION}. Reload."
                    )));
                    return;
                }
                // the house keeps only its last commitment
                if !self.newest("offer".into(), stamp) {
                    return;
                }
                if self.stake_bb.get_untracked() == 0 {
                    if let Some(t) = tables.first() {
                        self.stake_bb.set(t.bb);
                    }
                }
                // an offer newer than the hand on screen means the house has
                // no hand of ours in play (it answers a hello with the hand
                // itself when there is one)
                if self.hand.get_untracked().is_some()
                    && self.shown.with_value(|s| offer_ends_hand(s.as_ref(), at))
                {
                    self.hand.set(None);
                }
                self.house_quiet.set(false);
                self.offer.set(Some(Offer {
                    citizen,
                    script,
                    name,
                    profile,
                    tables,
                    commit,
                    owed,
                    owing,
                    daily_cap_left,
                    present,
                    group_max,
                    groups,
                }));
                self.busy.set(false);
            }
            ToHero::Group { table } => {
                if !self.newest(table.commit.clone(), stamp) {
                    return;
                }
                let me = self.me.try_get_value().unwrap_or_default();
                if table.players.contains(&me) {
                    self.group.set(Some(table));
                } else if self
                    .group
                    .get_untracked()
                    .is_some_and(|g| g.commit == table.commit)
                {
                    self.group.set(None);
                }
            }
            ToHero::Challenged {
                commit,
                from,
                bb,
                buyin,
                expires,
            } => {
                if !self.newest(commit.clone(), stamp) {
                    return;
                }
                self.challenges.update(|c| {
                    c.retain(|i| i.commit != commit);
                    c.push(Incoming {
                        commit,
                        from,
                        bb,
                        buyin,
                        expires,
                    });
                });
            }
            ToHero::Waiting {
                commit,
                opponent,
                expires,
            } => {
                // the nonce we sent now belongs to this commitment
                self.nonces.update_value(|n| {
                    if let Some(nonce) = n.remove(&format!("challenge:{opponent}")) {
                        n.insert(commit.clone(), nonce);
                    }
                });
                self.agreed.update_value(|a| {
                    if let Some(g) = a.remove(&format!("challenge:{opponent}")) {
                        a.insert(commit.clone(), g);
                    }
                });
                self.remember_choices();
                if !self.newest(commit.clone(), stamp) || !self.newest("waiting".into(), stamp) {
                    return;
                }
                self.waiting.set(Some(Waiting {
                    commit,
                    opponent,
                    expires,
                }));
            }
            ToHero::Declined { commit, by } => {
                if !self.newest(commit.clone(), stamp) {
                    return;
                }
                let citizen = self.citizen();
                if self
                    .waiting
                    .get_untracked()
                    .is_some_and(|w| w.commit == commit)
                {
                    self.waiting.set(None);
                    self.notice.set(Some(if by == citizen {
                        "Your challenge lapsed unanswered.".into()
                    } else {
                        "Your challenge was declined.".into()
                    }));
                }
                self.challenges.update(|c| c.retain(|i| i.commit != commit));
                if self
                    .group
                    .get_untracked()
                    .is_some_and(|g| g.commit == commit)
                {
                    self.group.set(None);
                    let me = self.me.try_get_value().unwrap_or_default();
                    self.notice.set(Some(if by == me {
                        "You left the group table.".into()
                    } else {
                        "The group table closed before it dealt.".into()
                    }));
                    self.forget_choices(&commit);
                }
            }
            ToHero::State {
                commit,
                seat,
                opponent,
                house,
                view,
                log,
                players,
            } => {
                self.newest(commit.clone(), stamp);
                let current = self.done.with_value(|d| {
                    self.shown
                        .with_value(|s| state_is_current(d, s.as_ref(), &commit, at, log.len()))
                });
                if !current {
                    return;
                }
                self.shown.set_value(Some(Shown {
                    commit: commit.clone(),
                    at,
                    log_len: log.len(),
                }));
                // a hand seen before we have acted in it: from here this page
                // knows every action of ours, so it can tell one it never sent
                let ours_yet = log.iter().any(|e| {
                    e.seat == Some(seat)
                        && matches!(e.ev.as_str(), "fold" | "check" | "call" | "bet" | "raise")
                });
                self.sent.update_value(|m| {
                    if !m.contains_key(&commit) && !ours_yet {
                        m.insert(commit.clone(), Vec::new());
                    }
                });
                self.newest("waiting".into(), stamp);
                self.waiting.set(None);
                if self
                    .group
                    .get_untracked()
                    .is_some_and(|g| g.commit == commit)
                {
                    self.group.set(None);
                }
                self.finished.set(None);
                self.error.set(None);
                self.hand.set(Some(LiveHand {
                    commit,
                    seat,
                    opponent,
                    house,
                    view,
                    log,
                    players,
                }));
                self.busy.set(false);
            }
            ToHero::Done {
                commit,
                seat,
                opponent,
                house,
                view,
                log,
                secret,
                nonces,
                seed,
                record,
                root,
                buyin,
                settlement,
                players,
                transfers,
                proofs,
            } => {
                self.newest(commit.clone(), stamp);
                if !self
                    .done
                    .try_update_value(|d| d.insert(commit.clone()))
                    .unwrap_or(false)
                {
                    return;
                }
                // a replayed end may be older than the hand now showing
                if self
                    .shown
                    .with_value(|s| s.as_ref().is_some_and(|s| s.commit != commit && s.at > at))
                {
                    return;
                }
                if players.is_empty() {
                    self.finish(
                        commit, seat, opponent, house, view, log, secret, nonces, seed, record,
                        root, buyin, settlement,
                    );
                } else {
                    self.finish_group(
                        commit, seat, players, view, log, secret, nonces, seed, record, root,
                        buyin, transfers, proofs,
                    );
                }
            }
            ToHero::Paid { root, txid } => {
                // the house pays only in hands against it, never group hands
                self.finished.update(|f| {
                    if let Some(f) = f.as_mut().filter(|f| f.root == root) {
                        f.pay = Pay::Received(txid);
                    }
                });
            }
            ToHero::Voided { commit, why, .. } => {
                self.newest(commit.clone(), stamp);
                // no funds move for a voided hand; the deal it reveals is
                // not needed to know that, so the table just clears it
                self.done.update_value(|d| {
                    d.insert(commit.clone());
                });
                if self
                    .hand
                    .get_untracked()
                    .is_some_and(|h| h.commit == commit)
                {
                    self.hand.set(None);
                }
                self.forget_choices(&commit);
                self.notice.set(Some(format!(
                    "The house voided that hand ({why}). Nothing is owed either way."
                )));
                self.busy.set(false);
            }
            ToHero::Error { message, .. } => {
                self.error.set(Some(message));
                self.busy.set(false);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        commit: String,
        seat: u32,
        opponent: String,
        house: bool,
        view: SeatView,
        log: Vec<LogEntry>,
        secret: String,
        nonces: Vec<String>,
        seed: String,
        record: HandRecord,
        root: String,
        buyin: u64,
        settlement: Option<Settlement>,
    ) {
        let profile = self
            .offer
            .get_untracked()
            .map(|o| o.profile)
            .unwrap_or_else(|| "tag".to_string());
        // our nonce must be the one the house used for our seat
        let ours = self.nonces.with_value(|n| n.get(&commit).cloned());
        let nonce_ok = ours
            .as_deref()
            .is_some_and(|n| nonces.get(seat as usize).map(String::as_str) == Some(n));
        let claim = Claim {
            commit: &commit,
            secret: &secret,
            nonces: nonces.clone(),
            seed: &seed,
            record: &record,
            house_seat: house.then_some(1 - seat),
            profile: &profile,
        };
        let replay = verify(&JsEngine, &claim);
        let verified = match (&replay, nonce_ok) {
            (Ok(_), true) => Ok(()),
            (Ok(_), false) => Err("the house did not deal from your nonce".to_string()),
            (Err(e), _) => Err(e.to_string()),
        };
        // the house plays under its character's name; a member under the
        // display name the forum already knows for their pubkey
        let other_name = if house {
            self.offer
                .get_untracked()
                .map(|o| o.name)
                .unwrap_or_else(|| "The house".to_string())
        } else {
            crate::name_cache::use_display_name_tracked(&opponent)
        };
        let names: Vec<String> = (0..2)
            .map(|i| {
                if i == seat {
                    "You".to_string()
                } else {
                    other_name.clone()
                }
            })
            .collect();
        let outcome: HandOutcome = match &replay {
            Ok(hand) => {
                summarise_named(hand, seat as usize, &names, hand_name).unwrap_or(HandOutcome {
                    hero_net: 0,
                    text: "The hand ended.".into(),
                })
            }
            Err(_) => {
                let net = view
                    .seats
                    .get(seat as usize)
                    .map(|s| s.stack as i64 - buyin as i64)
                    .unwrap_or(0);
                HandOutcome {
                    hero_net: net,
                    text: "The hand ended, but its record did not verify.".into(),
                }
            }
        };
        // Nothing in the house's message is trusted for the payment: the
        // amount, the payee and the memo's root are derived from the
        // verified replay, and the message must agree with them.
        let me = self.me.try_get_value().unwrap_or_default();
        let citizen = self.citizen.try_get_value().unwrap_or_default();
        let agreed = self.agreed.with_value(|a| a.get(&commit).cloned());
        let bound: Result<Bound, String> = match (&replay, nonce_ok, agreed) {
            (Ok(_), true, None) => Err(
                "this browser no longer holds what you chose for this hand (it was reloaded without its records), so the payment cannot be checked"
                    .to_string(),
            ),
            (Ok(hand), true, Some(agreed)) => bind_settlement(
                hand,
                &record,
                &me,
                &citizen,
                &agreed,
                &Reported {
                    seat,
                    opponent: &opponent,
                    house,
                    buyin,
                    root: &root,
                    settlement,
                },
            )
            .map_err(|e| e.to_string()),
            _ => Err(verified
                .clone()
                .err()
                .unwrap_or_else(|| "the hand did not verify".to_string())),
        };
        let offered_script = self.offer.get_untracked().map(|o| o.script);
        let pay = pay_from(bound, house, offered_script.as_deref());
        // never pay for an action of ours we did not send
        let acts = self
            .sent
            .with_value(|m| actions_check(&record, seat, m.get(&commit)));
        let pay = match (acts, pay) {
            (Some(Err(why)), Pay::Owed { .. }) => Pay::Refused(why),
            (
                None,
                Pay::Owed {
                    to_script, amount, ..
                },
            ) => Pay::Owed {
                to_script,
                amount,
                error: Some(UNSEEN.into()),
            },
            (_, p) => p,
        };
        if matches!(pay, Pay::Split) {
            self.forget_choices(&commit);
        }
        let n = self.hands_played.get_untracked() + 1;
        self.hands_played.set(n);
        self.session_net.update(|v| *v += outcome.hero_net);
        self.history.update(|rows| {
            rows.insert(
                0,
                HistoryRow {
                    number: n,
                    text: outcome.text.clone(),
                    net: outcome.hero_net,
                },
            );
            rows.truncate(HISTORY_LEN);
        });
        let owed = matches!(pay, Pay::Owed { error: None, .. });
        let (root_c, to_c, amount_c) = match &pay {
            Pay::Owed {
                to_script, amount, ..
            } => (root.clone(), to_script.clone(), *amount),
            _ => (String::new(), String::new(), 0),
        };
        self.hand.set(None);
        self.finished.set(Some(Finished {
            commit,
            seat,
            opponent,
            house,
            view,
            log,
            net: outcome.hero_net,
            text: outcome.text,
            root,
            seed,
            buyin,
            players: Vec::new(),
            verified: verified.clone(),
            pay,
        }));
        self.busy.set(false);
        self.nonces.update_value(|n| {
            n.retain(|k, _| !k.starts_with("challenge:"));
        });
        // pay what we owe at once; a hand that did not verify is still ours
        // to pay (we played it), but say so beside the button
        if owed && verified.is_ok() {
            let store = *self;
            host::spawn_local(async move {
                store.pay(&root_c, &to_c, amount_c).await;
            });
        }
    }

    /// A group hand ended (forum ADR-2041): replay it, bind the house's
    /// report to the replay and to what we agreed, and pay what we owe.
    #[allow(clippy::too_many_arguments)]
    fn finish_group(
        &self,
        commit: String,
        seat: u32,
        players: Vec<String>,
        view: SeatView,
        log: Vec<LogEntry>,
        secret: String,
        nonces: Vec<String>,
        seed: String,
        record: HandRecord,
        root: String,
        buyin: u64,
        transfers: Vec<Transfer>,
        proofs: Vec<SignedJoin>,
    ) {
        let ours = self.nonces.with_value(|n| n.get(&commit).cloned());
        let nonce_ok = ours
            .as_deref()
            .is_some_and(|n| nonces.get(seat as usize).map(String::as_str) == Some(n));
        let claim = Claim {
            commit: &commit,
            secret: &secret,
            nonces: nonces.clone(),
            seed: &seed,
            record: &record,
            house_seat: None,
            profile: "tag",
        };
        let replay = verify(&JsEngine, &claim);
        let verified = match (&replay, nonce_ok) {
            (Ok(_), true) => Ok(()),
            (Ok(_), false) => Err("the house did not deal from your nonce".to_string()),
            (Err(e), _) => Err(e.to_string()),
        };
        let me = self.me.try_get_value().unwrap_or_default();
        let names: Vec<String> = players
            .iter()
            .map(|p| {
                if *p == me {
                    "You".to_string()
                } else {
                    crate::name_cache::use_display_name_tracked(p)
                }
            })
            .collect();
        let outcome: HandOutcome = match &replay {
            Ok(hand) => {
                summarise_named(hand, seat as usize, &names, hand_name).unwrap_or(HandOutcome {
                    hero_net: 0,
                    text: "The hand ended.".into(),
                })
            }
            Err(_) => HandOutcome {
                hero_net: view
                    .seats
                    .get(seat as usize)
                    .map(|s| s.stack as i64 - buyin as i64)
                    .unwrap_or(0),
                text: "The hand ended, but its record did not verify.".into(),
            },
        };
        let citizen = self.citizen.try_get_value().unwrap_or_default();
        let agreed = self
            .agreed
            .with_value(|a| a.get(&commit).cloned())
            .and_then(|a| a.group());
        let bound: Result<BoundGroup, String> = match (&replay, nonce_ok, agreed) {
            (Ok(_), true, None) => Err(
                "this browser no longer holds what you chose for this table (it was reloaded without its records), so the payments cannot be checked"
                    .to_string(),
            ),
            (Ok(hand), true, Some(agreed)) => bind_group(
                hand,
                &record,
                &me,
                &citizen,
                &agreed,
                &ReportedGroup {
                    commit: &commit,
                    nonces: &nonces,
                    proofs: &proofs,
                    seat,
                    players: &players,
                    buyin,
                    root: &root,
                    transfers: &transfers,
                },
                &proof_signed,
            )
            .map_err(|e| e.to_string()),
            _ => Err(verified
                .clone()
                .err()
                .unwrap_or_else(|| "the hand did not verify".to_string())),
        };
        let pay = pay_group_from(bound);
        // never pay for an action of ours we did not send
        let acts = self
            .sent
            .with_value(|m| actions_check(&record, seat, m.get(&commit)));
        let pay = match (acts, pay) {
            (Some(Err(why)), Pay::Group(legs)) if legs.iter().any(|l| l.pays) => Pay::Refused(why),
            (None, Pay::Group(legs)) => Pay::Group(
                legs.into_iter()
                    .map(|mut l| {
                        if l.pays {
                            l.status = LegStatus::Owed(Some(UNSEEN.into()));
                        }
                        l
                    })
                    .collect(),
            ),
            (_, p) => p,
        };
        if matches!(pay, Pay::Split) || (matches!(pay, Pay::Group(_)) && pay.all_sent()) {
            self.forget_choices(&commit);
        }
        let n = self.hands_played.get_untracked() + 1;
        self.hands_played.set(n);
        self.session_net.update(|v| *v += outcome.hero_net);
        self.history.update(|rows| {
            rows.insert(
                0,
                HistoryRow {
                    number: n,
                    text: outcome.text.clone(),
                    net: outcome.hero_net,
                },
            );
            rows.truncate(HISTORY_LEN);
        });
        let owes = matches!(&pay, Pay::Group(legs) if legs.iter().any(|l| l.pays && l.status == LegStatus::Owed(None)));
        self.hand.set(None);
        self.finished.set(Some(Finished {
            commit,
            seat,
            opponent: String::new(),
            house: false,
            view,
            log,
            net: outcome.hero_net,
            text: outcome.text,
            root: root.clone(),
            seed,
            buyin,
            players,
            verified: verified.clone(),
            pay,
        }));
        self.busy.set(false);
        if owes && verified.is_ok() {
            let store = *self;
            host::spawn_local(async move {
                store.pay_group(&root).await;
            });
        }
    }
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod table_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(commit: &str, at: u64, log_len: usize) -> Shown {
        Shown {
            commit: commit.into(),
            at,
            log_len,
        }
    }

    #[test]
    fn only_an_offer_newer_than_the_shown_hand_ends_it() {
        let shown = shown("a", 100, 5);
        assert!(offer_ends_hand(Some(&shown), 101));
        // a replayed older offer, or one sent in the same second, does not
        assert!(!offer_ends_hand(Some(&shown), 100));
        assert!(!offer_ends_hand(Some(&shown), 90));
        assert!(!offer_ends_hand(None, 500));
    }

    const HOUSE_PK: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn owe(amount: u64) -> Result<Bound, String> {
        Ok(Bound {
            root: "r".repeat(64),
            buyin: 2_000,
            settlement: Some(Settlement {
                from: Side::Hero,
                to: Side::Citizen,
                amount,
            }),
            payee: Some(HOUSE_PK.to_string()),
        })
    }

    fn tables() -> Vec<TableOffer> {
        vec![
            TableOffer {
                bb: 20,
                sb: 10,
                buyin: 2_000,
                label: "20".into(),
            },
            TableOffer {
                bb: 200,
                sb: 100,
                buyin: 20_000,
                label: "200".into(),
            },
        ]
    }

    #[test]
    fn what_we_agree_to_is_the_table_we_chose_and_the_opponent_we_named() {
        let a = agreed_for(&tables(), 200, false, &"f".repeat(64)).unwrap();
        assert_eq!(
            (a.house, a.bb, a.sb, a.buyin, a.opponent.as_str()),
            (false, 200, 100, 20_000, "f".repeat(64).as_str())
        );
        let h = agreed_for(&tables(), 20, true, HOUSE_PK).unwrap();
        assert!(h.house && h.opponent == HOUSE_PK && h.buyin == 2_000);
        // a stake the house does not offer is no agreement
        assert!(agreed_for(&tables(), 7, true, HOUSE_PK).is_none());
    }

    #[test]
    fn what_we_pay_and_to_whom_comes_from_the_bound_hand() {
        let script = chain::script_of(HOUSE_PK).unwrap().to_hex_string();
        assert_eq!(
            pay_from(owe(75), true, Some(&script)),
            Pay::Owed {
                to_script: script.clone(),
                amount: 75,
                error: None
            }
        );
        // an offer that names no script is no reason to pay elsewhere
        assert!(matches!(
            pay_from(owe(75), true, None),
            Pay::Owed { to_script, .. } if to_script == script
        ));
    }

    #[test]
    fn an_offer_naming_another_script_for_the_house_is_refused() {
        let thief = chain::script_of(&"d".repeat(64)).unwrap().to_hex_string();
        assert!(matches!(
            pay_from(owe(75), true, Some(&thief)),
            Pay::Refused(_)
        ));
    }

    #[test]
    fn a_hand_that_did_not_bind_is_never_paid() {
        let refused = pay_from(Err("amount".into()), true, None);
        assert_eq!(refused, Pay::Refused("amount".into()));
        let mut b = owe(75).unwrap();
        b.payee = None;
        assert!(matches!(pay_from(Ok(b), false, None), Pay::Refused(_)));
        let mut b = owe(75).unwrap();
        b.payee = Some("not a key".into());
        assert!(matches!(pay_from(Ok(b), false, None), Pay::Refused(_)));
    }

    #[test]
    fn a_split_or_a_win_pays_nothing() {
        let mut b = owe(75).unwrap();
        b.settlement = None;
        b.payee = None;
        assert_eq!(pay_from(Ok(b), true, None), Pay::Split);
        let mut b = owe(75).unwrap();
        b.settlement = Some(Settlement {
            from: Side::Citizen,
            to: Side::Hero,
            amount: 75,
        });
        b.payee = None;
        assert_eq!(pay_from(Ok(b), true, None), Pay::Awaiting { amount: 75 });
    }

    #[test]
    fn a_replayed_opening_never_covers_a_later_state_of_its_hand() {
        let done = HashSet::new();
        let now = shown("a", 100, 5);
        assert!(!state_is_current(&done, Some(&now), "a", 90, 2));
        assert!(state_is_current(&done, Some(&now), "a", 110, 6));
    }

    #[test]
    fn an_ended_hand_is_never_shown_again() {
        let done: HashSet<String> = ["a".to_string()].into();
        assert!(!state_is_current(&done, None, "a", 200, 9));
    }

    #[test]
    fn an_older_hand_never_covers_a_newer_one() {
        let done = HashSet::new();
        let now = shown("b", 200, 1);
        assert!(!state_is_current(&done, Some(&now), "a", 150, 7));
        assert!(state_is_current(&done, Some(&now), "c", 210, 1));
        assert!(state_is_current(&done, None, "a", 150, 7));
    }

    #[test]
    fn the_outbox_reads_a_live_table() {
        let owner = Owner::new();
        owner.with(|| {
            let out = Outbox::read(
                StoredValue::new("ab".repeat(32)),
                StoredValue::new("signer".to_string()),
                StoredValue::new(7u8),
            )
            .expect("alive");
            assert_eq!(out.citizen, "ab".repeat(32));
            assert_eq!(out.signer, "signer");
            assert_eq!(out.relay, 7);
        });
    }

    #[test]
    fn the_outbox_of_a_closed_table_is_empty_not_a_panic() {
        // the DREAM table's cleanup sends a Leave whose task ran once the
        // table, and so the store, was gone: switching to the practice table
        // panicked ("a reactive value that has already been disposed").
        // `send` now reads through `Outbox::read` before it spawns, and
        // sends nothing once the owner is disposed.
        let owner = Owner::new();
        let (c, s, r) = owner.with(|| {
            (
                StoredValue::new("ab".repeat(32)),
                StoredValue::new("signer".to_string()),
                StoredValue::new(7u8),
            )
        });
        owner.cleanup();
        assert!(c.try_get_value().is_none(), "the owner disposed its values");
        assert!(Outbox::read(c, s, r).is_none());
    }

    // --- group tables (forum ADR-2041) ---

    fn tx(txid: &str, root: &str, ins: &[&str], outs: &[(&str, u64)]) -> chain::TxSummary {
        chain::TxSummary {
            txid: txid.into(),
            height: 1,
            time: 0,
            ins: ins
                .iter()
                .map(|s| chain::Leg {
                    script: s.to_string(),
                    sats: 1_000,
                    asset: 50,
                })
                .collect(),
            outs: outs
                .iter()
                .map(|(s, a)| chain::Leg {
                    script: s.to_string(),
                    sats: 330,
                    asset: *a,
                })
                .collect(),
            tip_event: None,
            hand_root: Some(root.into()),
            // the payer's tag, as a group settlement carries it
            hand_from: ins.first().map(|s| s.to_string()),
            broken: None,
            coinbase: false,
        }
    }

    #[test]
    fn a_group_agreement_is_a_table_the_house_offers_at_the_size_it_named() {
        let tables = vec![TableOffer {
            bb: 20,
            sb: 10,
            buyin: 2_000,
            label: "10/20".into(),
        }];
        let a = agreed_for_group(&tables, 20, 2_000, 6).unwrap();
        assert_eq!(
            (a.bb, a.sb, a.buyin, a.group_max, a.house),
            (20, 10, 2_000, 6, false)
        );
        assert_eq!(a.group().unwrap().max, 6);
        // a stake not offered, a buy-in the offer does not carry, or a
        // table too small to be a group, is not agreed to
        assert!(agreed_for_group(&tables, 40, 4_000, 6).is_none());
        assert!(agreed_for_group(&tables, 20, 4_000, 6).is_none());
        assert!(agreed_for_group(&tables, 20, 2_000, 2).is_none());
        // a size beyond the engine's is held to it
        assert_eq!(
            agreed_for_group(&tables, 20, 2_000, 40).unwrap().group_max,
            9
        );
    }

    #[test]
    fn a_bound_group_hand_becomes_legs_ours_to_pay_first() {
        let (a, b, c) = ("d".repeat(64), "e".repeat(64), HOUSE_PK.to_string());
        assert!(chain::script_of(&a).is_some() && chain::script_of(&b).is_some());
        let bound = BoundGroup {
            root: "r".into(),
            buyin: 2_000,
            seat: 1,
            players: vec![a.clone(), b.clone(), c.clone()],
            transfers: vec![],
            pay: vec![(a.clone(), 30), (c.clone(), 20)],
            receive: vec![(b.clone(), 5)],
        };
        let Pay::Group(legs) = pay_group_from(Ok(bound.clone())) else {
            panic!("a group settlement");
        };
        assert_eq!(legs.len(), 3);
        assert!(legs[0].pays && legs[0].who == a && legs[0].status == LegStatus::Owed(None));
        assert!(legs[1].pays && legs[1].amount == 20);
        assert!(!legs[2].pays && legs[2].who == b && legs[2].status == LegStatus::Awaiting);
        assert!(!Pay::Group(legs.clone()).all_sent());
        let mut sent = legs.clone();
        sent[0].status = LegStatus::Sent("t1".into());
        assert!(!Pay::Group(sent.clone()).all_sent());
        sent[1].status = LegStatus::Sent("t2".into());
        assert!(
            Pay::Group(sent).all_sent(),
            "what we are owed does not hold us up"
        );
        // nothing moves for us: a split; an unbound hand: refused
        let even = BoundGroup {
            pay: vec![],
            receive: vec![],
            ..bound.clone()
        };
        assert_eq!(pay_group_from(Ok(even)), Pay::Split);
        assert!(matches!(pay_group_from(Err("no".into())), Pay::Refused(_)));
        // a payee whose key is not a point is never paid
        let bad = BoundGroup {
            pay: vec![("zz".into(), 1)],
            ..bound
        };
        assert!(matches!(pay_group_from(Ok(bad)), Pay::Refused(_)));
    }

    #[test]
    fn a_group_receipt_is_matched_on_root_payer_and_payee() {
        let (me, payer, other) = ("5120aa", "5120bb", "5120cc");
        let txs = vec![
            tx("t-other-root", "r2", &[payer], &[(me, 10)]),
            tx("t-other-payer", "r", &[other], &[(me, 10)]),
            tx(
                "t-to-someone-else",
                "r",
                &[payer],
                &[(other, 10), (payer, 40)],
            ),
            tx("t-good", "r", &[payer], &[(me, 10), (payer, 40)]),
        ];
        assert_eq!(
            group_receipt(&txs, "r", payer, me, 10).as_deref(),
            Some("t-good")
        );
        // a short payment is not the whole leg
        assert_eq!(group_receipt(&txs, "r", payer, me, 11), None);
        assert_eq!(group_receipt(&txs, "r", "5120dd", me, 10), None);
        let mut broken = txs.clone();
        broken[3].broken = Some("rule".into());
        assert_eq!(group_receipt(&broken, "r", payer, me, 10), None);
        // an untagged payment does not count: the house's ledger would not
        // clear the debt by it either
        let mut untagged = txs.clone();
        untagged[3].hand_from = None;
        assert_eq!(group_receipt(&untagged, "r", payer, me, 10), None);
    }

    #[test]
    fn a_join_signed_in_capitals_is_spelt_canonically_and_still_verifies() {
        let key = nostr_bbs_core::keys::signing_key_from_bytes(&[7u8; 32]).unwrap();
        let pubkey = hex::encode(key.verifying_key().to_bytes());
        let mut ev = nostr_bbs_core::event::sign_event(
            nostr_bbs_core::event::UnsignedEvent {
                pubkey,
                created_at: 1_000,
                kind: nostr_bbs_poker::group::JOIN_PROOF_KIND,
                tags: vec![],
                content: "ab".repeat(32),
            },
            &key,
        )
        .unwrap();
        ev.sig = ev.sig.to_ascii_uppercase();
        ev.id = ev.id.to_ascii_uppercase();
        let proof = signed_join_of(&ev).unwrap();
        assert!(nostr_bbs_poker::group::sig_is_canonical(&proof));
        assert!(proof_signed(&proof));
    }

    #[test]
    fn a_payment_the_chain_refused_is_owed_again() {
        let leg = |pays: bool, status: LegStatus| Leg {
            pays,
            who: "aa".repeat(32),
            amount: 2,
            status,
        };
        let mut legs = vec![
            leg(true, LegStatus::Sent("t1".into())),
            leg(true, LegStatus::Sent("t2".into())),
            leg(false, LegStatus::Received("t1".into())),
        ];
        assert!(lose_payment(&mut legs, "t1"));
        assert_eq!(legs[0].status, LegStatus::Owed(Some(LOST.into())));
        // another transfer, and what we were paid, are left alone
        assert_eq!(legs[1].status, LegStatus::Sent("t2".into()));
        assert_eq!(legs[2].status, LegStatus::Received("t1".into()));
        assert!(!lose_payment(&mut legs, "t9"));
        assert!(
            !Pay::Group(legs).all_sent(),
            "an owed leg offers Pay now again"
        );
    }
}
