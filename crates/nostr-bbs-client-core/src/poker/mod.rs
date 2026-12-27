//! The poker table: its gates, its configuration, the typed seam to the
//! vendored Libre Poker engine (`js/librepoker`, AGPL-3.0) for the practice
//! table, and the live session with the forum's house seat ([`live`]).
//!
//! Three things must all hold before the table shows anywhere, nav item or
//! route: the operator set `window.__ENV__.POKER = "on"`, the member wallet is
//! on (`window.__ENV__.SIDESTR_WALLET`), and the member ticked "Poker table" in
//! Settings → Games. The practice table plays chips that are worth nothing;
//! an asset table ([`asset_tables`]) — the DREAM table, the BLAKES7 table —
//! is offered for each wallet chain that has an asset named and a house seat
//! (`POKER_CONFIG.citizens`, ADR-2021), and settles each hand on that chain.
//!
//! The engine types are [`nostr_bbs_poker::engine`]'s, shared with the house
//! seat; they serialise to the JavaScript engine's JSON, so the practice table
//! passes the engine's own state back verbatim ([`HandState`]) and the live
//! table reads the house's seat views unchanged.

use std::collections::BTreeMap;

use leptos::prelude::*;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use crate::stores::preferences::use_preferences;
use crate::utils::relay_url::env_override;
use crate::wallet::chain;
use crate::wallet::profile::{self, ChainProfile};

pub mod choices;
pub mod coach;
pub mod live;

pub use nostr_bbs_poker::bots::RosterEntry;
pub use nostr_bbs_poker::engine::{
    Action, Hand, HandConfig, Legal, LogEntry, Seat as HandSeat, SeatConfig, SeatView,
};
pub use nostr_bbs_poker::fair::{bot_seed, commit as seed_commit};

// -- JS interop with the engine ----------------------------------------------
//
// wasm-bindgen ships a local snippet as the text of that one file: it does not
// follow the file's own `import`s. The shim imports `./librepoker/poker.js` and
// `./librepoker/bots.js`, so each of those is also declared here, which makes
// wasm-bindgen write it to `snippets/<crate>-<hash>/js/librepoker/` beside the
// shim, where the shim's relative imports find it. The declarations below are
// the ones the table really uses from each file.

#[wasm_bindgen(module = "/js/librepoker/poker.js")]
extern "C" {
    #[wasm_bindgen(js_name = cardName)]
    fn js_card_name(card: u32) -> String;
}

#[wasm_bindgen(module = "/js/librepoker/bots.js")]
extern "C" {
    #[wasm_bindgen(thread_local_v2, js_name = ROSTER)]
    static BOT_ROSTER: JsValue;
}

#[wasm_bindgen(module = "/js/poker-table.js")]
extern "C" {
    #[wasm_bindgen(js_name = pokerNewHand)]
    fn js_new_hand(cfg_json: &str) -> String;

    #[wasm_bindgen(js_name = pokerLegal)]
    fn js_legal(hand_json: &str) -> String;

    #[wasm_bindgen(js_name = pokerAct)]
    fn js_act(hand_json: &str, action_json: &str) -> String;

    #[wasm_bindgen(js_name = pokerBotDecide)]
    fn js_bot_decide(hand_json: &str, seat: u32, profile: &str, seed_hex: &str) -> String;

    #[wasm_bindgen(js_name = pokerSeatView)]
    fn js_seat_view(hand_json: &str, seat: u32) -> String;

    #[wasm_bindgen(js_name = pokerHandName)]
    fn js_hand_name(cards_json: &str) -> String;
}

// -- Gates --------------------------------------------------------------------

/// Whether an operator flag value switches a feature on: `on`, `true` or `1`,
/// surrounding whitespace ignored — the matcher [`crate::wallet::enabled`] uses.
pub fn flag_on(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("on" | "true" | "1"))
}

/// The table's triple gate: the operator flag, the member wallet, and the
/// member's own preference must all be on.
pub fn table_enabled(operator: bool, wallet: bool, user: bool) -> bool {
    operator && wallet && user
}

/// Whether the deployment switched the poker table on (`window.__ENV__.POKER`).
pub fn operator_enabled() -> bool {
    flag_on(env_override("POKER").as_deref())
}

/// Whether this deployment offers the table at all: the operator flag and the
/// member wallet. Settings shows the Games section only when this holds.
pub fn site_enabled() -> bool {
    table_enabled(operator_enabled(), crate::wallet::enabled(), true)
}

/// The full triple gate as a reactive value, for the nav and the route.
///
/// Reads the preferences signal provided at the app root, so ticking the box
/// in Settings shows the nav item at once, with no reload. Call it in a
/// component body (it looks up context), not inside an event handler.
pub fn use_table_enabled() -> Memo<bool> {
    let prefs = use_preferences();
    let operator = operator_enabled();
    let wallet = crate::wallet::enabled();
    Memo::new(move |_| table_enabled(operator, wallet, prefs.with(|p| p.poker_table)))
}

// -- Configuration ------------------------------------------------------------

/// The big blinds offered when the operator lists none.
pub const DEFAULT_STAKES_BB: [u64; 5] = [2, 10, 20, 100, 200];
/// The buy-in, in big blinds, when the operator sets none.
pub const DEFAULT_BUYIN_BB: u64 = 100;
/// The house bot's style when the operator names none (tight-aggressive).
pub const DEFAULT_BOT_PROFILE: &str = "tag";

/// The table parameters the client reads from `window.__ENV__.POKER_CONFIG`
/// (projected from the operator's `[poker]` section). Keys it does not use,
/// such as the settlement assets, are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PokerConfig {
    /// Big-blind sizes of the tables offered, in lobby order.
    pub stakes_bb: Vec<u64>,
    /// Buy-in measured in big blinds of the chosen table.
    pub buyin_bb: u64,
    /// The house bot's profile name (`rock`, `tag`, `lag`, `station`, `maniac`).
    pub bot_profile: String,
    /// The house seat of `sidestr:dreamlab` (64 lowercase hex): the key the
    /// operator named before there were two chains, still honoured there.
    pub citizen_pubkey: Option<String>,
    /// The house seat of each chain, by chain id (`[poker] citizens`).
    pub citizens: BTreeMap<String, String>,
    /// The coach agent the practice table asks for advice (`[poker]
    /// coach_pubkey`); absent hides the coach. Read through [`Self::coach`].
    pub coach_pubkey: Option<String>,
    /// `[poker.group]`: the group no-limit practice table, when the operator
    /// opted in (kit ADR-2041). Read through [`Self::group_seats`].
    pub group: GroupConfig,
}

/// The operator's `[poker.group]` section as projected into `POKER_CONFIG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct GroupConfig {
    /// Offer the group no-limit practice table.
    pub practice: bool,
    /// Offer group tables at the chain tables, where the house deals them.
    pub money: bool,
    /// Seats at the table, the member included.
    pub max_seats: u32,
}

impl Default for GroupConfig {
    fn default() -> Self {
        Self {
            practice: false,
            money: false,
            max_seats: GROUP_DEFAULT_SEATS,
        }
    }
}

/// The fewest seats a group table deals to.
pub const GROUP_MIN_SEATS: u32 = 3;
/// The most seats a group table deals to.
pub const GROUP_MAX_SEATS: u32 = 9;
/// Seats at a group table when the operator names no number.
pub const GROUP_DEFAULT_SEATS: u32 = 6;

impl Default for PokerConfig {
    fn default() -> Self {
        Self {
            stakes_bb: DEFAULT_STAKES_BB.to_vec(),
            buyin_bb: DEFAULT_BUYIN_BB,
            bot_profile: DEFAULT_BOT_PROFILE.to_string(),
            citizen_pubkey: None,
            citizens: BTreeMap::new(),
            coach_pubkey: None,
            group: GroupConfig::default(),
        }
    }
}

/// One table's blinds and buy-in, in chips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stake {
    /// Big blind.
    pub bb: u64,
    /// Small blind: half the big blind.
    pub sb: u64,
    /// The stack both seats start every hand with.
    pub buyin: u64,
}

impl PokerConfig {
    /// Parse the `POKER_CONFIG` JSON, falling back to the defaults on anything
    /// unreadable.
    pub fn from_json(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// Read `window.__ENV__.POKER_CONFIG`, supplied either as a JSON string or
    /// as an already-parsed object.
    pub fn load() -> Self {
        crate::utils::relay_url::env_override_json("POKER_CONFIG")
            .map(|j| Self::from_json(&j))
            .unwrap_or_default()
    }

    /// The house seat of `chain_id`, when a well-formed one is named: its
    /// `citizens` entry first, then `entry` (the chain's `SIDESTR_CHAINS`
    /// `citizen_pubkey`), then, for `sidestr:dreamlab` only, the scalar
    /// `citizen_pubkey`.
    pub fn citizen_for(&self, chain_id: &str, entry: Option<&str>) -> Option<String> {
        let well_formed = |pk: &str| {
            let pk = pk.trim().to_ascii_lowercase();
            nostr_bbs_poker::fair::is_hex64(&pk).then_some(pk)
        };
        let legacy = (chain_id == chain::CHAIN_ID)
            .then_some(self.citizen_pubkey.as_deref())
            .flatten();
        [
            self.citizens.get(chain_id).map(String::as_str),
            entry,
            legacy,
        ]
        .into_iter()
        .flatten()
        .find_map(well_formed)
    }

    /// The coach agent's pubkey, lowercased, when a well-formed one is named.
    /// `None` hides the coach entirely.
    pub fn coach(&self) -> Option<String> {
        let pk = self.coach_pubkey.as_deref()?.trim().to_ascii_lowercase();
        nostr_bbs_poker::fair::is_hex64(&pk).then_some(pk)
    }

    /// The seats at the group no-limit practice table, the member included,
    /// when the operator opted in; `None` offers only the heads-up table. An
    /// out-of-range count is clamped to 3..=9 rather than trusted, since the
    /// projection is plain JSON in the page.
    pub fn group_seats(&self) -> Option<u32> {
        self.group
            .practice
            .then(|| self.group.max_seats.clamp(GROUP_MIN_SEATS, GROUP_MAX_SEATS))
    }

    /// Whether the chain tables may offer group tables: the operator opted
    /// in and the house seat's offer says it deals them (`group_max`, 3 or
    /// more). Both must hold, so a house seat not yet updated, or a
    /// deployment that has not opted in, keeps the money tables heads-up.
    pub fn group_money(&self, house_group_max: u32) -> bool {
        self.group.money && house_group_max >= GROUP_MIN_SEATS
    }

    /// The tables on offer: every distinct big blind of at least 2 (so the
    /// small blind is a whole chip), in the operator's order. Falls back to the
    /// default list when none survive.
    pub fn stakes(&self) -> Vec<Stake> {
        let buyin_bb = if self.buyin_bb == 0 {
            DEFAULT_BUYIN_BB
        } else {
            self.buyin_bb
        };
        let mut seen = Vec::new();
        for &bb in &self.stakes_bb {
            if bb >= 2 && !seen.contains(&bb) {
                seen.push(bb);
            }
        }
        if seen.is_empty() {
            seen = DEFAULT_STAKES_BB.to_vec();
        }
        seen.into_iter()
            .map(|bb| Stake {
                bb,
                sb: bb / 2,
                buyin: bb.saturating_mul(buyin_bb),
            })
            .collect()
    }
}

/// One asset table: a wallet chain with an asset named, and its house seat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetTable {
    /// The chain the table settles on.
    pub profile: &'static ChainProfile,
    /// The house seat's pubkey.
    pub citizen: String,
}

impl AssetTable {
    /// The table's heading: "DREAM table", "BLAKES7 table".
    pub fn title(&self) -> String {
        format!("{} table", self.profile.label)
    }
}

/// The asset tables `config` offers over the wallet's chains, in the
/// wallet's order: one for each chain that has an asset named and a house
/// seat. A chain without an asset (BLAKES7 before its issue is named) has
/// no table.
pub fn asset_tables_of(config: &PokerConfig, profiles: &'static [ChainProfile]) -> Vec<AssetTable> {
    profiles
        .iter()
        .filter(|p| p.asset().is_some())
        .filter_map(|p| {
            let citizen = config.citizen_for(p.id, p.citizen_pubkey.as_deref())?;
            Some(AssetTable {
                profile: p,
                citizen,
            })
        })
        .collect()
}

/// The asset tables this deployment offers.
pub fn asset_tables() -> Vec<AssetTable> {
    asset_tables_of(&PokerConfig::load(), profile::profiles())
}

// -- Engine state -------------------------------------------------------------

/// A hand in play: the engine's JSON, passed back verbatim on every call, and
/// the typed reading of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandState {
    /// The engine's own serialisation.
    pub raw: String,
    /// Parsed from `raw`.
    pub hand: Hand,
}

impl HandState {
    /// Read an engine reply, turning an `{"error": …}` reply into `Err`.
    pub fn from_json(raw: String) -> Result<Self, String> {
        let hand = decode::<Hand>(&raw)?;
        Ok(Self { raw, hand })
    }
}

/// Parse an engine reply, surfacing an `{"error": …}` reply as `Err`.
fn decode<T: DeserializeOwned>(json: &str) -> Result<T, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("engine reply unreadable: {e}"))?;
    if let Some(err) = value.get("error").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    serde_json::from_value(value).map_err(|e| format!("engine reply unexpected: {e}"))
}

// -- Engine calls (browser only) ----------------------------------------------

/// Deal a new hand.
pub fn new_hand(cfg: &HandConfig) -> Result<HandState, String> {
    let cfg = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
    HandState::from_json(js_new_hand(&cfg))
}

/// The actions open to the seat to act; `None` once the hand is over.
pub fn legal(h: &HandState) -> Result<Option<Legal>, String> {
    decode(&js_legal(&h.raw))
}

/// Apply an action, returning the advanced hand.
pub fn act(h: &HandState, action: &Action) -> Result<HandState, String> {
    let action = serde_json::to_string(action).map_err(|e| e.to_string())?;
    HandState::from_json(js_act(&h.raw, &action))
}

/// A bot's decision for `seat`, made from that seat's view alone and
/// deterministic in `seed_hex`.
pub fn bot_decide(
    h: &HandState,
    seat: u32,
    profile: &str,
    seed_hex: &str,
) -> Result<Action, String> {
    decode(&js_bot_decide(&h.raw, seat, profile, seed_hex))
}

/// What `seat` may see of the hand.
pub fn seat_view(h: &HandState, seat: u32) -> Result<SeatView, String> {
    decode(&js_seat_view(&h.raw, seat))
}

/// The engine's bot characters.
pub fn roster() -> Vec<RosterEntry> {
    BOT_ROSTER.with(|r| serde_wasm_bindgen::from_value(r.clone()).unwrap_or_default())
}

/// A card's short name, e.g. `A♠` or `T♥`.
pub fn card_name(card: u8) -> String {
    js_card_name(u32::from(card))
}

/// The spoken name of the best hand in `cards`, e.g. "a flush, ace high".
pub fn hand_name(cards: &[u8]) -> String {
    serde_json::to_string(cards)
        .map(|j| js_hand_name(&j))
        .unwrap_or_default()
}

/// 32 bytes from the browser's CSPRNG as 64 lowercase hex: a shuffle seed or
/// a nonce.
pub fn fresh_seed() -> Option<String> {
    let crypto = web_sys::window()?.crypto().ok()?;
    let mut buf = [0u8; 32];
    crypto.get_random_values_with_u8_array(&mut buf).ok()?;
    Some(hex::encode(buf))
}

/// The JavaScript engine behind [`nostr_bbs_poker::verify::Engine`], so a
/// finished DREAM hand is replayed in the browser with the same engine the
/// practice table plays.
pub struct JsEngine;

impl nostr_bbs_poker::verify::Engine for JsEngine {
    fn new_hand(&self, cfg: &HandConfig) -> Result<Hand, String> {
        new_hand(cfg).map(|h| h.hand)
    }

    fn legal(&self, h: &Hand) -> Result<Option<Legal>, String> {
        legal(&raw_of(h)?)
    }

    fn act(&self, h: &Hand, action: &Action) -> Result<Hand, String> {
        act(&raw_of(h)?, action).map(|h| h.hand)
    }

    fn seat_view(&self, h: &Hand, seat: u32) -> Result<SeatView, String> {
        seat_view(&raw_of(h)?, seat)
    }

    fn bot_decide(
        &self,
        h: &Hand,
        seat: u32,
        profile: &str,
        seed_hex: &str,
    ) -> Result<Action, String> {
        bot_decide(&raw_of(h)?, seat, profile, seed_hex)
    }
}

/// The engine's JSON for a typed hand: the types serialise to the engine's
/// own shape, so a replayed hand goes back to JavaScript whole.
fn raw_of(h: &Hand) -> Result<HandState, String> {
    let raw = serde_json::to_string(h).map_err(|e| e.to_string())?;
    Ok(HandState {
        raw,
        hand: h.clone(),
    })
}

// -- Pure helpers -------------------------------------------------------------

/// The house bot for a profile: the first roster character playing it, else
/// the default profile's character, else the first character.
pub fn pick_bot(roster: &[RosterEntry], profile: &str) -> RosterEntry {
    roster
        .iter()
        .find(|r| r.profile == profile)
        .or_else(|| roster.iter().find(|r| r.profile == DEFAULT_BOT_PROFILE))
        .or_else(|| roster.first())
        .cloned()
        .unwrap_or_else(|| RosterEntry {
            name: "House".into(),
            profile: DEFAULT_BOT_PROFILE.into(),
            emoji: "♠".into(),
            blurb: String::new(),
        })
}

/// The three choices of the action bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Fold.
    Fold,
    /// Check, or call when there is a bet.
    Passive,
    /// Bet, or raise when there is a bet.
    Aggressive,
}

/// The engine action for a choice, if it is open.
pub fn action_for(legal: &Legal, choice: Choice) -> Option<Action> {
    let (action, amount) = match choice {
        Choice::Fold => ("fold", None),
        Choice::Passive if legal.allows("check") => ("check", None),
        Choice::Passive => ("call", None),
        Choice::Aggressive if legal.allows("bet") => ("bet", Some(legal.min_raise_to)),
        Choice::Aggressive => ("raise", Some(legal.min_raise_to)),
    };
    legal.allows(action).then(|| Action {
        seat: legal.seat,
        action: action.to_string(),
        amount,
    })
}

/// The action bar's label for a choice, if it is open: `FOLD`, `CHECK`,
/// `CALL 2`, `BET 4`, `RAISE TO 8`.
pub fn choice_label(legal: &Legal, choice: Choice) -> Option<String> {
    let a = action_for(legal, choice)?;
    Some(match a.action.as_str() {
        "fold" => "FOLD".to_string(),
        "check" => "CHECK".to_string(),
        "call" => format!("CALL {}", legal.call_amount),
        "bet" => format!("BET {}", a.amount.unwrap_or_default()),
        _ => format!("RAISE TO {}", a.amount.unwrap_or_default()),
    })
}

/// The legal envelope a seat view implies for its own seat, when it is to
/// act: what the house's view lets the member choose from. Fixed-limit: the
/// raise total is the view's `min_raise_to`.
pub fn legal_of_view(v: &SeatView) -> Option<Legal> {
    if v.phase != "act" || v.to_act != v.seat as i32 {
        return None;
    }
    let me = v.seats.get(v.seat as usize)?;
    let call = v.current_bet.saturating_sub(me.street_commit).min(me.stack);
    let mut actions = vec!["fold".to_string()];
    actions.push(if call == 0 { "check" } else { "call" }.to_string());
    let (min_to, max_to) = match v.min_raise_to {
        Some(to) if to > v.current_bet => {
            actions.push(if v.current_bet == 0 { "bet" } else { "raise" }.to_string());
            (to, to)
        }
        _ => (v.current_bet, me.street_commit + me.stack),
    };
    Some(Legal {
        seat: v.seat,
        actions,
        call_amount: call,
        min_raise_to: min_to,
        max_raise_to: max_to,
        current_bet: v.current_bet,
    })
}

/// The house bots for a group table of `bots` opponents: the roster in its
/// own order, starting from the operator's profile, round again when there
/// are more seats than characters, a repeat named with a numeral ("Wren II")
/// so every seat reads differently in the narration.
pub fn group_bots(roster: &[RosterEntry], profile: &str, bots: usize) -> Vec<RosterEntry> {
    let first = pick_bot(roster, profile);
    if roster.is_empty() {
        return vec![first; bots]
            .into_iter()
            .enumerate()
            .map(|(i, mut b)| {
                b.name = numbered(&b.name, i);
                b
            })
            .collect();
    }
    let start = roster.iter().position(|r| *r == first).unwrap_or(0);
    (0..bots)
        .map(|i| {
            let mut b = roster[(start + i) % roster.len()].clone();
            b.name = numbered(&b.name, i / roster.len());
            b
        })
        .collect()
}

/// `name` for the first round of the roster, then `name II`, `name III`, …
fn numbered(name: &str, round: usize) -> String {
    const NUMERALS: [&str; 8] = ["", " II", " III", " IV", " V", " VI", " VII", " VIII"];
    match NUMERALS.get(round) {
        Some(suffix) => format!("{name}{suffix}"),
        None => format!("{name} {}", round + 1),
    }
}

/// The seat after `button` that is dealt in, for the next hand's button: the
/// engine expects the button on a live seat (with two live seats it makes
/// the button post the small blind and act first), so an empty seat is
/// skipped. `stacks` are the next hand's starting stacks.
pub fn next_button(button: u32, stacks: &[u64]) -> u32 {
    let n = stacks.len() as u32;
    if n == 0 {
        return 0;
    }
    (1..=n)
        .map(|k| (button + k) % n)
        .find(|&i| stacks[i as usize] > 0)
        .unwrap_or(button % n)
}

/// A seat's position label in a view: `SB`/`BB` heads-up (the button posts
/// the small blind), and at a group table `BTN`, `SB`, `BB` for the button
/// and the two live seats after it; `None` for every other seat.
pub fn position_of(v: &SeatView, seat: u32) -> Option<&'static str> {
    let n = v.seats.len() as u32;
    let live: Vec<u32> = (1..=n)
        .map(|k| (v.button + k) % n)
        .filter(|&i| v.seats.get(i as usize).is_some_and(|s| !s.out))
        .collect();
    if live.len() == 2 {
        return Some(if seat == v.button { "SB" } else { "BB" });
    }
    if seat == v.button {
        Some("BTN")
    } else if live.first() == Some(&seat) {
        Some("SB")
    } else if live.get(1) == Some(&seat) {
        Some("BB")
    } else {
        None
    }
}

/// A no-limit bet or raise to `amount`, held to the legal range: below the
/// minimum it becomes the minimum, above the stack it becomes all in.
/// `None` when no bet or raise is open.
pub fn raise_action(legal: &Legal, amount: u64) -> Option<Action> {
    let action = if legal.allows("bet") {
        "bet"
    } else if legal.allows("raise") {
        "raise"
    } else {
        return None;
    };
    Some(Action {
        seat: legal.seat,
        action: action.to_string(),
        amount: Some(amount.clamp(legal.min_raise_to, legal.max_raise_to)),
    })
}

/// The label for a no-limit bet or raise to `amount`: `BET 40`, `RAISE TO
/// 120`, or `ALL IN 300` when it puts the whole stack in.
pub fn raise_label(legal: &Legal, amount: u64) -> Option<String> {
    let a = raise_action(legal, amount)?;
    let to = a.amount.unwrap_or_default();
    Some(if to >= legal.max_raise_to {
        format!("ALL IN {to}")
    } else if a.action == "bet" {
        format!("BET {to}")
    } else {
        format!("RAISE TO {to}")
    })
}

/// The quick sizes a no-limit bar offers, as (label, total): the minimum,
/// half the pot, the pot, and all in, each held to the legal range and
/// without repeats. A pot-sized raise goes to the bet to match plus the pot
/// after calling it; `pot` is every chip committed this hand.
pub fn raise_presets(legal: &Legal, pot: u64) -> Vec<(&'static str, u64)> {
    if !legal.allows("bet") && !legal.allows("raise") {
        return Vec::new();
    }
    let after_call = pot.saturating_add(legal.call_amount);
    let clamp = |to: u64| to.clamp(legal.min_raise_to, legal.max_raise_to);
    let mut out: Vec<(&'static str, u64)> = Vec::new();
    for (label, to) in [
        ("Min", legal.min_raise_to),
        ("½ pot", legal.current_bet.saturating_add(after_call / 2)),
        ("Pot", legal.current_bet.saturating_add(after_call)),
        ("All in", legal.max_raise_to),
    ] {
        let to = clamp(to);
        if !out.iter().any(|&(_, t)| t == to) {
            out.push((label, to));
        }
    }
    out
}

/// A card name split for display: rank (`T` shown as `10`), suit glyph, and
/// whether the suit is red.
pub fn card_parts(name: &str) -> (String, String, bool) {
    let mut chars = name.chars();
    let suit = chars.next_back().map(String::from).unwrap_or_default();
    let rank = match chars.as_str() {
        "T" => "10".to_string(),
        r => r.to_string(),
    };
    let red = suit == "♥" || suit == "♦";
    (rank, suit, red)
}

/// A stack in big blinds: `100 BB`, `99.5 BB`.
pub fn bb_count(stack: u64, bb: u64) -> String {
    if bb == 0 {
        return String::new();
    }
    let tenths = stack * 10 / bb;
    if tenths.is_multiple_of(10) {
        format!("{} BB", tenths / 10)
    } else {
        format!("{}.{} BB", tenths / 10, tenths % 10)
    }
}

/// A signed chip count: `+4`, `−2`, `0`.
pub fn signed(n: i64) -> String {
    match n {
        n if n > 0 => format!("+{n}"),
        n if n < 0 => format!("\u{2212}{}", n.unsigned_abs()),
        _ => "0".to_string(),
    }
}

/// A finished hand, told from the hero's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandOutcome {
    /// Chips the hero won (positive) or lost (negative) this hand.
    pub hero_net: i64,
    /// One sentence: who won, with what, how many chips.
    pub text: String,
}

/// One line of the hand history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    /// Hand number this session.
    pub number: u32,
    /// The outcome sentence.
    pub text: String,
    /// The hero's net for the hand.
    pub net: i64,
}

fn net_of(seat: &HandSeat) -> i64 {
    seat.stack as i64 - seat.start_stack as i64
}

/// Tell a finished hand from `hero`'s side. `name_hand` names the best hand in
/// a set of cards (the engine's evaluator in the browser); `None` while the
/// hand is still in play. `names` replaces the seats' names for display.
pub fn summarise(
    hand: &Hand,
    hero: usize,
    name_hand: impl Fn(&[u8]) -> String,
) -> Option<HandOutcome> {
    let names: Vec<String> = hand.seats.iter().map(|s| s.name.clone()).collect();
    summarise_named(hand, hero, &names, name_hand)
}

/// [`summarise`] with display names for the seats.
pub fn summarise_named(
    hand: &Hand,
    hero: usize,
    names: &[String],
    name_hand: impl Fn(&[u8]) -> String,
) -> Option<HandOutcome> {
    let result = hand.result.as_ref()?;
    let hero_net = net_of(hand.seats.get(hero)?);
    let who = |i: usize| -> (String, &'static str) {
        let name = names.get(i).cloned().unwrap_or_default();
        if i == hero {
            ("You".to_string(), "win")
        } else {
            (name, "wins")
        }
    };
    let shown = |i: usize| -> String {
        let named = hand
            .seats
            .get(i)
            .and_then(|s| s.hole.clone())
            .map(|mut cards| {
                cards.extend_from_slice(&hand.board);
                name_hand(&cards)
            })
            .unwrap_or_default();
        if named.is_empty() {
            result
                .evals
                .as_ref()
                .and_then(|e| e.get(&i.to_string()))
                .map(|e| e.name.clone())
                .unwrap_or_default()
        } else {
            named
        }
    };

    let text = if hand.seats.iter().filter(|s| !s.out).count() > 2 {
        multiway_text(hand, result, &who, &shown)
    } else if result.winners.len() > 1 {
        let hand_text = result
            .winners
            .first()
            .map(|w| shown(w.seat as usize))
            .unwrap_or_default();
        format!("Split pot: both play {hand_text}.")
    } else if let Some(w) = result.winners.first() {
        let wi = w.seat as usize;
        let won = hand
            .seats
            .get(wi)
            .map(net_of)
            .unwrap_or_default()
            .max(0)
            .unsigned_abs();
        let (name, verb) = who(wi);
        let loser = (0..hand.seats.len()).find(|&i| i != wi);
        if result.showdown {
            let against = loser
                .map(|l| format!(" against {}", shown(l)))
                .unwrap_or_default();
            format!("{name} {verb} {} with {}{against}.", chips(won), shown(wi))
        } else {
            let folded = loser
                .map(|l| {
                    let (n, _) = who(l);
                    let n = if l == hero { "you".to_string() } else { n };
                    format!(" — {n} folded")
                })
                .unwrap_or_default();
            format!("{name} {verb} {}{folded}.", chips(won))
        }
    } else {
        "No winner recorded.".to_string()
    };
    Some(HandOutcome { hero_net, text })
}

/// A finished group hand in one sentence: each seat that came out ahead,
/// with its gain and, at a showdown, the hand it showed; a split names how
/// many shared; a hand won without a showdown says everyone else folded.
fn multiway_text(
    hand: &Hand,
    result: &nostr_bbs_poker::engine::HandResult,
    who: &impl Fn(usize) -> (String, &'static str),
    shown: &impl Fn(usize) -> String,
) -> String {
    let mut gainers: Vec<(usize, u64)> = result
        .winners
        .iter()
        .map(|w| w.seat as usize)
        .filter_map(|i| {
            let net = hand.seats.get(i).map(net_of)?;
            (net > 0).then_some((i, net.unsigned_abs()))
        })
        .collect();
    gainers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    gainers.dedup_by_key(|g| g.0);
    if gainers.is_empty() {
        return "Everyone got their chips back.".to_string();
    }
    if !result.showdown {
        let (i, won) = gainers[0];
        let (name, verb) = who(i);
        return format!("{name} {verb} {} — everyone else folded.", chips(won));
    }
    let parts: Vec<String> = gainers
        .iter()
        .map(|&(i, won)| {
            let (name, verb) = who(i);
            let with = shown(i);
            if with.is_empty() {
                format!("{name} {verb} {}", chips(won))
            } else {
                format!("{name} {verb} {} with {with}", chips(won))
            }
        })
        .collect();
    let split = result
        .pots
        .first()
        .filter(|p| p.winners.len() > 1)
        .map(|p| format!("Split pot ({} ways): ", p.winners.len()))
        .unwrap_or_default();
    format!("{split}{}.", parts.join("; "))
}

/// `1 chip`, `4 chips`.
pub fn chips(n: u64) -> String {
    if n == 1 {
        "1 chip".to_string()
    } else {
        format!("{n} chips")
    }
}

/// A log entry in words, e.g. "First Mate Wren raises to 4" or, for the
/// `hero` seat, "You call 1"; `None` for bookkeeping entries the table does
/// not narrate.
pub fn describe(entry: &LogEntry, names: &[String], hero: u32) -> Option<String> {
    let you = entry.seat == Some(hero);
    let name = if you {
        "You".to_string()
    } else {
        entry
            .seat
            .and_then(|s| names.get(s as usize))
            .cloned()
            .unwrap_or_default()
    };
    let verb = |second: &str, third: &str| {
        if you {
            second.to_string()
        } else {
            third.to_string()
        }
    };
    let amount = entry.amount.unwrap_or_default();
    let to = entry.to.unwrap_or_default();
    Some(match entry.ev.as_str() {
        "sb" => format!(
            "{name} {} the small blind ({amount})",
            verb("post", "posts")
        ),
        "bb" => format!("{name} {} the big blind ({amount})", verb("post", "posts")),
        "fold" => format!("{name} {}", verb("fold", "folds")),
        "check" => format!("{name} {}", verb("check", "checks")),
        "call" => format!("{name} {} {amount}", verb("call", "calls")),
        "bet" => format!("{name} {} {to}", verb("bet", "bets")),
        "raise" => format!("{name} {} to {to}", verb("raise", "raises")),
        "street" => format!("— {} —", entry.street.clone().unwrap_or_default()),
        "runout" => "— board run out —".to_string(),
        "refund" => format!(
            "{} uncalled returned to {}",
            chips(amount),
            if you { "you" } else { name.as_str() }
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stores::preferences::Preferences;
    use nostr_bbs_poker::engine::Winner;

    const HAND_NEW: &str = include_str!("testdata/hand_new.json");
    const HAND_SHOWDOWN: &str = include_str!("testdata/hand_showdown.json");
    const HAND_FOLD: &str = include_str!("testdata/hand_fold.json");
    const LEGAL_NEW: &str = include_str!("testdata/legal_new.json");
    const LEGAL_DONE: &str = include_str!("testdata/legal_done.json");
    const VIEW_NEW: &str = include_str!("testdata/view_new.json");
    const VIEW_SHOWDOWN: &str = include_str!("testdata/view_showdown.json");
    const ROSTER: &str = include_str!("testdata/roster.json");
    const ERROR: &str = include_str!("testdata/error.json");

    fn eval_names(hand: &Hand) -> impl Fn(&[u8]) -> String + '_ {
        // Natively there is no JS evaluator; name by the engine's own evals.
        move |cards: &[u8]| {
            hand.seats
                .iter()
                .position(|s| s.hole.as_deref().is_some_and(|h| cards.starts_with(h)))
                .and_then(|i| hand.result.as_ref()?.evals.as_ref()?.get(&i.to_string()))
                .map(|e| e.name.clone())
                .unwrap_or_default()
        }
    }

    #[test]
    fn preference_defaults_off_and_round_trips() {
        assert!(!Preferences::default().poker_table);
        // A store saved before the field existed still loads, with it off.
        let mut old = serde_json::to_value(Preferences::default()).unwrap();
        old.as_object_mut().unwrap().remove("poker_table");
        let loaded: Preferences = serde_json::from_value(old).unwrap();
        assert!(!loaded.poker_table);
        let on = Preferences {
            poker_table: true,
            ..Preferences::default()
        };
        let back: Preferences = serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert!(back.poker_table);
    }

    #[test]
    fn coach_preference_defaults_on_even_for_an_old_store() {
        assert!(Preferences::default().poker_coach);
        let mut old = serde_json::to_value(Preferences::default()).unwrap();
        old.as_object_mut().unwrap().remove("poker_coach");
        let loaded: Preferences = serde_json::from_value(old).unwrap();
        assert!(loaded.poker_coach);
        let off = Preferences {
            poker_coach: false,
            ..Preferences::default()
        };
        let back: Preferences =
            serde_json::from_str(&serde_json::to_string(&off).unwrap()).unwrap();
        assert!(!back.poker_coach);
    }

    #[test]
    fn coach_is_read_from_the_projection_and_absent_hides_it() {
        // what nostr-bbs-config projects with `[poker] coach_pubkey` set
        let jarvis = "2de44d5622eef79519ac078f6e227a85aecbaefd561e4e50c5f51dfadbf916e9";
        let c = PokerConfig::from_json(&format!(
            r#"{{"stakes_bb":[2,10,20,100,200],"buyin_bb":100,"assets":["sats","dream"],"bot_profile":"tag","citizen_pubkey":null,"citizens":{{}},"coach_pubkey":"{jarvis}"}}"#
        ));
        assert_eq!(c.coach().as_deref(), Some(jarvis));
        // without the key (every deployment before the coach) there is none
        let none = PokerConfig::from_json(
            r#"{"stakes_bb":[2],"buyin_bb":100,"assets":["sats"],"bot_profile":"tag","citizen_pubkey":null,"citizens":{}}"#,
        );
        assert_eq!(none.coach(), None);
        assert_eq!(PokerConfig::default().coach(), None);
        // a malformed key hides it too; case and whitespace are forgiven
        assert_eq!(
            PokerConfig::from_json(r#"{"coach_pubkey":"nope"}"#).coach(),
            None
        );
        let loose = PokerConfig::from_json(&format!(
            r#"{{"coach_pubkey":" {} "}}"#,
            jarvis.to_ascii_uppercase()
        ));
        assert_eq!(loose.coach().as_deref(), Some(jarvis));
    }

    #[test]
    fn gate_needs_all_three() {
        assert!(table_enabled(true, true, true));
        for (o, w, u) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            assert!(!table_enabled(o, w, u));
        }
    }

    #[test]
    fn flag_matches_the_wallet_matcher() {
        for on in ["on", "true", "1", " on "] {
            assert!(flag_on(Some(on)), "{on}");
        }
        for off in ["off", "false", "0", "", "yes", "ON"] {
            assert!(!flag_on(Some(off)), "{off}");
        }
        assert!(!flag_on(None));
    }

    #[test]
    fn config_defaults_stakes_and_the_house_seat() {
        let c = PokerConfig::from_json(
            r#"{"stakes_bb":[2,10,20,100,200],"buyin_bb":100,"assets":["sats","dream"],"bot_profile":"tag","citizen_pubkey":null}"#,
        );
        assert_eq!(c, PokerConfig::default());
        assert_eq!(c.citizen_for(chain::CHAIN_ID, None), None);
        let s = c.stakes();
        assert_eq!(s.len(), 5);
        assert_eq!(
            s[0],
            Stake {
                bb: 2,
                sb: 1,
                buyin: 200
            }
        );
        assert_eq!(
            s[4],
            Stake {
                bb: 200,
                sb: 100,
                buyin: 20_000
            }
        );

        let odd = PokerConfig::from_json(
            r#"{"stakes_bb":[1,0,10,10,40],"buyin_bb":0,"bot_profile":"lag"}"#,
        );
        assert_eq!(odd.bot_profile, "lag");
        let s = odd.stakes();
        assert_eq!(s.iter().map(|s| s.bb).collect::<Vec<_>>(), vec![10, 40]);
        assert_eq!(s[0].buyin, 1_000);

        assert_eq!(PokerConfig::from_json("not json"), PokerConfig::default());
        assert_eq!(
            PokerConfig::from_json(r#"{"stakes_bb":[]}"#).stakes().len(),
            DEFAULT_STAKES_BB.len()
        );
        let housed =
            PokerConfig::from_json(&format!(r#"{{"citizen_pubkey":" {} "}}"#, "AB".repeat(32)));
        assert_eq!(
            housed.citizen_for(chain::CHAIN_ID, None).as_deref(),
            Some("ab".repeat(32).as_str())
        );
        // the scalar is sidestr:dreamlab's house seat, never another chain's
        assert_eq!(housed.citizen_for(chain::TXBT4_CHAIN_ID, None), None);
        // nor the testnet5 chain, which has no house seat
        assert_eq!(housed.citizen_for(chain::TBTC5_CHAIN_ID, None), None);
        assert_eq!(
            PokerConfig::from_json(r#"{"citizen_pubkey":"nope"}"#)
                .citizen_for(chain::CHAIN_ID, None),
            None
        );
    }

    /// The `POKER_CONFIG` the config crate projects: `citizens` first, the
    /// chain's `SIDESTR_CHAINS` entry next, the scalar last (dreamlab only).
    #[test]
    fn each_chain_has_its_own_house_seat() {
        let (a, b, c) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
        let cfg = PokerConfig::from_json(&format!(
            r#"{{"citizen_pubkey":"{a}","citizens":{{"sidestr:dreamlab":"{a}","sidestr:dreamlab-txbt4":"{b}"}}}}"#
        ));
        assert_eq!(cfg.citizen_for(chain::CHAIN_ID, Some(&c)), Some(a.clone()));
        assert_eq!(
            cfg.citizen_for(chain::TXBT4_CHAIN_ID, Some(&c)),
            Some(b.clone())
        );
        let bare = PokerConfig::default();
        assert_eq!(
            bare.citizen_for(chain::TXBT4_CHAIN_ID, Some(&c)),
            Some(c.clone())
        );
        assert_eq!(bare.citizen_for(chain::TXBT4_CHAIN_ID, Some("nope")), None);
        // a malformed map entry falls through to the next source
        let bad = PokerConfig::from_json(&format!(
            r#"{{"citizen_pubkey":"{a}","citizens":{{"sidestr:dreamlab":"nope"}}}}"#
        ));
        assert_eq!(bad.citizen_for(chain::CHAIN_ID, None), Some(a));
    }

    /// One table per chain with an asset and a house seat, in the wallet's
    /// order; the BLAKES7 chain has none until its asset is named.
    #[test]
    fn asset_tables_need_an_asset_and_a_house_seat() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let profiles = |json: &str| -> &'static [ChainProfile] {
            let (list, _) = profile::resolve(Some(json), profile::Legacy::default());
            Box::leak(list.into_boxed_slice())
        };
        let cfg = PokerConfig::from_json(&format!(
            r#"{{"citizens":{{"sidestr:dreamlab":"{a}","sidestr:dreamlab-txbt4":"{b}"}}}}"#
        ));
        let unissued = profiles(r#"[{"id":"sidestr:dreamlab"},{"id":"sidestr:dreamlab-txbt4"}]"#);
        let t = asset_tables_of(&cfg, unissued);
        assert_eq!(t.len(), 1);
        assert_eq!(
            (t[0].profile.id, t[0].citizen.as_str()),
            (chain::CHAIN_ID, a.as_str())
        );
        assert_eq!(t[0].title(), "DREAM table");
        let issued = profiles(&format!(
            r#"[{{"id":"sidestr:dreamlab-txbt4","asset_id":"{}"}},{{"id":"sidestr:dreamlab"}}]"#,
            "07".repeat(32)
        ));
        let t = asset_tables_of(&cfg, issued);
        assert_eq!(
            t.iter()
                .map(|t| (t.profile.id, t.title()))
                .collect::<Vec<_>>(),
            [
                (chain::TXBT4_CHAIN_ID, "BLAKES7 table".to_string()),
                (chain::CHAIN_ID, "DREAM table".to_string())
            ]
        );
        assert_eq!(t[0].citizen, b);
        // no house seat named: no table
        assert!(asset_tables_of(&PokerConfig::default(), issued).is_empty());
    }

    #[test]
    fn new_hand_fixture_deserialises() {
        let h = HandState::from_json(HAND_NEW.trim().to_string()).unwrap();
        let hand = &h.hand;
        assert!(hand.in_play());
        assert_eq!((hand.n, hand.button, hand.sb, hand.bb), (2, 0, 1, 2));
        assert_eq!(hand.seed_hex, "a".repeat(64));
        assert_eq!(hand.to_act, 0);
        assert_eq!((hand.sb_seat, hand.bb_seat), (0, 1));
        assert!(hand.board.is_empty());
        assert_eq!(hand.seats[0].hole.as_deref(), Some(&[8u8, 26][..]));
        assert_eq!(hand.seats[1].street_commit, 2);
        assert_eq!(hand.seats[0].stack, 199);
        assert!(hand.result.is_none());
        assert_eq!(hand.log.len(), 3);
        assert_eq!(h.raw, HAND_NEW.trim());
        // the typed hand serialises back to the engine's shape
        let back: serde_json::Value = serde_json::from_str(&raw_of(hand).unwrap().raw).unwrap();
        let orig: serde_json::Value = serde_json::from_str(HAND_NEW).unwrap();
        assert_eq!(back, orig);
    }

    #[test]
    fn showdown_fixture_deserialises_and_summarises() {
        let h = HandState::from_json(HAND_SHOWDOWN.trim().to_string()).unwrap();
        let hand = &h.hand;
        assert!(!hand.in_play());
        assert_eq!(hand.to_act, -1);
        assert_eq!(hand.board.len(), 5);
        let r = hand.result.as_ref().unwrap();
        assert!(r.showdown);
        assert_eq!(r.winners, vec![Winner { seat: 1, amount: 4 }]);
        assert_eq!(r.evals.as_ref().unwrap()["0"].name, "a pair of aces");
        assert_eq!(r.pots[0].contenders, vec![0, 1]);

        let o = summarise(hand, 0, eval_names(hand)).unwrap();
        assert_eq!(o.hero_net, -2);
        assert_eq!(
            o.text,
            "First Mate Wren wins 2 chips with a pair of aces against a pair of aces."
        );
        assert!(summarise(
            &HandState::from_json(HAND_NEW.into()).unwrap().hand,
            0,
            |_| String::new()
        )
        .is_none());
        let named =
            summarise_named(hand, 0, &["You".into(), "Alice".into()], eval_names(hand)).unwrap();
        assert!(named.text.starts_with("Alice wins"));
    }

    #[test]
    fn fold_fixture_summarises() {
        let hand = HandState::from_json(HAND_FOLD.trim().to_string())
            .unwrap()
            .hand;
        let o = summarise(&hand, 0, |_| String::new()).unwrap();
        assert_eq!(o.hero_net, -1);
        assert_eq!(o.text, "First Mate Wren wins 1 chip — you folded.");
        assert!(hand.result.as_ref().unwrap().evals.is_none());
    }

    #[test]
    fn legal_and_view_fixtures_and_the_action_bar() {
        let l: Legal = decode(LEGAL_NEW).unwrap();
        assert_eq!(l.seat, 0);
        assert!(l.allows("call") && l.allows("raise") && !l.allows("check"));
        assert_eq!(action_for(&l, Choice::Passive).unwrap().action, "call");
        assert_eq!(choice_label(&l, Choice::Passive).as_deref(), Some("CALL 1"));
        assert_eq!(
            choice_label(&l, Choice::Aggressive).as_deref(),
            Some("RAISE TO 4")
        );
        assert_eq!(choice_label(&l, Choice::Fold).as_deref(), Some("FOLD"));
        let done: Option<Legal> = decode(LEGAL_DONE).unwrap();
        assert!(done.is_none());

        let v: SeatView = decode(VIEW_NEW).unwrap();
        assert_eq!(v.seat, 0);
        assert!(v.seats[1].hole.is_none());
        assert!(v.hole.is_some());
        // the view implies the same envelope the engine gave
        let implied = legal_of_view(&v).unwrap();
        assert_eq!(implied.actions, l.actions);
        assert_eq!(implied.call_amount, l.call_amount);
        assert_eq!(implied.min_raise_to, l.min_raise_to);
        let sv: SeatView = decode(VIEW_SHOWDOWN).unwrap();
        assert!(sv.seats[1].hole.is_some());
        assert!(legal_of_view(&sv).is_none());

        let roster: Vec<RosterEntry> = serde_json::from_str(ROSTER).unwrap();
        assert_eq!(pick_bot(&roster, "maniac").name, "Ensign Puffin");
        assert_eq!(pick_bot(&roster, "nope").profile, "tag");
        assert_eq!(pick_bot(&[], "tag").name, "House");
        assert_eq!(decode::<Legal>(ERROR).unwrap_err(), "not seat 1's turn");
    }

    #[test]
    fn helpers() {
        assert_eq!(card_parts("T♥"), ("10".into(), "♥".into(), true));
        assert_eq!(card_parts("A♠"), ("A".into(), "♠".into(), false));
        assert_eq!(bb_count(199, 2), "99.5 BB");
        assert_eq!(bb_count(200, 2), "100 BB");
        assert_eq!(bb_count(5, 0), "");
        assert_eq!(signed(4), "+4");
        assert_eq!(signed(-2), "\u{2212}2");
        assert_eq!(signed(0), "0");
        assert_eq!(chips(1), "1 chip");
        let names = vec!["You".to_string(), "Wren".to_string()];
        let e = |ev: &str, seat: u32, amount: Option<u64>, to: Option<u64>| LogEntry {
            ev: ev.into(),
            seat: Some(seat),
            amount,
            to,
            ..LogEntry::default()
        };
        assert_eq!(
            describe(&e("raise", 1, None, Some(4)), &names, 0).as_deref(),
            Some("Wren raises to 4")
        );
        assert_eq!(
            describe(&e("call", 0, Some(1), None), &names, 0).as_deref(),
            Some("You call 1")
        );
        assert_eq!(describe(&e("deal", 0, None, None), &names, 0), None);
        assert_eq!(seed_commit(&"ab".repeat(32)).len(), 64);
        assert_ne!(bot_seed("s", 1), bot_seed("s", 2));
    }

    // -- group tables (ADR-2041) ------------------------------------------

    use nostr_bbs_poker::engine as rs;

    fn group_cfg(stacks: &[u64], button: u32) -> HandConfig {
        HandConfig {
            seats: stacks
                .iter()
                .enumerate()
                .map(|(i, &stack)| SeatConfig {
                    name: if i == 0 {
                        "You".into()
                    } else {
                        format!("Bot {i}")
                    },
                    stack,
                })
                .collect(),
            button,
            sb: 1,
            bb: 2,
            ante: 0,
            seed_hex: "5e".repeat(32),
            limit: false,
        }
    }

    #[test]
    fn group_seats_only_when_opted_in_and_clamped() {
        assert_eq!(PokerConfig::default().group_seats(), None);
        let parse = |j: &str| PokerConfig::from_json(j).group_seats();
        // a projection from before the key existed parses, with no group table
        assert_eq!(parse(r#"{"stakes_bb":[2],"buyin_bb":100}"#), None);
        assert_eq!(parse(r#"{"group":{"practice":false,"max_seats":6}}"#), None);
        assert_eq!(parse(r#"{"group":{"practice":true}}"#), Some(6));
        assert_eq!(
            parse(r#"{"group":{"practice":true,"max_seats":9}}"#),
            Some(9)
        );
        assert_eq!(
            parse(r#"{"group":{"practice":true,"max_seats":2}}"#),
            Some(3)
        );
        assert_eq!(
            parse(r#"{"group":{"practice":true,"max_seats":40}}"#),
            Some(9)
        );
    }

    #[test]
    fn group_bots_start_at_the_profile_and_name_repeats_apart() {
        let roster: Vec<RosterEntry> = serde_json::from_str(ROSTER).unwrap();
        assert!(roster.len() >= 2);
        let bots = group_bots(&roster, &roster[1].profile, 8);
        assert_eq!(bots.len(), 8);
        assert_eq!(bots[0].name, roster[1].name);
        assert_eq!(bots[0].profile, roster[1].profile);
        let mut names: Vec<&str> = bots.iter().map(|b| b.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 8, "every seat reads differently: {bots:?}");
        assert!(bots.iter().any(|b| b.name.ends_with(" II")));
        // with no roster at all the seats are still named apart
        let fallback = group_bots(&[], "tag", 3);
        assert_eq!(fallback.len(), 3);
        assert_ne!(fallback[0].name, fallback[1].name);
    }

    #[test]
    fn next_button_moves_round_and_skips_empty_seats() {
        assert_eq!(next_button(0, &[5, 5, 5]), 1);
        assert_eq!(next_button(2, &[5, 5, 5]), 0);
        assert_eq!(next_button(0, &[5, 0, 5]), 2);
        assert_eq!(next_button(1, &[0, 5, 0, 5]), 3);
        assert_eq!(next_button(3, &[0, 5, 0, 5]), 1);
        assert_eq!(next_button(0, &[]), 0);
    }

    #[test]
    fn positions_follow_the_engine_heads_up_and_group() {
        // heads-up: the engine makes the button the small blind
        let h = rs::new_hand(&group_cfg(&[200, 200], 1)).unwrap();
        let v = rs::seat_view(&h, 0);
        assert_eq!(h.sb_seat, 1);
        assert_eq!(position_of(&v, 1), Some("SB"));
        assert_eq!(position_of(&v, 0), Some("BB"));
        // six seats, button on 4: the engine's blinds are 5 and 0
        let h = rs::new_hand(&group_cfg(&[200; 6], 4)).unwrap();
        let v = rs::seat_view(&h, 0);
        assert_eq!((h.sb_seat, h.bb_seat), (5, 0));
        assert_eq!(position_of(&v, 4), Some("BTN"));
        assert_eq!(position_of(&v, h.sb_seat), Some("SB"));
        assert_eq!(position_of(&v, h.bb_seat), Some("BB"));
        assert_eq!(position_of(&v, 2), None);
        // an empty seat after the button is passed over, as the engine does
        let h = rs::new_hand(&group_cfg(&[200, 200, 0, 200, 200], 1)).unwrap();
        let v = rs::seat_view(&h, 0);
        assert_eq!(position_of(&v, h.sb_seat), Some("SB"));
        assert_eq!(position_of(&v, h.bb_seat), Some("BB"));
        assert_eq!(h.sb_seat, 3);
    }

    #[test]
    fn no_limit_sizes_stay_inside_the_legal_range() {
        // six seats, deep: first to act preflop faces the big blind
        let h = rs::new_hand(&group_cfg(&[200; 6], 0)).unwrap();
        let l = rs::legal(&h).unwrap();
        assert!(l.allows("raise"));
        assert_eq!((l.current_bet, l.call_amount, l.min_raise_to), (2, 2, 4));
        let pot = rs::seat_view(&h, l.seat).pot;
        assert_eq!(pot, 3);
        let presets = raise_presets(&l, pot);
        let totals: Vec<u64> = presets.iter().map(|p| p.1).collect();
        // min 4; half pot 2 + 5/2 = 4 (a repeat, dropped); pot 2 + 5 = 7; all in 200
        assert_eq!(totals, vec![4, 7, 200]);
        assert!(totals
            .iter()
            .all(|&t| (l.min_raise_to..=l.max_raise_to).contains(&t)));
        // a size below the minimum is raised to it, above the stack is all in
        assert_eq!(raise_action(&l, 1).unwrap().amount, Some(4));
        assert_eq!(
            raise_action(&l, 10_000).unwrap().amount,
            Some(l.max_raise_to)
        );
        assert_eq!(raise_label(&l, 7).as_deref(), Some("RAISE TO 7"));
        assert_eq!(raise_label(&l, 10_000).as_deref(), Some("ALL IN 200"));
        // every sized action the bar can send is one the engine accepts
        for (_, to) in presets {
            rs::act(&h, &raise_action(&l, to).unwrap()).expect("the engine accepts the size");
        }
        // with no bet or raise open there are no sizes
        let mut closed = l.clone();
        closed.actions = vec!["fold".into(), "call".into()];
        assert!(raise_presets(&closed, pot).is_empty());
        assert!(raise_action(&closed, 7).is_none());
    }

    #[test]
    fn a_group_hand_is_told_from_the_heros_side() {
        // everyone but the big blind folds: a fold win, no showdown
        let mut h = rs::new_hand(&group_cfg(&[200; 4], 0)).unwrap();
        while h.in_play() {
            let l = rs::legal(&h).unwrap();
            h = rs::act(
                &h,
                &Action {
                    seat: l.seat,
                    action: "fold".into(),
                    amount: None,
                },
            )
            .unwrap();
        }
        let o = summarise(&h, 0, |_: &[u8]| String::new()).unwrap();
        assert!(o.text.contains("everyone else folded"), "{}", o.text);
        assert!(
            o.text.starts_with(&h.seats[h.bb_seat as usize].name),
            "{}",
            o.text
        );

        // every seat checks or calls down: a showdown between four
        let mut h = rs::new_hand(&group_cfg(&[200; 4], 0)).unwrap();
        while h.in_play() {
            let l = rs::legal(&h).unwrap();
            let a = if l.allows("check") { "check" } else { "call" };
            h = rs::act(
                &h,
                &Action {
                    seat: l.seat,
                    action: a.into(),
                    amount: None,
                },
            )
            .unwrap();
        }
        let names = |cards: &[u8]| -> String {
            if cards.is_empty() {
                String::new()
            } else {
                "a hand".into()
            }
        };
        let o = summarise(&h, 0, names).unwrap();
        let r = h.result.as_ref().unwrap();
        assert!(r.showdown);
        let hero_net = h.seats[0].stack as i64 - 200;
        assert_eq!(o.hero_net, hero_net);
        assert!(o.text.contains("with a hand"), "{}", o.text);
        if r.pots[0].winners.len() > 1 {
            assert!(o.text.starts_with("Split pot ("), "{}", o.text);
        }
        // heads-up hands keep the sentence they always had
        let mut hu = rs::new_hand(&group_cfg(&[200, 200], 0)).unwrap();
        hu = rs::act(
            &hu,
            &Action {
                seat: 0,
                action: "fold".into(),
                amount: None,
            },
        )
        .unwrap();
        let o = summarise(&hu, 0, |_: &[u8]| String::new()).unwrap();
        assert_eq!(o.text, "Bot 1 wins 1 chip — you folded.");
    }
}
