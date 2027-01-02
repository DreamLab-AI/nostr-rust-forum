//! The chain half of the member wallet, pure and natively testable: the
//! compiled-in chain locks, the replay of a mirror's block file into a
//! snapshot, and what the UI reads from a snapshot (balances, a member's
//! activity, the asset tipped on each post).
//!
//! **The locks (ADR-2015, ADR-2021, ADR-2054).** The wallet knows exactly
//! three chains, each a sealed document compiled in ([`PINS`]):
//!
//! - [`DREAMLAB`], `sidestr:dreamlab` beside Bitcoin testnet4
//!   (`parent: tbtc4`), where DREAM was first issued, at [`DREAM_ASSET_ID`]
//!   (supply 1,000,000). DREAM has since been issued again on
//!   [`DREAM_TBTC5`]; this lock is kept so that a deployment can go back to
//!   the old chain by config alone;
//! - [`DREAMLAB_TXBT4`], `sidestr:dreamlab-txbt4` beside BLAKE2b testnet4
//!   (`parent: txbt4`), whose blocks carry Knots' v2 header and whose asset
//!   (BLAKES7) has no compiled-in id: the deployment names it once issued;
//! - [`DREAM_TBTC5`], `sidestr:dream` beside Bitcoin testnet5
//!   (`parent: tbtc5`), where DREAM is issued at [`TBTC5_DREAM_ASSET_ID`]
//!   (supply 1,000,000,000). It has no operator faucet ([`Pin::faucet`]),
//!   and the public explorer does not show it ([`Pin::explorer`]).
//!
//! Runtime config can switch the wallet on, choose which of the three chains
//! it offers, and point each at another mirror, other relays or another asset
//! id ([`super::profile`]); it cannot point it at a fourth chain, and a
//! document that differs from its pin in id, parent or genesis is refused
//! ([`check_document`]). A mirror is never trusted: every block it serves is
//! validated against the pinned document under the header family its parent
//! hands down ([`sidestr_core::mirror`]), so a bad mirror can be stale or
//! empty but cannot invent a balance.

use std::collections::HashMap;

use bitcoin::{OutPoint, Script, ScriptBuf, Txid};
use sidestr_core::assets::{AssetView, Issued};
use sidestr_core::block::{HeaderFamily, SidestrBlock};
use sidestr_core::document::ChainDocument;
use sidestr_core::mirror::{records, RECORD_HEADER};
use sidestr_core::records::records_of;
use sidestr_core::rules::Utxo;
use sidestr_core::{Family, State, StateOf, Stock};
use sidestr_header::Blake2bV2;
use sidestr_wallet::coins::Coin;

/// The sealed chain document of `sidestr:dreamlab`, byte for byte as the
/// mirror serves it (`chain.json`).
pub const CHAIN_JSON: &str = include_str!("sidestr-dreamlab.chain.json");
/// The chain id.
pub const CHAIN_ID: &str = "sidestr:dreamlab";
/// The parent: Bitcoin testnet4. The wallet refuses any other.
pub const PARENT: &str = "tbtc4";
/// The genesis the document seals.
pub const GENESIS_HASH: &str = "4db37517728bd509c0cb96ee5a2e3e2a77f9e965a092e9f67948b413d453dbc0";
/// DREAM: `issue:DREAM:0` at block 372, supply 1,000,000, by the DreamLab
/// treasury key.
pub const DREAM_ASSET_ID: &str = "608005d32a927de46e92f01b7948feac3469411cc0fbcfb1336e4eff49b978a9";
/// The ticker shown.
pub const DREAM: &str = "DREAM";
/// The default mirror: GitHub Pages, open CORS (SPEC 11).
pub const DEFAULT_MIRROR: &str =
    "https://raw.githubusercontent.com/DreamLab-AI/sidestr-dreamlab/main";

/// The sealed chain document of `sidestr:dreamlab-txbt4`, byte for byte as
/// its producer serves it (`chain.json`).
pub const TXBT4_CHAIN_JSON: &str = include_str!("sidestr-dreamlab-txbt4.chain.json");
/// The second chain's id.
pub const TXBT4_CHAIN_ID: &str = "sidestr:dreamlab-txbt4";
/// Its parent: BLAKE2b testnet4. The wallet refuses any other.
pub const TXBT4_PARENT: &str = "txbt4";
/// The genesis its document seals.
pub const TXBT4_GENESIS_HASH: &str =
    "1009aa2984d5c699fe61ef1e5905afe472a49d67551542045726828c8b82d108";
/// Its default mirror: its own GitHub Pages repository.
pub const TXBT4_DEFAULT_MIRROR: &str =
    "https://raw.githubusercontent.com/DreamLab-AI/sidestr-dreamlab-txbt4/main";

/// The sealed chain document of `sidestr:dream`, byte for byte as its mirror
/// serves it (`chain.json`).
pub const TBTC5_CHAIN_JSON: &str = include_str!("sidestr-dream.chain.json");
/// The third chain's id. Not [`CHAIN_ID`], which stays `sidestr:dreamlab`.
pub const TBTC5_CHAIN_ID: &str = "sidestr:dream";
/// Its parent: Bitcoin testnet5 (BIP 95). The wallet refuses any other.
pub const TBTC5_PARENT: &str = "tbtc5";
/// The genesis its document seals.
pub const TBTC5_GENESIS_HASH: &str =
    "1efd9f4299f2ac10f40f489c669fec00a35d68903ae58309f53d14cff8bc4328";
/// DREAM on `sidestr:dream`: issued at block 304, supply 1,000,000,000, no
/// decimals. Not [`DREAM_ASSET_ID`], the issue on `sidestr:dreamlab`.
pub const TBTC5_DREAM_ASSET_ID: &str =
    "8580a27d0e0cd962f36cd0a86c2393ff4765596c6ba959eccb047960337aa97c";
/// Its default mirror: its own GitHub repository.
pub const TBTC5_DEFAULT_MIRROR: &str =
    "https://raw.githubusercontent.com/DreamLab-AI/sidestr-dream/main";

/// The relays the producers and the faucets follow (siding's five defaults).
pub const DEFAULT_RELAYS: [&str; 5] = [
    "wss://nos.lol",
    "wss://relay.damus.io",
    "wss://relay.primal.net",
    "wss://nostr.mom",
    "wss://nostr.oxtr.dev",
];
/// The memo a tip carries beside its tally: `tip:nostr:<event id>`.
pub const TIP_PREFIX: &str = "tip:nostr:";

/// The built-in mark drawn beside a chain's asset figures, when the
/// deployment names no icon image for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// A four-point spark (DREAM).
    Spark,
    /// A faceted hexagon (BLAKES7).
    Facet,
}

/// One compiled-in chain lock: the sealed document and what the wallet shows
/// for it before any runtime config.
#[derive(Debug, PartialEq, Eq)]
pub struct Pin {
    /// The chain id.
    pub id: &'static str,
    /// The parent alias the document must name.
    pub parent: &'static str,
    /// The parent in words.
    pub parent_name: &'static str,
    /// The genesis the document must seal.
    pub genesis_hash: &'static str,
    /// The address prefix the document sets (checked by the tests).
    pub address_prefix: &'static str,
    /// The sealed document.
    pub json: &'static str,
    /// The default name of the chain's asset, for headings.
    pub label: &'static str,
    /// The default ticker.
    pub ticker: &'static str,
    /// The asset's compiled-in id, when it was issued before this build.
    pub asset_id: Option<&'static str>,
    /// The default mirror.
    pub mirror: &'static str,
    /// The asset's built-in mark.
    pub mark: Mark,
    /// Whether an operator faucet answers starter-pack requests (kind 23501)
    /// for this chain. Where it is `false` the wallet offers no faucet and
    /// publishes no request ([`faucet_refusal`]).
    pub faucet: bool,
    /// Whether the public explorer at `sidestr.com/explorer` can show this
    /// chain. It knows a fixed table of parents; for a chain beside a parent
    /// that is not in it the explorer loads the mirror and then reports an
    /// unknown parent, so the wallet links to it only where this is `true`.
    pub explorer: bool,
}

/// `sidestr:dreamlab`, DREAM.
pub const DREAMLAB: Pin = Pin {
    id: CHAIN_ID,
    parent: PARENT,
    parent_name: "testnet4",
    genesis_hash: GENESIS_HASH,
    address_prefix: "drm",
    json: CHAIN_JSON,
    label: DREAM,
    ticker: DREAM,
    asset_id: Some(DREAM_ASSET_ID),
    mirror: DEFAULT_MIRROR,
    mark: Mark::Spark,
    faucet: true,
    explorer: true,
};

/// `sidestr:dreamlab-txbt4`, BLAKES7 (id named at runtime once issued).
pub const DREAMLAB_TXBT4: Pin = Pin {
    id: TXBT4_CHAIN_ID,
    parent: TXBT4_PARENT,
    parent_name: "BLAKE2b testnet4",
    genesis_hash: TXBT4_GENESIS_HASH,
    address_prefix: "drt",
    json: TXBT4_CHAIN_JSON,
    label: "BLAKES7",
    ticker: "BLAKES7",
    asset_id: None,
    mirror: TXBT4_DEFAULT_MIRROR,
    mark: Mark::Facet,
    faucet: true,
    explorer: true,
};

/// `sidestr:dream`, DREAM as issued beside testnet5. No faucet answers for
/// this chain, it has no poker house seat, and the public explorer cannot
/// show it yet.
pub const DREAM_TBTC5: Pin = Pin {
    id: TBTC5_CHAIN_ID,
    parent: TBTC5_PARENT,
    parent_name: "testnet5",
    genesis_hash: TBTC5_GENESIS_HASH,
    address_prefix: "dream",
    json: TBTC5_CHAIN_JSON,
    label: DREAM,
    ticker: DREAM,
    asset_id: Some(TBTC5_DREAM_ASSET_ID),
    mirror: TBTC5_DEFAULT_MIRROR,
    mark: Mark::Spark,
    faucet: false,
    // the explorer's parent table has no testnet5: set this once it does
    explorer: false,
};

/// Every chain the wallet will touch. New chains are appended, so a chain
/// keeps its place.
pub const PINS: [&Pin; 3] = [&DREAMLAB, &DREAMLAB_TXBT4, &DREAM_TBTC5];

/// The pin of a chain id, if it is one of [`PINS`].
pub fn pin(id: &str) -> Option<&'static Pin> {
    PINS.into_iter().find(|p| p.id == id)
}

/// Whether `s` is 64 hex digits (a txid, a pubkey, an event id).
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A chain document, accepted only if it is exactly the chain `pin` locks:
/// same id, same parent, same genesis.
pub fn check_document(pin: &Pin, json: &str) -> Result<ChainDocument, String> {
    let doc = ChainDocument::from_json(json).map_err(|e| format!("chain document: {e}"))?;
    if doc.id != pin.id || doc.parent != pin.parent {
        return Err(format!(
            "the chain is {} beside {}, not {} beside {}",
            doc.id, doc.parent, pin.id, pin.parent
        ));
    }
    if doc.genesis_hash.as_deref() != Some(pin.genesis_hash) {
        return Err(format!("{}'s genesis is not the locked one", pin.id));
    }
    Ok(doc)
}

impl Pin {
    /// The pinned document, checked against the lock.
    pub fn document(&self) -> Result<ChainDocument, String> {
        check_document(self, self.json)
    }
}

/// Why a faucet request must not be published for `pin`'s chain, in words a
/// member can read; `None` when the chain has a faucet.
pub fn faucet_refusal(pin: &Pin, ticker: &str) -> Option<String> {
    (!pin.faucet).then(|| {
        format!(
            "{} has no faucet. A member who holds {ticker} can send you some.",
            pin.id
        )
    })
}

/// The script a Nostr key's coins pay: `OP_1 <x-only key>`. The same on
/// every sidestr chain, so one key is one wallet on all of them.
pub fn script_of(pubkey_hex: &str) -> Option<ScriptBuf> {
    let pk = pubkey_hex.trim().to_ascii_lowercase();
    if !is_hex64(&pk) {
        return None;
    }
    ScriptBuf::from_hex(&format!("5120{pk}")).ok()
}

/// A script from its hex.
pub fn script_of_hex(hex_script: &str) -> Option<ScriptBuf> {
    ScriptBuf::from_hex(hex_script).ok()
}

/// The Nostr key a `5120<key>` script pays, if it is one.
pub fn pubkey_of_script(script: &Script) -> Option<String> {
    let b = script.as_bytes();
    (b.len() == 34 && b[0] == 0x51 && b[1] == 0x20).then(|| hex::encode(&b[2..]))
}

/// The validated chain state, under whichever header family the chain's
/// parent hands down: stock headers beside testnet4 and testnet5, Knots'
/// 164-byte v2 headers beside BLAKE2b testnet4.
pub enum ChainState {
    /// A chain beside a stock parent.
    Stock(State),
    /// A chain beside a BLAKE2b parent.
    Blake2b(StateOf<Blake2bV2>),
}

impl ChainState {
    /// The document the chain was validated against.
    pub fn document(&self) -> &ChainDocument {
        match self {
            Self::Stock(s) => s.document(),
            Self::Blake2b(s) => s.document(),
        }
    }

    /// The tip height.
    pub fn height(&self) -> u32 {
        match self {
            Self::Stock(s) => s.height(),
            Self::Blake2b(s) => s.height(),
        }
    }

    /// The tip block's time.
    pub fn tip_time(&self) -> u32 {
        match self {
            Self::Stock(s) => s.tip().time,
            Self::Blake2b(s) => s.tip().time,
        }
    }

    /// The unspent outputs.
    pub fn utxo(&self) -> &Utxo {
        match self {
            Self::Stock(s) => s.utxo(),
            Self::Blake2b(s) => s.utxo(),
        }
    }

    /// The coins a script holds at the tip.
    pub fn coins(&self, script: &Script) -> Vec<Coin> {
        match self {
            Self::Stock(s) => sidestr_wallet::coins::from_state(s, script),
            Self::Blake2b(s) => sidestr_wallet::coins::from_state(s, script),
        }
    }
}

/// One side of a transaction as a wallet reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg {
    /// The script, hex.
    pub script: String,
    /// Sats.
    pub sats: u64,
    /// Units of the chain's asset carried (DREAM on `sidestr:dreamlab`).
    pub asset: u64,
}

/// A transaction summarised for activity lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSummary {
    /// Its id, hex.
    pub txid: String,
    /// The block it is in.
    pub height: u32,
    /// The block's time, unix seconds.
    pub time: u32,
    /// What it spent (the coinbase has none).
    pub ins: Vec<Leg>,
    /// What it paid (records left out).
    pub outs: Vec<Leg>,
    /// The post a tip names, when it carries `tip:nostr:<event id>`.
    pub tip_event: Option<String>,
    /// The poker hand it settles, when it carries `hand:<root>`.
    pub hand_root: Option<String>,
    /// The payer a group settlement names (`from:<pubkey>`, forum ADR-2042),
    /// if it carries one.
    pub hand_from: Option<String>,
    /// Set when the assets rule reads it as broken: an asset it touched is gone.
    pub broken: Option<String>,
    /// A block's coinbase: a peg-in claim or the producer's fees.
    pub coinbase: bool,
}

/// What one script was tipped on one post.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TipTotal {
    /// Units of the chain's asset tipped.
    pub asset: u64,
    /// How many tips.
    pub count: u32,
}

/// The chain as one replay of the mirror left it.
pub struct Snapshot {
    /// The validated chain.
    pub state: ChainState,
    /// What each unspent output carries, under the SPEC 12 assets rule.
    pub assets: AssetView,
    /// The asset this wallet reads, when the chain has one configured.
    pub asset: Option<Txid>,
    /// Every transaction, oldest first.
    pub txs: Vec<TxSummary>,
    /// What each script was tipped, by post ([`Snapshot::tips_on`]).
    tips: Tips,
}

/// Tips by post (event id) and the script paid, both lower-case hex.
type Tips = HashMap<(String, String), TipTotal>;

impl Snapshot {
    /// What the author of a post was tipped for it. A tip is a transfer to the
    /// author's own script (ADR-2015, decision 5), so what a transaction that
    /// names the post pays to anybody else is not counted.
    pub fn tips_on(&self, event_id: &str, author_pubkey: &str) -> TipTotal {
        script_of(author_pubkey)
            .and_then(|s| {
                self.tips
                    .get(&(event_id.to_ascii_lowercase(), s.to_hex_string()))
            })
            .copied()
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("chain", &self.state.document().id)
            .field("height", &self.height())
            .field("txs", &self.txs.len())
            .finish_non_exhaustive()
    }
}

/// Units of `asset` an output's carry holds.
fn units(carry: Option<&sidestr_core::assets::Carry>, asset: Option<&Txid>) -> u64 {
    match (carry, asset) {
        (Some(c), Some(a)) => c.get(a).copied().unwrap_or(0),
        _ => 0,
    }
}

/// Replay a mirror's `blocks.dat` against `pin`'s sealed document, reading
/// `asset` (if any) under the assets rule. `now` is the clock for the
/// future-time rule.
///
/// Every block is validated in this one call, which takes seconds on a chain
/// of a few megabytes. On a browser's main thread step a [`Replay`] instead.
pub fn replay(
    pin: &Pin,
    asset: Option<Txid>,
    dat: &[u8],
    now: Option<u32>,
) -> Result<Snapshot, String> {
    let mut replay = Replay::new(pin, asset, dat.to_vec(), now)?;
    while replay.step()? {}
    replay.finish()
}

/// A replay taken one block at a time, so a caller on a browser's main thread
/// can hand the thread back between blocks. The rules are those of
/// [`replay`]: every block is validated, and nothing can be read from a
/// replay until its last block has passed ([`Replay::finish`]).
pub struct Replay(ReplayFamily);

enum ReplayFamily {
    Stock(ReplayOf<Stock>),
    Blake2b(ReplayOf<Blake2bV2>),
}

impl Replay {
    /// Start replaying `dat`, a mirror's whole `blocks.dat`. No block is
    /// validated yet; a file cut short or not starting at the genesis is
    /// refused here.
    pub fn new(
        pin: &Pin,
        asset: Option<Txid>,
        dat: Vec<u8>,
        now: Option<u32>,
    ) -> Result<Self, String> {
        let doc = pin.document()?;
        let family = doc.family().map_err(|e| format!("chain document: {e}"))?;
        Ok(Self(match family {
            Family::Stock => ReplayFamily::Stock(ReplayOf::new(doc, asset, dat, now)?),
            Family::Blake2b => ReplayFamily::Blake2b(ReplayOf::new(doc, asset, dat, now)?),
        }))
    }

    /// Validate and apply the next block: whether any are left after it. An
    /// error ends the replay, and every later call repeats it.
    pub fn step(&mut self) -> Result<bool, String> {
        match &mut self.0 {
            ReplayFamily::Stock(r) => r.step(),
            ReplayFamily::Blake2b(r) => r.step(),
        }
    }

    /// The snapshot, once every block has been applied; an error before.
    pub fn finish(self) -> Result<Snapshot, String> {
        match self.0 {
            ReplayFamily::Stock(r) => r.finish(ChainState::Stock),
            ReplayFamily::Blake2b(r) => r.finish(ChainState::Blake2b),
        }
    }
}

/// [`Replay`] under one header family.
struct ReplayOf<F: HeaderFamily> {
    family: F,
    doc: ChainDocument,
    asset: Option<Txid>,
    now: Option<u32>,
    dat: Vec<u8>,
    /// Each record's height and where its block lies in `dat`.
    blocks: Vec<(u32, std::ops::Range<usize>)>,
    /// The next record to apply.
    next: usize,
    /// Why the replay stopped, once a block was refused.
    refused: Option<String>,
    /// The state after the last block applied; `None` before the genesis.
    state: Option<StateOf<F>>,
    assets: AssetView,
    txs: Vec<TxSummary>,
    tips: Tips,
}

fn invalid(e: impl std::fmt::Display) -> String {
    format!("the mirror's blocks do not validate: {e}")
}

impl<F: HeaderFamily> ReplayOf<F> {
    fn new(
        doc: ChainDocument,
        asset: Option<Txid>,
        dat: Vec<u8>,
        now: Option<u32>,
    ) -> Result<Self, String> {
        let mut at = 0;
        let blocks: Vec<_> = records(&dat)
            .map_err(invalid)?
            .iter()
            .map(|r| {
                let start = at + RECORD_HEADER;
                at = start + r.bytes.len();
                (r.height, start..at)
            })
            .collect();
        match blocks.first() {
            None => return Err(invalid("the block file is empty: no genesis")),
            Some((0, _)) => {}
            Some((h, _)) => {
                return Err(invalid(format!(
                    "the block file starts at height {h}, not the genesis"
                )))
            }
        }
        Ok(Self {
            family: F::default(),
            doc,
            asset,
            now,
            dat,
            blocks,
            next: 0,
            refused: None,
            state: None,
            assets: AssetView::new(),
            txs: Vec::new(),
            tips: HashMap::new(),
        })
    }

    fn step(&mut self) -> Result<bool, String> {
        if let Some(e) = &self.refused {
            return Err(e.clone());
        }
        let Some((height, range)) = self.blocks.get(self.next).cloned() else {
            return Ok(false);
        };
        if let Err(e) = self.apply(height, range) {
            self.refused = Some(e.clone());
            return Err(e);
        }
        self.next += 1;
        Ok(self.next < self.blocks.len())
    }

    fn apply(&mut self, height: u32, range: std::ops::Range<usize>) -> Result<(), String> {
        let block = F::Block::decode(&self.dat[range]).map_err(invalid)?;
        // the block is read against the state before it, then applied
        self.read(height, &block);
        match &mut self.state {
            None => {
                let genesis = StateOf::from_genesis(self.doc.clone(), &block, None);
                self.state = Some(genesis.map_err(invalid)?);
            }
            Some(state) => {
                state
                    .apply(height, &block, None, self.now)
                    .map_err(invalid)?;
            }
        }
        Ok(())
    }

    fn finish(self, wrap: impl FnOnce(StateOf<F>) -> ChainState) -> Result<Snapshot, String> {
        if let Some(e) = self.refused {
            return Err(e);
        }
        match self.state {
            Some(state) if self.next == self.blocks.len() => Ok(Snapshot {
                state: wrap(state),
                assets: self.assets,
                asset: self.asset,
                txs: self.txs,
                tips: self.tips,
            }),
            _ => Err("the chain has not been replayed to its tip".into()),
        }
    }

    /// Read what `block` does into the summaries, before it is applied.
    fn read(&mut self, height: u32, block: &F::Block) {
        let asset = self.asset.as_ref();
        let before = &self.state;
        let time = self.family.time(block.header());
        let txdata = block.txdata();
        // inputs are read before the block is applied (afterwards they are
        // gone); one that spends an output of an earlier transaction in the
        // same block is resolved from that transaction once the block is read
        let mut spent: Vec<Vec<Option<Leg>>> = txdata
            .iter()
            .map(|tx| {
                tx.input
                    .iter()
                    .map(|i| {
                        let c = before.as_ref()?.utxo().get(&i.previous_output)?;
                        Some(Leg {
                            script: c.output.script_pubkey.to_hex_string(),
                            sats: c.output.value.to_sat(),
                            asset: units(self.assets.carried(&i.previous_output), asset),
                        })
                    })
                    .collect()
            })
            .collect();
        let outcomes = self.assets.apply_transactions(txdata, height);
        let ids: Vec<Txid> = txdata.iter().map(|t| t.compute_txid()).collect();
        for (ti, tx) in txdata.iter().enumerate() {
            for (ii, inp) in tx.input.iter().enumerate() {
                if spent[ti][ii].is_some() {
                    continue;
                }
                let op = inp.previous_output;
                let Some(src) = ids[..ti].iter().position(|t| *t == op.txid) else {
                    continue;
                };
                let Some(o) = txdata[src].output.get(op.vout as usize) else {
                    continue;
                };
                let carried = units(
                    outcomes
                        .iter()
                        .find(|oc| oc.txid == op.txid)
                        .and_then(|oc| oc.carried_out.get(&op.vout)),
                    asset,
                );
                spent[ti][ii] = Some(Leg {
                    script: o.script_pubkey.to_hex_string(),
                    sats: o.value.to_sat(),
                    asset: carried,
                });
            }
        }
        let spent: Vec<Vec<Leg>> = spent
            .into_iter()
            .map(|v| v.into_iter().flatten().collect())
            .collect();
        for (i, tx) in txdata.iter().enumerate() {
            let txid = ids[i];
            let coinbase = i == 0 && tx.is_coinbase();
            let outcome = outcomes.iter().find(|o| o.txid == txid);
            let broken = outcome.and_then(|o| o.error.clone());
            let outs: Vec<Leg> = tx
                .output
                .iter()
                .enumerate()
                .filter(|(_, o)| !o.script_pubkey.is_op_return())
                .map(|(v, o)| Leg {
                    script: o.script_pubkey.to_hex_string(),
                    sats: o.value.to_sat(),
                    asset: units(
                        outcome.and_then(|oc| oc.carried_out.get(&(v as u32))),
                        asset,
                    ),
                })
                .collect();
            let records = records_of(tx);
            let tip_event = records.iter().find_map(|(_, t)| {
                t.strip_prefix(TIP_PREFIX)
                    .filter(|id| is_hex64(id))
                    .map(str::to_ascii_lowercase)
            });
            let hand_root = records
                .iter()
                .find_map(|(_, t)| nostr_bbs_poker::rules::parse_hand_memo(t).map(str::to_string));
            let hand_from = records
                .iter()
                .find_map(|(_, t)| nostr_bbs_poker::group::parse_from_memo(t).map(str::to_string));
            // a tip counts what output 0 carries of the asset, when the rule
            // held, for the script that output pays
            if let (Some(ev), None, Some(paid)) = (&tip_event, &broken, outs.first()) {
                if paid.asset > 0 {
                    let key = (ev.clone(), paid.script.clone());
                    let t = self.tips.entry(key).or_default();
                    t.asset += paid.asset;
                    t.count += 1;
                }
            }
            self.txs.push(TxSummary {
                txid: txid.to_string(),
                height,
                time,
                ins: spent[i].clone(),
                outs,
                tip_event,
                hand_root,
                hand_from,
                broken,
                coinbase,
            });
        }
    }
}

/// A member's balances.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Balances {
    /// Units of the chain's asset held.
    pub asset: u64,
    /// Sats on coins that carry nothing: what pays fees.
    pub plain: u64,
    /// Sats riding on asset carriers (any asset: none of them pay fees).
    pub carrier_sats: u64,
}

impl Snapshot {
    /// The tip height.
    pub fn height(&self) -> u32 {
        self.state.height()
    }

    /// The tip block's time.
    pub fn tip_time(&self) -> u32 {
        self.state.tip_time()
    }

    /// Coins a script holds, less any `held` (spent by a transaction not yet
    /// mined).
    pub fn coins(&self, script: &Script, held: &[OutPoint]) -> Vec<Coin> {
        self.state
            .coins(script)
            .into_iter()
            .filter(|c| !held.contains(&c.outpoint))
            .collect()
    }

    /// What a script holds.
    pub fn balances(&self, script: &Script, held: &[OutPoint]) -> Balances {
        let mut b = Balances::default();
        for c in self.coins(script, held) {
            match self.assets.carried(&c.outpoint) {
                None => b.plain += c.value,
                Some(m) => {
                    b.asset += units(Some(m), self.asset.as_ref());
                    b.carrier_sats += c.value;
                }
            }
        }
        b
    }

    /// The issue of the asset this wallet reads, once the chain shows it.
    pub fn issued(&self) -> Option<&Issued> {
        self.asset.and_then(|a| self.assets.issued().get(&a))
    }

    /// Transactions touching a script, newest first.
    pub fn history(&self, script_hex: &str) -> Vec<&TxSummary> {
        self.txs
            .iter()
            .rev()
            .filter(|t| {
                t.ins.iter().any(|l| l.script == script_hex)
                    || t.outs.iter().any(|l| l.script == script_hex)
            })
            .collect()
    }

    /// Whether a transaction is in the chain.
    pub fn contains(&self, txid: &str) -> bool {
        self.txs.iter().any(|t| t.txid == txid)
    }

    /// Whether an outpoint is still unspent.
    pub fn unspent(&self, op: &OutPoint) -> bool {
        self.state.utxo().contains_key(op)
    }
}

/// How one transaction reads from one member's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Movement {
    /// The asset in (positive) or out (negative), net of change.
    pub asset: i64,
    /// Sats in or out, net of change and including the fee when sending.
    pub sats: i64,
    /// The other side: the first script paid that is not mine (sending) or
    /// the first script spent that is not mine (receiving).
    pub counterparty: Option<String>,
}

impl TxSummary {
    /// The net effect on `me` (a script hex).
    pub fn movement(&self, me: &str) -> Movement {
        let sum = |legs: &[Leg], f: fn(&Leg) -> u64| -> i64 {
            legs.iter().filter(|l| l.script == me).map(f).sum::<u64>() as i64
        };
        let asset = sum(&self.outs, |l| l.asset) - sum(&self.ins, |l| l.asset);
        let sats = sum(&self.outs, |l| l.sats) - sum(&self.ins, |l| l.sats);
        let sending = self.ins.iter().any(|l| l.script == me);
        let counterparty = if sending {
            self.outs
                .iter()
                .find(|l| l.script != me)
                .map(|l| l.script.clone())
        } else {
            self.ins
                .iter()
                .find(|l| l.script != me)
                .map(|l| l.script.clone())
        };
        Movement {
            asset,
            sats,
            counterparty,
        }
    }
}

/// Where a payment on `pin`'s chain goes, from what a member typed or picked:
/// an npub, a `did:nostr:`, 64-hex key, or an address. An address pays its
/// script whatever its prefix (sidestr-wallet's rule, `resolve_to`); a key's
/// script is the same on every chain, so another chain's address of a member
/// (`drm1…` on `sidestr:dreamlab-txbt4`) pays that member here. Secret-shaped
/// text is refused before anything else, without being echoed.
pub fn destination_script(pin: &Pin, text: &str) -> Result<ScriptBuf, String> {
    let t = sidestr_agent::refuse_secret(text.trim()).map_err(|e| e.to_string())?;
    let dest = sidestr_agent::destination(t).map_err(|e| e.to_string())?;
    sidestr_wallet::spend::resolve_to(&dest, pin.address_prefix)
        .map(|r| r.script)
        .map_err(|e| e.to_string())
}

/// A Nostr key's address on `pin`'s chain (`drm1…`, `drt1…`, `dream1…`).
pub fn address_of(pin: &Pin, pubkey_hex: &str) -> Option<String> {
    let pk = sidestr_agent::parse_pubkey(pubkey_hex).ok()?;
    sidestr_agent::identity(&pk, pin.address_prefix).map(|i| i.address)
}

/// Why a provision could not be built.
#[derive(Debug)]
pub enum ProvisionError {
    /// The wallet refused (not enough, dust, …).
    Wallet(sidestr_wallet::Error),
    /// Nothing to give, or a record that would not encode.
    Plain(String),
}

/// A starter pack in one transaction: `units` of the snapshot's asset on a
/// carrier to `to` (with the change on a carrier back), then `sats` to `to`
/// as plain coins for their fees. Asset carriers are the required inputs;
/// plain coins pay the sats and the fee. Checked against the assets view
/// before it is returned. `ticker` names the asset in errors.
pub fn build_provision(
    snap: &Snapshot,
    coins: &[Coin],
    signer: &dyn sidestr_wallet::SpendSigner,
    to: &ScriptBuf,
    units: u64,
    sats: u64,
    ticker: &str,
) -> Result<sidestr_wallet::spend::Spend, ProvisionError> {
    use sidestr_wallet::asset::{sort_coins, CARRIER};
    use sidestr_wallet::compose::{build_outputs, OutputsRequest};
    let me = signer.script();
    let id = match (snap.asset, units) {
        (Some(id), _) => Some(id),
        (None, 0) => None,
        (None, _) => {
            return Err(ProvisionError::Plain(format!(
                "This chain has no {ticker} yet; give sats only."
            )))
        }
    };
    let sorted = sort_coins(coins, &snap.assets, id.as_ref());
    let mut required = Vec::new();
    let mut have = 0u64;
    if units > 0 {
        let mut carriers = sorted.carriers.clone();
        carriers.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        for (c, n) in carriers {
            if have >= units {
                break;
            }
            have += n;
            required.push(c);
        }
        if have < units {
            return Err(ProvisionError::Plain(format!(
                "Not enough {ticker}: you hold {have}, the pack gives {units}."
            )));
        }
    }
    let mut outputs = Vec::new();
    let mut records = Vec::new();
    if units > 0 {
        outputs.push((to.clone(), CARRIER));
        let mut assigns = vec![(0u32, units)];
        if have > units {
            outputs.push((me.clone(), CARRIER));
            assigns.push((1, have - units));
        }
        records.push(
            sidestr_core::records::tally_text(id.as_ref(), &assigns)
                .map_err(|e| ProvisionError::Plain(e.to_string()))?,
        );
    }
    if sats > 0 {
        outputs.push((to.clone(), sats));
    }
    if outputs.is_empty() {
        return Err(ProvisionError::Plain(format!(
            "Choose some {ticker} or sats to give."
        )));
    }
    let spend = build_outputs(
        &OutputsRequest {
            chain: snap.state.document(),
            coins: &sorted.plain,
            required: &required,
            tip_height: snap.height(),
            outputs: &outputs,
            records: &records,
            fee: None,
        },
        signer,
        &sidestr_wallet::Permissive,
    )
    .map_err(ProvisionError::Wallet)?;
    let mut carried_in = Default::default();
    snap.assets
        .check(&spend.tx, &mut carried_in)
        .map_err(|e| ProvisionError::Plain(format!("the pack would break the assets rule: {e}")))?;
    Ok(spend)
}

/// The outputs `tx` spends, in input order, read from the member's own
/// coins (every coin pays `me`): the prevouts a browser signer's answer is
/// verified against. A spend of a coin not in `coins` is refused, since
/// the page did not build it.
pub fn prevouts_for(
    tx: &bitcoin::Transaction,
    coins: &[Coin],
    me: &ScriptBuf,
) -> Result<Vec<bitcoin::TxOut>, String> {
    tx.input
        .iter()
        .map(|i| {
            coins
                .iter()
                .find(|c| c.outpoint == i.previous_output)
                .map(|c| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(c.value),
                    script_pubkey: me.clone(),
                })
                .ok_or_else(|| {
                    format!(
                        "the transfer spends {}, which is not one of your coins",
                        i.previous_output
                    )
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "11ed64225dd5e2c5e18f61ad43d5ad9272d08739d3a20dd25886197b0738663c";

    fn dream() -> Txid {
        DREAM_ASSET_ID.parse().unwrap()
    }

    fn dream5() -> Txid {
        TBTC5_DREAM_ASSET_ID.parse().unwrap()
    }

    fn dreamlab_snap() -> Snapshot {
        replay(
            &DREAMLAB,
            Some(dream()),
            include_bytes!("testdata/blocks.dat"),
            None,
        )
        .unwrap()
    }

    #[test]
    fn a_stepped_replay_yields_between_blocks_and_nothing_before_the_tip() {
        let dat = include_bytes!("testdata/blocks.dat");
        let whole = dreamlab_snap();
        let start = || Replay::new(&DREAMLAB, Some(dream()), dat.to_vec(), None).unwrap();

        let mut r = start();
        let mut steps = 1;
        while r.step().unwrap() {
            steps += 1;
        }
        assert_eq!(steps, whole.height() + 1, "one block a step");
        assert!(!r.step().unwrap(), "past the tip there is nothing to do");
        let stepped = r.finish().unwrap();
        assert_eq!(stepped.height(), whole.height());
        assert_eq!(stepped.tip_time(), whole.tip_time());
        assert_eq!(stepped.txs.len(), whole.txs.len());

        assert!(start().finish().is_err(), "no block applied");
        let mut part = start();
        assert!(part.step().unwrap());
        assert!(part.finish().is_err(), "half a chain is not a snapshot");
    }

    #[test]
    fn a_stepped_replay_stops_for_good_at_a_refused_block() {
        // the last block altered: its seal no longer holds
        let mut dat = include_bytes!("testdata/blocks.dat").to_vec();
        *dat.last_mut().unwrap() ^= 1;
        let mut r = Replay::new(&DREAMLAB, Some(dream()), dat, None).unwrap();
        let refused = loop {
            match r.step() {
                Ok(true) => {}
                Ok(false) => panic!("an altered block was accepted"),
                Err(e) => break e,
            }
        };
        assert_eq!(r.step(), Err(refused.clone()));
        assert_eq!(r.finish().err(), Some(refused));
    }

    #[test]
    fn each_lock_holds_its_pinned_document() {
        for pin in PINS {
            let doc = pin.document().unwrap();
            assert_eq!(doc.id, pin.id);
            assert_eq!(doc.parent, pin.parent);
            assert_eq!(doc.genesis_hash.as_deref(), Some(pin.genesis_hash));
            assert_eq!(doc.address_prefix, pin.address_prefix);
            assert_eq!(super::pin(pin.id), Some(pin));
        }
        assert_eq!(
            DREAMLAB.document().unwrap().family().unwrap(),
            Family::Stock
        );
        assert_eq!(
            DREAMLAB_TXBT4.document().unwrap().family().unwrap(),
            Family::Blake2b
        );
        assert_eq!(
            DREAM_TBTC5.document().unwrap().family().unwrap(),
            Family::Stock
        );
        assert_eq!(dream().to_string(), DREAM_ASSET_ID);
        assert_eq!(DREAMLAB.asset_id, Some(DREAM_ASSET_ID));
        assert_eq!(DREAMLAB_TXBT4.asset_id, None, "BLAKES7 is named at runtime");
        assert_eq!(dream5().to_string(), TBTC5_DREAM_ASSET_ID);
        assert_eq!(DREAM_TBTC5.asset_id, Some(TBTC5_DREAM_ASSET_ID));
        assert_ne!(TBTC5_DREAM_ASSET_ID, DREAM_ASSET_ID);
        assert_eq!(super::pin("sidestr:other"), None);
    }

    /// The three locks in the order they were added: a chain keeps its
    /// place, and the names that meant `sidestr:dreamlab` still do.
    #[test]
    fn the_locks_are_three_and_the_first_two_kept_their_places() {
        assert_eq!(
            PINS.map(|p| p.id),
            [
                "sidestr:dreamlab",
                "sidestr:dreamlab-txbt4",
                "sidestr:dream"
            ]
        );
        assert_eq!(PINS[0], &DREAMLAB);
        assert_eq!(PINS[1], &DREAMLAB_TXBT4);
        assert_eq!(PINS[2], &DREAM_TBTC5);
        assert_eq!(CHAIN_ID, "sidestr:dreamlab");
        assert_eq!((DREAMLAB.id, DREAMLAB.parent), (CHAIN_ID, "tbtc4"));
        assert_eq!(super::pin("sidestr:dream"), Some(&DREAM_TBTC5));
        assert_eq!(
            (DREAM_TBTC5.parent, DREAM_TBTC5.parent_name),
            ("tbtc5", "testnet5")
        );
        assert_eq!(
            (DREAM_TBTC5.label, DREAM_TBTC5.ticker, DREAM_TBTC5.mark),
            ("DREAM", "DREAM", Mark::Spark)
        );
        assert_eq!(DREAM_TBTC5.mirror, TBTC5_DEFAULT_MIRROR);
    }

    /// The two older chains have an operator faucet; `sidestr:dream` has
    /// none, and a request for it is refused in words before it is built.
    #[test]
    fn only_the_two_older_chains_have_a_faucet() {
        assert_eq!(PINS.map(|p| p.faucet), [true, true, false]);
        // nor can the public explorer show the testnet5 chain
        assert_eq!(PINS.map(|p| p.explorer), [true, true, false]);
        assert_eq!(faucet_refusal(&DREAMLAB, "DREAM"), None);
        assert_eq!(faucet_refusal(&DREAMLAB_TXBT4, "BLAKES7"), None);
        assert_eq!(
            faucet_refusal(&DREAM_TBTC5, "DREAM").as_deref(),
            Some("sidestr:dream has no faucet. A member who holds DREAM can send you some.")
        );
    }

    /// The `sidestr:dream` document passes for its own lock only, and with
    /// its genesis or parent changed it passes for none.
    #[test]
    fn a_dream_document_that_is_not_the_pinned_one_is_refused() {
        assert_eq!(
            check_document(&DREAM_TBTC5, TBTC5_CHAIN_JSON).unwrap().id,
            TBTC5_CHAIN_ID
        );
        for other in [&DREAMLAB, &DREAMLAB_TXBT4] {
            assert!(check_document(other, TBTC5_CHAIN_JSON).is_err());
            assert!(check_document(&DREAM_TBTC5, other.json).is_err());
        }
        let wrong_genesis = TBTC5_CHAIN_JSON.replace(TBTC5_GENESIS_HASH, &"00".repeat(32));
        assert_ne!(wrong_genesis, TBTC5_CHAIN_JSON);
        let e = check_document(&DREAM_TBTC5, &wrong_genesis).unwrap_err();
        assert!(e.contains("genesis"), "{e}");
        // the parent alias, wherever the document writes it
        let wrong_parent = TBTC5_CHAIN_JSON.replace("tbtc5", "tbtc4");
        assert_ne!(wrong_parent, TBTC5_CHAIN_JSON);
        assert!(check_document(&DREAM_TBTC5, &wrong_parent).is_err());
    }

    /// The txbt4 document with any one locked field changed is refused.
    #[test]
    fn a_txbt4_document_that_is_not_the_pinned_one_is_refused() {
        let wrong_genesis = TXBT4_CHAIN_JSON.replace(TXBT4_GENESIS_HASH, &"00".repeat(32));
        assert_ne!(wrong_genesis, TXBT4_CHAIN_JSON);
        let e = check_document(&DREAMLAB_TXBT4, &wrong_genesis).unwrap_err();
        assert!(e.contains("genesis"), "{e}");
        let wrong_parent = TXBT4_CHAIN_JSON.replace(r#""parent":"txbt4""#, r#""parent":"tbtc4""#);
        assert_ne!(wrong_parent, TXBT4_CHAIN_JSON);
        assert!(check_document(&DREAMLAB_TXBT4, &wrong_parent).is_err());
        let wrong_id = TXBT4_CHAIN_JSON.replace(
            r#""id":"sidestr:dreamlab-txbt4""#,
            r#""id":"sidestr:dreamlab-txbt5""#,
        );
        assert_ne!(wrong_id, TXBT4_CHAIN_JSON);
        assert!(check_document(&DREAMLAB_TXBT4, &wrong_id).is_err());
        // and neither pinned document passes for the other chain
        assert!(check_document(&DREAMLAB_TXBT4, CHAIN_JSON).is_err());
        assert!(check_document(&DREAMLAB, TXBT4_CHAIN_JSON).is_err());
    }

    #[test]
    fn scripts_and_keys_round_trip() {
        let s = script_of(PK).unwrap();
        assert_eq!(pubkey_of_script(&s).as_deref(), Some(PK));
        assert!(script_of("nope").is_none());
        assert!(address_of(&DREAMLAB, PK).unwrap().starts_with("drm1p"));
        assert!(address_of(&DREAM_TBTC5, PK).unwrap().starts_with("dream1p"));
        assert_eq!(
            destination_script(&DREAMLAB, &format!("did:nostr:{PK}")).unwrap(),
            s
        );
        assert_eq!(
            destination_script(&DREAMLAB, &address_of(&DREAMLAB, PK).unwrap()).unwrap(),
            s
        );
    }

    /// One key, one script, an address per chain: each chain writes its own
    /// prefix, and any of the addresses pays the same script on any chain.
    #[test]
    fn one_key_has_an_address_on_each_chain_and_one_script() {
        let s = script_of(PK).unwrap();
        let drm = address_of(&DREAMLAB, PK).unwrap();
        let drt = address_of(&DREAMLAB_TXBT4, PK).unwrap();
        let dream = address_of(&DREAM_TBTC5, PK).unwrap();
        assert!(drt.starts_with("drt1p"), "{drt}");
        assert!(dream.starts_with("dream1p"), "{dream}");
        assert_ne!(drm, drt);
        assert_ne!(drm, dream);
        assert_ne!(drt, dream);
        for pin in PINS {
            assert_eq!(destination_script(pin, &drm).unwrap(), s);
            assert_eq!(destination_script(pin, &drt).unwrap(), s);
            assert_eq!(destination_script(pin, &dream).unwrap(), s);
        }
        let npub = sidestr_agent::npub(&sidestr_agent::parse_pubkey(PK).unwrap());
        assert_eq!(destination_script(&DREAMLAB_TXBT4, &npub).unwrap(), s);
    }

    #[test]
    fn a_secret_is_never_a_destination() {
        for pin in PINS {
            let e = destination_script(
                pin,
                "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5",
            )
            .unwrap_err();
            assert!(!e.contains("vl029"), "the secret is echoed: {e}");
        }
    }

    #[test]
    fn an_empty_or_foreign_block_file_is_refused() {
        for pin in PINS {
            assert!(replay(pin, None, &[], None).is_err());
            assert!(replay(pin, None, &[0u8; 12], None).is_err());
        }
    }

    /// The live chain as the producer served it after DREAM was issued
    /// (block 372) and the treasury funded: the whole replay, the lock, the
    /// supply where it was minted.
    #[test]
    fn the_live_chain_replays_with_dream_at_the_treasury() {
        let snap = dreamlab_snap();
        assert!(matches!(snap.state, ChainState::Stock(_)));
        assert!(snap.height() >= 372);
        let issued = snap.issued().unwrap();
        assert_eq!(
            (issued.ticker.as_str(), issued.supply, issued.height),
            ("DREAM", 1_000_000, 372)
        );
        let treasury =
            script_of("f6b84686a2323a233e99c60ed79a59d3ec45289fec58a4c359997e551b0326b0").unwrap();
        let b = snap.balances(&treasury, &[]);
        assert!(b.asset > 0 && b.asset <= 1_000_000);
        let hist = snap.history(&treasury.to_hex_string());
        let issue = hist.iter().find(|t| t.txid == DREAM_ASSET_ID).unwrap();
        assert_eq!(issue.movement(&treasury.to_hex_string()).asset, 1_000_000);
        assert!(snap.txs.iter().all(|t| t.broken.is_none()));
        // with no asset named the same chain reads sats only
        let bare = replay(&DREAMLAB, None, include_bytes!("testdata/blocks.dat"), None).unwrap();
        let b = bare.balances(&treasury, &[]);
        assert_eq!(b.asset, 0);
        assert!(b.carrier_sats > 0, "the carriers are still counted apart");
        assert!(bare.issued().is_none() && bare.tips.is_empty());
    }

    /// `sidestr:dreamlab-txbt4` as its producer served it on 2026-10-03, to
    /// block 26: every 164-byte v2 header and block signature validated
    /// under the BLAKE2b family.
    #[test]
    fn the_txbt4_chain_replays_under_the_blake2b_family() {
        let dat = include_bytes!("testdata/txbt4-blocks.dat");
        let snap = replay(&DREAMLAB_TXBT4, None, dat, None).unwrap();
        assert!(matches!(snap.state, ChainState::Blake2b(_)));
        assert!(snap.height() >= 26, "{}", snap.height());
        assert!(snap.txs.iter().filter(|t| t.coinbase).count() >= 27);
        assert!(snap.txs.iter().all(|t| t.broken.is_none()));
        assert_eq!(snap.state.document().id, TXBT4_CHAIN_ID);
        assert_eq!(
            snap.balances(&script_of(PK).unwrap(), &[]),
            Balances::default()
        );
        // each chain's blocks fail the other's lock
        assert!(replay(&DREAMLAB, Some(dream()), dat, None).is_err());
        assert!(replay(
            &DREAMLAB_TXBT4,
            None,
            include_bytes!("testdata/blocks.dat"),
            None
        )
        .is_err());
    }

    /// `sidestr:dream` as its producer served it, to about block 320: stock
    /// headers beside testnet5, DREAM issued at block 304 and the whole
    /// supply moved off the issuing key at block 306.
    #[test]
    fn the_dream_chain_replays_with_the_whole_supply_at_one_key() {
        const ISSUER: &str = "74df2c935a11337e3043da21638fec5e4c41d28e7a1de97a4a9dc4afa0b58b67";
        const HOLDER: &str = "bfcf20d472f0fb143b23cb5be3fa0a040d42176b71f73ca272f6912b1d62a452";
        let dat = include_bytes!("testdata/dream-blocks.dat");
        let snap = replay(&DREAM_TBTC5, Some(dream5()), dat, None).unwrap();
        assert!(matches!(snap.state, ChainState::Stock(_)));
        assert_eq!(snap.state.document().id, TBTC5_CHAIN_ID);
        assert!(snap.height() >= 306, "{}", snap.height());
        let issued = snap.issued().unwrap();
        assert_eq!(
            (issued.ticker.as_str(), issued.supply, issued.height),
            ("DREAM", 1_000_000_000, 304)
        );
        assert!(snap.txs.iter().all(|t| t.broken.is_none()));
        let issuer = script_of(ISSUER).unwrap();
        let holder = script_of(HOLDER).unwrap();
        assert_eq!(snap.balances(&holder, &[]).asset, 1_000_000_000);
        assert_eq!(snap.balances(&issuer, &[]).asset, 0);
        // the issue paid the issuing key, and the move two blocks later
        // took all of it to the holder
        let issue = snap
            .txs
            .iter()
            .find(|t| t.txid == TBTC5_DREAM_ASSET_ID)
            .unwrap();
        assert_eq!(issue.height, 304);
        assert_eq!(issue.movement(&issuer.to_hex_string()).asset, 1_000_000_000);
        let moved = snap
            .history(&holder.to_hex_string())
            .into_iter()
            .find(|t| t.movement(&holder.to_hex_string()).asset == 1_000_000_000)
            .unwrap();
        assert_eq!(moved.height, 306);
        assert_eq!(
            moved.movement(&issuer.to_hex_string()).asset,
            -1_000_000_000
        );
        // the old chain's asset id names nothing here
        let old = replay(&DREAM_TBTC5, Some(dream()), dat, None).unwrap();
        assert!(old.issued().is_none());
        assert_eq!(old.balances(&holder, &[]).asset, 0);
        // these blocks fail the other locks, and theirs fail this one
        assert!(replay(&DREAMLAB, Some(dream()), dat, None).is_err());
        assert!(replay(&DREAMLAB_TXBT4, None, dat, None).is_err());
        assert!(replay(
            &DREAM_TBTC5,
            Some(dream5()),
            include_bytes!("testdata/blocks.dat"),
            None
        )
        .is_err());
        assert!(replay(
            &DREAM_TBTC5,
            Some(dream5()),
            include_bytes!("testdata/txbt4-blocks.dat"),
            None
        )
        .is_err());
    }

    #[test]
    fn a_pack_of_an_asset_the_chain_lacks_is_refused() {
        let snap = replay(
            &DREAMLAB_TXBT4,
            None,
            include_bytes!("testdata/txbt4-blocks.dat"),
            None,
        )
        .unwrap();
        let k = sidestr_agent::AgentKey::from_secret_bytes(&[0x42; 32]).unwrap();
        let e = build_provision(
            &snap,
            &[],
            &k.spend_signer(),
            &script_of(PK).unwrap(),
            10,
            0,
            "BLAKES7",
        )
        .unwrap_err();
        assert!(matches!(e, ProvisionError::Plain(m) if m.contains("no BLAKES7")));
    }

    mod browser_signer {
        use super::super::*;
        use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
        use bitcoin::hashes::Hash;
        use bitcoin::secp256k1::{Keypair, Message, SecretKey};
        use bitcoin::{Transaction, Witness};
        use sidestr_core::block::secp;
        use sidestr_core::sighash::{key_path_sighash, SighashRules};
        use sidestr_wallet::asset::{build_transfer, sort_coins, TransferRequest};
        use sidestr_wallet::external::{accept_signed, unsigned_hex, ExternalSigner};
        use sidestr_wallet::spend::{build_spend, SpendRequest};
        use sidestr_wallet::SpendSigner;

        fn snap() -> Snapshot {
            replay(
                &DREAMLAB,
                DREAM_ASSET_ID.parse().ok(),
                include_bytes!("testdata/blocks.dat"),
                None,
            )
            .unwrap()
        }
        fn kp() -> Keypair {
            Keypair::from_secret_key(secp(), &SecretKey::from_slice(&[0x42; 32]).unwrap())
        }
        /// Two plain coins of the test key, so a pack spends both.
        fn coins() -> Vec<Coin> {
            (1..=2u8)
                .map(|i| Coin {
                    outpoint: OutPoint {
                        txid: Txid::from_byte_array([i; 32]),
                        vout: 0,
                    },
                    value: 1_500,
                    height: 1,
                    coinbase: false,
                })
                .collect()
        }
        fn them() -> ScriptBuf {
            script_of("11ed64225dd5e2c5e18f61ad43d5ad9272d08739d3a20dd25886197b0738663c").unwrap()
        }
        /// What the extension does: its own sighash, its own key.
        fn sign(tx: &Transaction, prevouts: &[bitcoin::TxOut], k: &Keypair) -> Transaction {
            let mut t = tx.clone();
            for i in 0..t.input.len() {
                let (m, ht) = key_path_sighash(&t, i, prevouts, SighashRules::Bip341).unwrap();
                let sig = secp().sign_schnorr_with_aux_rand(&Message::from_digest(m), k, &[0; 32]);
                t.input[i].witness =
                    Witness::from_slice(&[[sig.serialize().as_slice(), &[ht]].concat()]);
            }
            t
        }
        fn built() -> (Snapshot, ExternalSigner, sidestr_wallet::spend::Spend) {
            let s = snap();
            let ext = ExternalSigner::new(kp().x_only_public_key().0);
            let spend = build_provision(&s, &coins(), &ext, &them(), 0, 2_000, DREAM)
                .unwrap_or_else(|_| panic!("the pack builds"));
            (s, ext, spend)
        }

        /// The treasury's own DREAM pack, from its public key alone: the
        /// carriers are found and laid out, and nothing is signed.
        #[test]
        fn a_dream_pack_builds_unsigned_from_a_public_key() {
            let s = snap();
            let treasury = sidestr_agent::parse_pubkey(
                "f6b84686a2323a233e99c60ed79a59d3ec45289fec58a4c359997e551b0326b0",
            )
            .unwrap();
            let ext = ExternalSigner::new(treasury);
            let coins = s.coins(&ext.script(), &[]);
            let spend = build_provision(&s, &coins, &ext, &them(), 100, 1_000, DREAM)
                .unwrap_or_else(|_| panic!("the treasury pack builds"));
            let bare: Transaction = deserialize_hex(&unsigned_hex(&spend.tx)).unwrap();
            assert!(bare.input.iter().all(|i| i.witness.is_empty()));
            assert_eq!(bare.compute_txid(), spend.txid);
            let prevouts = prevouts_for(&spend.tx, &coins, &ext.script()).unwrap();
            assert_eq!(prevouts.len(), spend.tx.input.len());
            let doc = DREAMLAB.document().unwrap();
            // an answer that is still unsigned is refused
            assert!(accept_signed(&spend, &unsigned_hex(&spend.tx), &prevouts, &doc).is_err());
        }

        #[test]
        fn a_validly_signed_answer_is_accepted() {
            let (_, ext, spend) = built();
            assert_eq!(spend.tx.input.len(), 2);
            let prevouts = prevouts_for(&spend.tx, &coins(), &ext.script()).unwrap();
            let answer = serialize_hex(&sign(&spend.tx, &prevouts, &kp()));
            let signed =
                accept_signed(&spend, &answer, &prevouts, &DREAMLAB.document().unwrap()).unwrap();
            assert_eq!(signed.txid, spend.txid);
            assert_eq!(
                signed.vsize, spend.vsize,
                "the placeholder sized it exactly"
            );
        }

        /// The signature rules under the `sidestr:dream` document, for a
        /// sats-only pack from two invented coins of the test key: signed
        /// under the sighash rules its testnet5 parent hands down it is
        /// accepted against the pinned document; unsigned, or signed by
        /// another key, it is refused. It moves no DREAM: the tests on the
        /// holder's real coins below do that, unsigned.
        #[test]
        fn a_signed_sats_pack_verifies_under_the_testnet5_document() {
            let s = replay(
                &DREAM_TBTC5,
                TBTC5_DREAM_ASSET_ID.parse().ok(),
                include_bytes!("testdata/dream-blocks.dat"),
                None,
            )
            .unwrap();
            let ext = ExternalSigner::new(kp().x_only_public_key().0);
            let spend = build_provision(&s, &coins(), &ext, &them(), 0, 2_000, DREAM)
                .unwrap_or_else(|_| panic!("the pack builds"));
            let doc = DREAM_TBTC5.document().unwrap();
            let prevouts = prevouts_for(&spend.tx, &coins(), &ext.script()).unwrap();
            // still unsigned: refused
            assert!(accept_signed(&spend, &unsigned_hex(&spend.tx), &prevouts, &doc).is_err());
            let answer = serialize_hex(&sign(&spend.tx, &prevouts, &kp()));
            let signed = accept_signed(&spend, &answer, &prevouts, &doc).unwrap();
            assert_eq!(signed.txid, spend.txid);
            let other =
                Keypair::from_secret_key(secp(), &SecretKey::from_slice(&[0x43; 32]).unwrap());
            let forged = serialize_hex(&sign(&spend.tx, &prevouts, &other));
            assert!(accept_signed(&spend, &forged, &prevouts, &doc).is_err());
        }

        /// The key that holds all of DREAM on `sidestr:dream` at the
        /// fixture's tip, on two coins: a 330-sat carrier with the whole
        /// supply, and one plain coin of 48,950 sats.
        const HOLDER: &str = "bfcf20d472f0fb143b23cb5be3fa0a040d42176b71f73ca272f6912b1d62a452";
        const SUPPLY: u64 = 1_000_000_000;

        fn dream5() -> Txid {
            TBTC5_DREAM_ASSET_ID.parse().unwrap()
        }
        fn dream5_snap() -> Snapshot {
            replay(
                &DREAM_TBTC5,
                Some(dream5()),
                include_bytes!("testdata/dream-blocks.dat"),
                None,
            )
            .unwrap()
        }
        /// The holder as a browser signer sees it (public key only), its
        /// coins, and the one that carries DREAM.
        fn holder(s: &Snapshot) -> (ExternalSigner, Vec<Coin>, OutPoint) {
            let ext = ExternalSigner::new(sidestr_agent::parse_pubkey(HOLDER).unwrap());
            let coins = s.coins(&ext.script(), &[]);
            let sorted = sort_coins(&coins, &s.assets, Some(&dream5()));
            assert_eq!(sorted.carriers.len(), 1, "the whole supply is on one coin");
            assert_eq!(sorted.carriers[0].1, SUPPLY);
            assert_eq!(sorted.plain.iter().map(|c| c.value).sum::<u64>(), 48_950);
            (ext, coins, sorted.carriers[0].0.outpoint)
        }
        /// What each output of `tx` would carry of DREAM once mined on top
        /// of the fixture, under the assets rule; `None` if the rule reads
        /// the transaction as broken.
        fn dream_carried_out(s: &Snapshot, tx: &Transaction) -> Option<Vec<u64>> {
            let mut view = s.assets.clone();
            let outcome = view
                .apply_transactions(std::slice::from_ref(tx), s.height() + 1)
                .pop()
                .unwrap();
            if outcome.error.is_some() {
                return None;
            }
            assert_eq!(
                outcome.carried_in.get(&dream5()).copied().unwrap_or(0),
                SUPPLY
            );
            Some(
                (0..tx.output.len() as u32)
                    .map(|v| {
                        outcome
                            .carried_out
                            .get(&v)
                            .and_then(|c| c.get(&dream5()))
                            .copied()
                            .unwrap_or(0)
                    })
                    .collect(),
            )
        }
        fn dream_transfer(
            s: &Snapshot,
            ext: &ExternalSigner,
            coins: &[Coin],
            amount: u64,
        ) -> sidestr_wallet::Result<sidestr_wallet::asset::Transfer> {
            dream_transfer_to(s, ext, coins, &them(), amount, &[])
        }
        fn dream_transfer_to(
            s: &Snapshot,
            ext: &ExternalSigner,
            coins: &[Coin],
            to: &ScriptBuf,
            amount: u64,
            memos: &[String],
        ) -> sidestr_wallet::Result<sidestr_wallet::asset::Transfer> {
            build_transfer(
                &TransferRequest {
                    chain: s.state.document(),
                    coins,
                    view: &s.assets,
                    tip_height: s.height(),
                    asset: dream5(),
                    to: &to.to_hex_string(),
                    amount,
                    memos,
                    fee: None,
                },
                ext,
                &sidestr_wallet::Permissive,
            )
        }

        /// The fixture with one more block read on top of it, holding `tx`:
        /// what a replay reads before it applies a block.
        fn read_on_top(tx: Transaction) -> Snapshot {
            let dat = include_bytes!("testdata/dream-blocks.dat").to_vec();
            let mut replay = Replay::new(&DREAM_TBTC5, Some(dream5()), dat, None).unwrap();
            while replay.step().unwrap() {}
            let ReplayFamily::Stock(mut replay) = replay.0 else {
                panic!("sidestr:dream has stock headers");
            };
            let (height, at) = replay.blocks.last().cloned().unwrap();
            let mut block = bitcoin::Block::decode(&replay.dat[at]).unwrap();
            block.txdata = vec![tx];
            replay.read(height + 1, &block);
            replay.finish(ChainState::Stock).unwrap()
        }

        /// A DREAM transfer on `sidestr:dream`, built as the wallet builds
        /// one (`build_transfer`, from the holder's public key): the
        /// recipient's carrier and the change carry the whole supply
        /// between them, and no unit is lost or made.
        #[test]
        fn a_dream_transfer_on_the_testnet5_chain_conserves_the_supply() {
            let s = dream5_snap();
            let (ext, coins, carrier) = holder(&s);
            let t = dream_transfer(&s, &ext, &coins, 250).unwrap();
            assert_eq!(t.asset_change, SUPPLY - 250);
            assert!(t
                .spend
                .tx
                .input
                .iter()
                .any(|i| i.previous_output == carrier));
            assert_eq!(t.spend.tx.output[0].script_pubkey, them());
            let out = dream_carried_out(&s, &t.spend.tx).expect("the rule holds");
            assert_eq!((out[0], out[1]), (250, SUPPLY - 250));
            assert_eq!(out.iter().sum::<u64>(), SUPPLY);
            assert_eq!(t.spend.tx.output[1].script_pubkey, ext.script());
            // the whole supply in one transfer leaves no change to carry
            let all = dream_transfer(&s, &ext, &coins, SUPPLY).unwrap();
            assert_eq!(all.asset_change, 0);
            let out = dream_carried_out(&s, &all.spend.tx).expect("the rule holds");
            assert_eq!((out[0], out.iter().sum::<u64>()), (SUPPLY, SUPPLY));
        }

        /// A tip is what output 0 pays the post's author (ADR-2015, decision
        /// 5). The same record on a payment to anybody else adds nothing to
        /// what that author was tipped, and neither does one without DREAM.
        #[test]
        fn a_tip_counts_only_when_it_pays_the_post_s_author() {
            let s = dream5_snap();
            let (ext, coins, _) = holder(&s);
            let author = pubkey_of_script(&them()).unwrap();
            let post = "ab".repeat(32);
            let memo = [format!("{TIP_PREFIX}{post}")];
            let pay = |to: &ScriptBuf, amount, memos: &[String]| {
                let t = dream_transfer_to(&s, &ext, &coins, to, amount, memos).unwrap();
                assert_eq!(dream_carried_out(&s, &t.spend.tx).unwrap()[0], amount);
                read_on_top(t.spend.tx)
            };
            let none = TipTotal::default();

            let paid = pay(&them(), 250, &memo);
            assert_eq!(paid.txs.last().unwrap().tip_event.as_deref(), Some(&*post));
            assert_eq!(
                paid.tips_on(&post, &author),
                TipTotal {
                    asset: 250,
                    count: 1
                }
            );
            assert_eq!(
                paid.tips_on(&post.to_uppercase(), &author.to_uppercase())
                    .count,
                1,
                "ids and keys are read in either case"
            );
            assert_eq!(
                paid.tips_on(&"cd".repeat(32), &author),
                none,
                "another post"
            );
            assert_eq!(paid.tips_on(&post, "not a key"), none);

            // the same record, the payment going back to who sent it
            let elsewhere = pay(&ext.script(), 250, &memo);
            assert_eq!(
                elsewhere.txs.last().unwrap().tip_event.as_deref(),
                Some(&*post)
            );
            assert_eq!(elsewhere.tips_on(&post, &author), none);
            // to the author, without the record
            assert_eq!(pay(&them(), 250, &[]).tips_on(&post, &author), none);
        }

        /// One unit more than exists is refused, in the words the wallet
        /// shows a member.
        #[test]
        fn more_dream_than_the_supply_is_refused_on_the_testnet5_chain() {
            let s = dream5_snap();
            let (ext, coins, _) = holder(&s);
            let e = dream_transfer(&s, &ext, &coins, SUPPLY + 1).unwrap_err();
            assert!(
                matches!(&e, sidestr_wallet::Error::Asset(m) if m.starts_with("holds ")),
                "{e}"
            );
            assert!(dream_transfer(&s, &ext, &coins, 0).is_err());
        }

        /// A plain sats send, built as the wallet builds one (`build_spend`
        /// over the coins that carry nothing), never spends the coin that
        /// carries DREAM: it uses the plain coin, and when that is not
        /// enough it fails, though the carrier's 330 sats would have
        /// covered the gap.
        #[test]
        fn a_sats_send_never_spends_the_dream_carrier_on_the_testnet5_chain() {
            let s = dream5_snap();
            let (ext, coins, carrier) = holder(&s);
            let plain = sort_coins(&coins, &s.assets, None).plain;
            assert!(plain.iter().all(|c| c.outpoint != carrier));
            let send = |amount: u64| {
                build_spend(
                    &SpendRequest {
                        chain: s.state.document(),
                        coins: &plain,
                        tip_height: s.height(),
                        to: &them().to_hex_string(),
                        amount,
                        fee: None,
                    },
                    &ext,
                    &sidestr_wallet::Permissive,
                )
            };
            let spend = send(1_000).unwrap();
            assert!(spend.tx.input.iter().all(|i| i.previous_output != carrier));
            assert_eq!(
                dream_carried_out_untouched(&s, &spend.tx),
                Some(SUPPLY),
                "the carrier still holds the supply"
            );
            // 48,950 plain; 49,000 is within reach only with the carrier
            assert!(matches!(
                send(49_000).unwrap_err(),
                sidestr_wallet::Error::Insufficient { .. }
                    | sidestr_wallet::Error::InsufficientForFee { .. }
            ));
        }
        /// What the holder's carrier still carries after `tx` is applied
        /// (`None` once it is spent).
        fn dream_carried_out_untouched(s: &Snapshot, tx: &Transaction) -> Option<u64> {
            let (_, _, carrier) = holder(s);
            let mut view = s.assets.clone();
            view.apply_transactions(std::slice::from_ref(tx), s.height() + 1);
            if tx.input.iter().any(|i| i.previous_output == carrier) {
                return None;
            }
            view.carried(&carrier)
                .and_then(|c| c.get(&dream5()))
                .copied()
        }

        /// A starter pack of 100 DREAM and 2,000 sats from the holder (who
        /// has plain sats in the fixture to pay for it): the DREAM is
        /// conserved across the recipient's carrier and the change, and
        /// the sats ride on a third output that carries nothing.
        #[test]
        fn a_dream_pack_on_the_testnet5_chain_conserves_the_supply() {
            let s = dream5_snap();
            let (ext, coins, carrier) = holder(&s);
            let spend = build_provision(&s, &coins, &ext, &them(), 100, 2_000, DREAM)
                .unwrap_or_else(|_| panic!("the holder's pack builds"));
            assert!(spend.tx.input.iter().any(|i| i.previous_output == carrier));
            let out = dream_carried_out(&s, &spend.tx).expect("the rule holds");
            assert_eq!((out[0], out[1], out[2]), (100, SUPPLY - 100, 0));
            assert_eq!(out.iter().sum::<u64>(), SUPPLY);
            assert_eq!(spend.tx.output[0].script_pubkey, them());
            assert_eq!(spend.tx.output[1].script_pubkey, ext.script());
            assert_eq!(spend.tx.output[2].script_pubkey, them());
            assert_eq!(spend.tx.output[2].value.to_sat(), 2_000);
            // unsigned, as built from a public key
            let bare: Transaction = deserialize_hex(&unsigned_hex(&spend.tx)).unwrap();
            assert!(bare.input.iter().all(|i| i.witness.is_empty()));
            assert_eq!(bare.compute_txid(), spend.txid);
            // more DREAM than exists is refused before anything is built
            let e = build_provision(&s, &coins, &ext, &them(), SUPPLY + 1, 0, DREAM).unwrap_err();
            assert!(matches!(e, ProvisionError::Plain(m) if m.contains("Not enough DREAM")));
        }

        #[test]
        fn swapped_signatures_are_refused() {
            let (_, ext, spend) = built();
            let prevouts = prevouts_for(&spend.tx, &coins(), &ext.script()).unwrap();
            let mut t = sign(&spend.tx, &prevouts, &kp());
            // same inputs in the same order, each carrying the other's signature
            let w0 = t.input[0].witness.clone();
            t.input[0].witness = t.input[1].witness.clone();
            t.input[1].witness = w0;
            assert!(accept_signed(
                &spend,
                &serialize_hex(&t),
                &prevouts,
                &DREAMLAB.document().unwrap()
            )
            .is_err());
        }

        #[test]
        fn another_keys_signature_is_refused() {
            let (_, ext, spend) = built();
            let prevouts = prevouts_for(&spend.tx, &coins(), &ext.script()).unwrap();
            let other =
                Keypair::from_secret_key(secp(), &SecretKey::from_slice(&[0x43; 32]).unwrap());
            let answer = serialize_hex(&sign(&spend.tx, &prevouts, &other));
            assert!(
                accept_signed(&spend, &answer, &prevouts, &DREAMLAB.document().unwrap()).is_err()
            );
        }

        #[test]
        fn a_different_transaction_is_refused_even_if_signed() {
            let (_, ext, spend) = built();
            let prevouts = prevouts_for(&spend.tx, &coins(), &ext.script()).unwrap();
            let mut other = spend.tx.clone();
            other.output[0].script_pubkey = ext.script(); // pays itself instead
            let answer = serialize_hex(&sign(&other, &prevouts, &kp()));
            let e = accept_signed(&spend, &answer, &prevouts, &DREAMLAB.document().unwrap())
                .unwrap_err();
            assert!(e.to_string().contains("different transaction"), "{e}");
        }

        #[test]
        fn a_coin_that_is_not_mine_has_no_prevout() {
            let (_, ext, spend) = built();
            assert!(prevouts_for(&spend.tx, &coins()[..1], &ext.script()).is_err());
        }
    }

    #[test]
    fn movement_nets_change_and_counts_the_fee() {
        let me = "5120".to_string() + &"aa".repeat(32);
        let them = "5120".to_string() + &"bb".repeat(32);
        let t = TxSummary {
            txid: "x".into(),
            height: 1,
            time: 0,
            ins: vec![Leg {
                script: me.clone(),
                sats: 1000,
                asset: 100,
            }],
            outs: vec![
                Leg {
                    script: them.clone(),
                    sats: 330,
                    asset: 40,
                },
                Leg {
                    script: me.clone(),
                    sats: 330,
                    asset: 60,
                },
                Leg {
                    script: me.clone(),
                    sats: 140,
                    asset: 0,
                },
            ],
            tip_event: None,
            hand_root: None,
            hand_from: None,
            broken: None,
            coinbase: false,
        };
        let m = t.movement(&me);
        assert_eq!(m.asset, -40);
        assert_eq!(m.sats, -530);
        assert_eq!(m.counterparty.as_deref(), Some(them.as_str()));
        let r = t.movement(&them);
        assert_eq!((r.asset, r.sats), (40, 330));
        assert_eq!(r.counterparty.as_deref(), Some(me.as_str()));
    }
}
