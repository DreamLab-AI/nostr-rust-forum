//! Member wallets on the DreamLab sidestr chains, and tips (ADR-2015,
//! ADR-2021).
//!
//! Every member already has a wallet: on a sidestr chain a Nostr key's coins
//! pay `OP_1 <x-only key>`, so a member's npub *is* their address, on every
//! chain at once, and anyone can pay them without the member doing anything
//! first. This module is the browser half: it downloads each chain from a
//! mirror, validates every block against that chain's pinned document
//! ([`chain`]), reads the chain's asset (DREAM, BLAKES7) under the SPEC 12
//! assets rule, and signs spends with the member's key in memory, never
//! sending it anywhere — or, for a member signed in with an extension that
//! offers `window.nostr.sidestr`, has the extension sign ([`extension`]).
//! Transactions travel as kind-23500 events, signed by a throwaway key (a
//! transaction authorises itself, SPEC 11), to the public relays the
//! chain's producer follows ([`relays`]).
//!
//! There is one [`WalletStore`] per chain the deployment offers
//! ([`profile`]), each with its own snapshot, pending list, held coins and
//! persisted state, so the chains never mix; [`Wallets`] holds them all and
//! the member's choice of chain ([`use_wallets`]); the wallet page follows
//! the choice, the tip control offers every chain with an asset, and each
//! poker table spends from its own chain's store.
//!
//! Off unless the deployment sets `window.__ENV__.SIDESTR_WALLET = "on"`, so
//! an instance that has not opted in renders exactly as before.

pub mod chain;
pub mod extension;
pub mod parent;
pub mod poker;
pub mod profile;
pub mod relays;

use std::rc::Rc;

use bitcoin::{OutPoint, ScriptBuf, Txid};
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use serde::{Deserialize, Serialize};
use sidestr_agent::AgentKey;
use sidestr_nostr::event::SecretKeySigner;
use sidestr_nostr::tx::{sign_faucet_request, sign_transaction_event};
use sidestr_wallet::asset::{build_transfer, sort_coins, TransferRequest};
use sidestr_wallet::coins::Coin;
use sidestr_wallet::external::{accept_signed, unsigned_hex, ExternalSigner};
use sidestr_wallet::spend::{build_spend, Spend, SpendRequest};
use sidestr_wallet::{Permissive, SpendSigner};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};

use crate::auth::AuthStore;
use crate::stores::preferences::{save_preferences, Preferences};
use crate::utils::relay_url::env_override;
use chain::{Pin, Snapshot, TipTotal};
pub use profile::ChainProfile;

/// Whether the deployment switched the wallet on.
pub fn enabled() -> bool {
    matches!(
        env_override("SIDESTR_WALLET").as_deref().map(str::trim),
        Some("on" | "true" | "1")
    )
}

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Where the chain stands for this session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadStatus {
    /// Not asked for yet.
    Idle,
    /// Downloading and validating.
    Loading,
    /// A snapshot is held.
    Ready,
    /// The last load failed (a snapshot from an earlier load may still be held).
    Failed(String),
}

/// What a sent transaction was for, for the activity list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingKind {
    /// The chain's asset to someone (stored as `dream` before ADR-2021).
    #[serde(alias = "dream")]
    Asset,
    /// The asset on a post.
    Tip,
    /// Sats to someone.
    Sats,
    /// The asset and sats together: a starter pack for a member or an agent.
    Provision,
    /// The asset settling a poker hand (`hand:<root>` beside the tally).
    Hand,
}

/// A transaction this browser sent that the mirror has not shown yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Its id.
    pub txid: String,
    /// What it was for.
    pub kind: PendingKind,
    /// The recipient's script, hex.
    pub to: String,
    /// Units of the chain's asset sent (stored as `dream` before ADR-2021).
    #[serde(alias = "dream")]
    pub asset: u64,
    /// Sats sent (not counting the fee).
    pub sats: u64,
    /// The fee.
    pub fee: u64,
    /// Coins it spends, `txid:vout`: held back from the next build.
    pub spent: Vec<String>,
    /// The post, for a tip.
    #[serde(default)]
    pub tip_event: Option<String>,
    /// The hand's root, for a settlement.
    #[serde(default)]
    pub hand_root: Option<String>,
    /// When it was sent, unix seconds.
    pub at: u64,
}

/// How this session can spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendPath {
    /// With a key in this tab: the forum session's own, or a session unlock.
    Key,
    /// Through the browser extension, which asks the member every time.
    Extension,
    /// Not at all yet: signed in with an extension that cannot sign spends,
    /// and not unlocked.
    None,
}

/// Who signs a spend being built.
enum Spender {
    Key(AgentKey),
    Extension(ExternalSigner),
}

impl Spender {
    fn script(&self) -> ScriptBuf {
        match self {
            Spender::Key(k) => k.script(),
            Spender::Extension(e) => e.script(),
        }
    }
    /// Run a builder with this spender's [`SpendSigner`].
    fn build<R>(&self, f: impl FnOnce(&dyn SpendSigner) -> R) -> R {
        match self {
            Spender::Key(k) => f(&k.spend_signer()),
            Spender::Extension(e) => f(e),
        }
    }
}

/// A pending transaction older than this whose coins are still unspent is
/// taken to have been dropped, and its coins are released.
const PENDING_TTL: u64 = 30 * 60;

/// What became of one pending transaction, read against a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// It may still land.
    Waiting,
    /// The chain shows it.
    Mined,
    /// A coin it spends was created in the snapshot and is spent there by
    /// another transaction: a conflict, as when the same key spends from a
    /// second wallet before this browser's mirror shows it. The producer
    /// refuses it and never mines it, and a relay's `OK` does not say so.
    /// Certain, unlike [`Fate::Expired`].
    Refused,
    /// Its coins are all still unspent after [`PENDING_TTL`]: taken to be
    /// dropped, though a lagging mirror may yet show it mined.
    Expired,
}

/// Read pending transaction `p` against `snap` at `now`. A coin the
/// snapshot does not know yet (an older mirror) proves nothing.
fn fate(p: &Pending, snap: &chain::Snapshot, now: u64) -> Fate {
    if snap.contains(&p.txid) {
        return Fate::Mined;
    }
    let coins: Vec<OutPoint> = p
        .spent
        .iter()
        .filter_map(|s| s.parse::<OutPoint>().ok())
        .collect();
    if coins
        .iter()
        .any(|op| snap.contains(&op.txid.to_string()) && !snap.unspent(op))
    {
        return Fate::Refused;
    }
    if coins.iter().all(|op| snap.unspent(op)) && now.saturating_sub(p.at) > PENDING_TTL {
        return Fate::Expired;
    }
    Fate::Waiting
}

/// How many refused transfers a wallet remembers for this page's life.
const REFUSED_KEPT: usize = 32;

/// One chain's wallet: its reactive state, created once per offered chain
/// at the app root.
#[derive(Clone, Copy)]
pub struct WalletStore {
    /// The chain this wallet reads and spends on.
    pub profile: &'static ChainProfile,
    /// Load state.
    pub status: RwSignal<LoadStatus>,
    /// Bumped on each successful load, so views that read the snapshot re-run.
    pub version: RwSignal<u64>,
    /// This browser's transactions not yet on the mirror.
    pub pending: RwSignal<Vec<Pending>>,
    /// Whether a key unlocked for this session only is held.
    pub unlocked: RwSignal<bool>,
    /// Unix ms of the last successful load.
    pub loaded_at: RwSignal<f64>,
    snapshot: StoredValue<Option<SendWrapper<Rc<Snapshot>>>>,
    session_key: StoredValue<Option<SendWrapper<zeroize::Zeroizing<[u8; 32]>>>>,
    pending_owner: StoredValue<String>,
    refresh_armed: StoredValue<bool>,
    /// Transfers the wallet dropped as [`Fate::Refused`], newest last.
    refused: StoredValue<Vec<String>>,
}

/// Every chain's wallet, and which one the member is looking at.
#[derive(Clone, Copy)]
pub struct Wallets {
    stores: StoredValue<Vec<WalletStore>>,
    /// The chosen chain's id.
    pub selected: RwSignal<&'static str>,
    prefs: Option<RwSignal<Preferences>>,
}

impl Wallets {
    /// Every wallet, in the order the deployment offers the chains.
    pub fn all(&self) -> Vec<WalletStore> {
        self.stores.get_value()
    }

    /// The wallet of `chain_id`, when the deployment offers that chain.
    pub fn get(&self, chain_id: &str) -> Option<WalletStore> {
        self.stores
            .with_value(|l| l.iter().find(|w| w.profile.id == chain_id).copied())
    }

    /// The chosen chain's wallet, reactively.
    pub fn current(&self) -> WalletStore {
        let id = self.selected.get();
        self.get(id).unwrap_or_else(|| self.first())
    }

    fn first(&self) -> WalletStore {
        // provide_wallet makes one store per profile and profiles() is never empty
        self.stores.with_value(|l| l[0])
    }

    /// Whether the member has more than one chain to choose from.
    pub fn several(&self) -> bool {
        self.stores.with_value(|l| l.len() > 1)
    }

    /// Choose a chain, and remember the choice in the preferences.
    pub fn select(&self, chain_id: &str) {
        let Some(w) = self.get(chain_id) else {
            return;
        };
        self.selected.set(w.profile.id);
        if let Some(prefs) = self.prefs {
            prefs.update(|p| p.wallet_chain = Some(w.profile.id.to_string()));
            save_preferences(&prefs.get_untracked());
        }
    }
}

/// Provide every chain's wallet; call once, at the app root, after the auth
/// store and the preferences.
pub fn provide_wallet() {
    let stores: Vec<WalletStore> = profile::profiles().iter().map(WalletStore::new).collect();
    let prefs = use_context::<RwSignal<Preferences>>();
    let remembered = prefs.and_then(|p| p.with_untracked(|p| p.wallet_chain.clone()));
    let selected = remembered
        .and_then(|id| stores.iter().find(|w| w.profile.id == id))
        .unwrap_or(&stores[0])
        .profile
        .id;
    let wallets = Wallets {
        stores: StoredValue::new(stores.clone()),
        selected: RwSignal::new(selected),
        prefs,
    };
    provide_context(wallets);
    // Each pending list and any session unlock belong to the signed-in
    // member: rebind on every sign-in, and forget both on sign-out.
    if let Some(auth) = use_context::<AuthStore>() {
        Effect::new(move |_| {
            let pk = auth.pubkey().get().unwrap_or_default();
            for store in &stores {
                store.bind_owner(&pk);
            }
        });
    }
}

/// Every chain's wallet, when the wallet is switched on and provided.
pub fn use_wallets() -> Option<Wallets> {
    if !enabled() {
        return None;
    }
    use_context::<Wallets>()
}

/// Fetch `url` as bytes.
async fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    let win = web_sys::window().ok_or("no window")?;
    let init = web_sys::RequestInit::new();
    init.set_method("GET");
    init.set_cache(web_sys::RequestCache::NoStore);
    let req = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|_| "could not build the request".to_string())?;
    let resp: web_sys::Response = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|_| "the mirror could not be reached".to_string())?
        .dyn_into()
        .map_err(|_| "bad response".to_string())?;
    if !resp.ok() {
        return Err(format!("the mirror answered {}", resp.status()));
    }
    let buf = JsFuture::from(resp.array_buffer().map_err(|_| "no body".to_string())?)
        .await
        .map_err(|_| "the download was cut short".to_string())?;
    Ok(js_sys::Uint8Array::new(&buf).to_vec())
}

/// How long a chain replay may hold the main thread before it hands it back:
/// half a frame at 60 Hz.
const REPLAY_SLICE_MS: f64 = 8.0;

/// Replay a chain without freezing the page. Validating every block of a
/// chain of several megabytes takes tens of seconds, and every post loads the
/// chains for its tips: done in one go, no click, relay answer or timer runs
/// until it ends, and pages being opened meanwhile time out.
async fn replay_in_slices(profile: &ChainProfile, dat: Vec<u8>) -> Result<Snapshot, String> {
    let mut replay =
        chain::Replay::new(profile.pin(), profile.asset(), dat, Some(now_secs() as u32))?;
    loop {
        let slice_end = js_sys::Date::now() + REPLAY_SLICE_MS;
        while js_sys::Date::now() < slice_end {
            if !replay.step()? {
                return replay.finish();
            }
        }
        // a task, not a microtask: input, sockets and painting come first
        crate::utils::pod_client::sleep_ms(0).await;
    }
}

fn random_32() -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    web_sys::window()?
        .crypto()
        .ok()?
        .get_random_values_with_u8_array(&mut b)
        .ok()?;
    Some(b)
}

/// Where a member's pending transactions on a chain are kept: namespaced by
/// chain, so the chains' lists never mix.
fn pending_key(chain_id: &str, owner: &str) -> String {
    format!("sidestr.pending.{chain_id}.{owner}")
}

/// Where `sidestr:dreamlab`'s list was kept before there were two chains:
/// read once, moved to [`pending_key`], and removed.
fn legacy_pending_key(chain_id: &str, owner: &str) -> Option<String> {
    (chain_id == chain::CHAIN_ID).then(|| format!("sidestr.pending.{owner}"))
}

impl WalletStore {
    fn new(profile: &'static ChainProfile) -> Self {
        Self {
            profile,
            status: RwSignal::new(LoadStatus::Idle),
            version: RwSignal::new(0),
            pending: RwSignal::new(Vec::new()),
            unlocked: RwSignal::new(false),
            loaded_at: RwSignal::new(0.0),
            snapshot: StoredValue::new(None),
            session_key: StoredValue::new(None),
            pending_owner: StoredValue::new(String::new()),
            refresh_armed: StoredValue::new(false),
            refused: StoredValue::new(Vec::new()),
        }
    }

    /// The chain's lock.
    pub fn pin(&self) -> &'static Pin {
        self.profile.pin()
    }

    /// The asset's ticker.
    pub fn ticker(&self) -> &'static str {
        &self.profile.ticker
    }

    /// Whether this chain has an asset named: without one it shows and sends
    /// sats only.
    pub fn has_asset(&self) -> bool {
        self.profile.asset().is_some()
    }

    fn asset(&self) -> Result<Txid, String> {
        self.profile.asset().ok_or_else(|| {
            format!(
                "{} has no {} yet; only sats move on it.",
                self.profile.id,
                self.ticker()
            )
        })
    }

    /// The snapshot, reactively (re-read when a load lands).
    pub fn snapshot(&self) -> Option<Rc<Snapshot>> {
        self.version.track();
        self.snapshot_untracked()
    }

    fn snapshot_untracked(&self) -> Option<Rc<Snapshot>> {
        self.snapshot
            .with_value(|s| s.as_ref().map(|w| Rc::clone(&**w)))
    }

    /// Load once for this session if nothing is held or loading.
    pub fn ensure_loaded(&self) {
        if matches!(self.status.get_untracked(), LoadStatus::Idle) {
            self.reload();
        }
    }

    /// Download and validate the chain now.
    pub fn reload(&self) {
        if matches!(self.status.get_untracked(), LoadStatus::Loading) {
            return;
        }
        self.status.set(LoadStatus::Loading);
        let store = *self;
        spawn_local(async move {
            // a query string defeats the CDN's ten-minute cache; the mirror
            // serves the same bytes for any query
            let profile = store.profile;
            let url = format!("{}/blocks.dat?t={}", profile.mirror, now_secs() / 15);
            let result = match fetch_bytes(&url).await {
                Ok(dat) => replay_in_slices(profile, dat).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(snap) => {
                    store
                        .snapshot
                        .set_value(Some(SendWrapper::new(Rc::new(snap))));
                    store.loaded_at.set(js_sys::Date::now());
                    store.status.set(LoadStatus::Ready);
                    store.reconcile();
                    store.version.update(|v| *v += 1);
                }
                Err(e) => store.status.set(LoadStatus::Failed(e)),
            }
            store.arm_refresh();
        });
    }

    /// While something is pending, look again every 20 s.
    fn arm_refresh(&self) {
        if self.pending.get_untracked().is_empty() || self.refresh_armed.get_value() {
            return;
        }
        self.refresh_armed.set_value(true);
        let store = *self;
        gloo::timers::callback::Timeout::new(20_000, move || {
            store.refresh_armed.set_value(false);
            store.reload();
        })
        .forget();
    }

    /// Drop pending transactions the chain now shows, and ones that were
    /// evidently dropped.
    fn reconcile(&self) {
        let Some(snap) = self.snapshot_untracked() else {
            return;
        };
        let now = now_secs();
        let mut refused = Vec::new();
        self.pending.update(|list| {
            list.retain(|p| match fate(p, &snap, now) {
                Fate::Waiting => true,
                Fate::Refused => {
                    refused.push(p.txid.clone());
                    false
                }
                Fate::Mined | Fate::Expired => false,
            })
        });
        if !refused.is_empty() {
            self.refused.update_value(|r| {
                r.extend(refused);
                let over = r.len().saturating_sub(REFUSED_KEPT);
                r.drain(..over);
            });
        }
        self.save_pending();
    }

    /// Bind the pending list to the signed-in member (restored from
    /// localStorage); called when the member is known.
    pub fn bind_owner(&self, pubkey: &str) {
        if self.pending_owner.get_value() == pubkey {
            return;
        }
        self.pending_owner.set_value(pubkey.to_string());
        let storage = web_sys::window().and_then(|w| w.local_storage().ok().flatten());
        let read = |key: &str| {
            storage
                .as_ref()
                .and_then(|s| s.get_item(key).ok().flatten())
                .and_then(|t| serde_json::from_str::<Vec<Pending>>(&t).ok())
        };
        let id = self.profile.id;
        let legacy = legacy_pending_key(id, pubkey);
        let restored = match read(&pending_key(id, pubkey)) {
            Some(list) => list,
            None => legacy.as_deref().and_then(read).unwrap_or_default(),
        };
        self.pending.set(restored);
        if let (Some(s), Some(old)) = (storage.as_ref(), legacy) {
            if !pubkey.is_empty() && s.get_item(&old).ok().flatten().is_some() {
                self.save_pending();
                let _ = s.remove_item(&old);
            }
        }
        self.session_key.set_value(None);
        self.unlocked.set(false);
    }

    fn save_pending(&self) {
        let owner = self.pending_owner.get_value();
        if owner.is_empty() {
            return;
        }
        if let (Some(s), Ok(t)) = (
            web_sys::window().and_then(|w| w.local_storage().ok().flatten()),
            serde_json::to_string(&self.pending.get_untracked()),
        ) {
            let _ = s.set_item(&pending_key(self.profile.id, &owner), &t);
        }
    }

    /// Coins a pending transaction spends.
    pub fn held(&self) -> Vec<OutPoint> {
        self.pending
            .get_untracked()
            .iter()
            .flat_map(|p| p.spent.iter().filter_map(|s| s.parse().ok()))
            .collect()
    }

    /// The asset this member can spend now, and the asset coming back to
    /// them as change from their transfers the chain has not shown yet.
    /// The producer only takes inputs already in a block, so the change is
    /// counted but never spent before it lands.
    pub fn asset_now_and_incoming(&self, script: &bitcoin::Script) -> Option<(u64, u64)> {
        let snap = self.snapshot_untracked()?;
        let held = self.held();
        let free = snap.balances(script, &held).asset;
        let all = snap.balances(script, &[]).asset;
        let sent = self.pending.get_untracked().iter().map(|p| p.asset).sum();
        Some((free, incoming_units(all, free, sent)))
    }

    /// Whether `txid` is a transfer of ours the chain refused: one of its
    /// coins was spent by another transaction, so it can never land and
    /// paid nothing. A transfer merely dropped after thirty minutes is not
    /// one, since a lagging mirror may yet show it mined.
    pub fn was_refused(&self, txid: &str) -> bool {
        self.refused.with_value(|r| r.iter().any(|t| t == txid))
    }

    /// The transfer that already pays hand `root` from `script`: one waiting
    /// in this browser's pending list, or one the chain shows.
    pub fn paid_hand(&self, script: &bitcoin::Script, root: &str) -> Option<String> {
        if let Some(p) = self
            .pending
            .get_untracked()
            .iter()
            .find(|p| p.hand_root.as_deref() == Some(root))
        {
            return Some(p.txid.clone());
        }
        let snap = self.snapshot_untracked()?;
        let me = script.to_hex_string();
        snap.txs
            .iter()
            .find(|t| t.hand_root.as_deref() == Some(root) && t.ins.iter().any(|l| l.script == me))
            .map(|t| t.txid.clone())
    }

    /// What this member has already sent group hand `root` to `to_script`:
    /// the units, counting this browser's pending transfers and the chain's
    /// transfers from `script` tagged `from:<me>` (the tag the house's ledger
    /// clears a group debt by, forum ADR-2042), and the latest such
    /// transfer's id. A short payment counts for what it carried, so only the
    /// rest is sent again.
    pub fn hand_paid_to(
        &self,
        script: &bitcoin::Script,
        me: &str,
        root: &str,
        to_script: &str,
    ) -> (u64, Option<String>) {
        let pending = self.pending.get_untracked();
        let mine_pending: Vec<&Pending> = pending
            .iter()
            .filter(|p| {
                p.hand_root.as_deref() == Some(root) && p.to.eq_ignore_ascii_case(to_script)
            })
            .collect();
        let my_script = script.to_hex_string();
        let snap = self.snapshot_untracked();
        let on_chain: Vec<(String, u64)> = snap
            .iter()
            .flat_map(|s| s.txs.iter())
            .filter(|t| {
                t.broken.is_none()
                    && t.hand_root.as_deref() == Some(root)
                    && t.hand_from.as_deref() == Some(me)
                    && t.ins.iter().any(|l| l.script == my_script)
            })
            .map(|t| {
                let n = t
                    .outs
                    .iter()
                    .filter(|l| l.script.eq_ignore_ascii_case(to_script))
                    .map(|l| l.asset)
                    .sum();
                (t.txid.clone(), n)
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        // a pending transfer the chain now shows is counted once
        let total = on_chain.iter().map(|(_, n)| n).sum::<u64>()
            + mine_pending
                .iter()
                .filter(|p| !on_chain.iter().any(|(t, _)| *t == p.txid))
                .map(|p| p.asset)
                .sum::<u64>();
        let last = mine_pending
            .last()
            .map(|p| p.txid.clone())
            .or_else(|| on_chain.last().map(|(t, _)| t.clone()));
        (total, last)
    }

    /// What a post's author was tipped for it on this chain: the mirror's
    /// count plus this browser's pending tips to that author.
    pub fn tip_total(&self, event_id: &str, author_pubkey: &str) -> TipTotal {
        let on_chain = self
            .snapshot()
            .map(|s| s.tips_on(event_id, author_pubkey))
            .unwrap_or_default();
        with_pending_tips(on_chain, &self.pending.get(), event_id, author_pubkey)
    }

    /// Unlock spending for this session with a pasted nsec (or hex): the
    /// fallback for a member signed in through an extension that cannot sign
    /// spends, whose key the forum never holds. The key must be the
    /// signed-in member's; it stays in memory for this tab only.
    pub fn unlock(&self, text: &str, expected_pubkey: &str) -> Result<(), String> {
        let k = AgentKey::parse(text)
            .map_err(|_| "That is not an nsec or a 64-hex key.".to_string())?;
        if !k.pubkey().to_string().eq_ignore_ascii_case(expected_pubkey) {
            return Err("That key is not the one you are signed in with.".into());
        }
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        let hex_secret = zeroize::Zeroizing::new(
            // AgentKey keeps its secret private; re-derive the bytes from the text
            match text.trim() {
                t if t.to_ascii_lowercase().starts_with("nsec1") => {
                    let (_, data) = bech32::decode(t).map_err(|_| "Not an nsec.".to_string())?;
                    hex::encode(data)
                }
                t => t.to_string(),
            },
        );
        hex::decode_to_slice(hex_secret.as_str(), &mut bytes[..])
            .map_err(|_| "That is not an nsec or a 64-hex key.".to_string())?;
        self.session_key.set_value(Some(SendWrapper::new(bytes)));
        self.unlocked.set(true);
        Ok(())
    }

    /// Forget a session unlock.
    pub fn lock(&self) {
        self.session_key.set_value(None);
        self.unlocked.set(false);
    }

    /// The member's signing key: the forum session's own (passkey or local
    /// key), else a session unlock.
    pub fn signing_key(&self, auth: &AuthStore) -> Option<AgentKey> {
        if let Some(b) = auth.get_privkey_bytes() {
            return AgentKey::from_secret_bytes(&b).ok();
        }
        self.session_key
            .with_value(|k| k.as_ref().and_then(|b| AgentKey::from_secret_bytes(b).ok()))
    }

    /// How this session can spend: a key in the tab first, then the
    /// extension, when it offers `window.nostr.sidestr`.
    pub fn spend_path(&self, auth: &AuthStore) -> SpendPath {
        self.unlocked.get();
        let signed_in = auth.get().pubkey;
        if auth.get_privkey_bytes().is_some() || self.session_key.with_value(|k| k.is_some()) {
            SpendPath::Key
        } else if signed_in.is_some() && extension::available() {
            SpendPath::Extension
        } else {
            SpendPath::None
        }
    }

    /// Whether this session can spend.
    pub fn can_spend(&self, auth: &AuthStore) -> bool {
        self.spend_path(auth) != SpendPath::None
    }

    fn spender(&self, auth: &AuthStore) -> Option<Spender> {
        if let Some(k) = self.signing_key(auth) {
            return Some(Spender::Key(k));
        }
        let pk = auth.get().pubkey?;
        if !extension::available() {
            return None;
        }
        let key = sidestr_agent::parse_pubkey(&pk).ok()?;
        Some(Spender::Extension(ExternalSigner::new(key)))
    }

    /// A spend built for the extension goes to it now; one built with a key
    /// is already signed. The extension's answer is taken only if it is the
    /// same transaction with every input validly signed against the coins
    /// this tab built from.
    async fn signed(
        &self,
        spender: &Spender,
        spend: Spend,
        coins: &[Coin],
        me: &ScriptBuf,
    ) -> Result<Spend, String> {
        let Spender::Extension(_) = spender else {
            return Ok(spend);
        };
        let prevouts = chain::prevouts_for(&spend.tx, coins, me)?;
        let answer = extension::sign(self.profile.id, &unsigned_hex(&spend.tx))
            .await
            .map_err(|r| extension::explain(&r))?;
        accept_signed(&spend, &answer, &prevouts, &self.pin().document()?).map_err(|e| {
            format!("Your extension's answer was not a valid signature for this transfer, so nothing was sent ({e}).")
        })
    }

    async fn deliver(&self, spend: Spend, mut pending: Pending) -> Result<String, String> {
        let doc = self.pin().document()?;
        // the transaction authorises itself (SPEC 11): the event that carries
        // it comes from a throwaway key, so the member is asked once, for the spend
        let secret = random_32().ok_or("This browser has no secure random source.")?;
        let carrier = SecretKeySigner::from_bytes(&secret).map_err(|e| e.to_string())?;
        let event = sign_transaction_event(&carrier, &doc.id, &spend.hex, now_secs())
            .map_err(|e| format!("could not sign the event: {e}"))?;
        let json = serde_json::to_string(&event).map_err(|e| e.to_string())?;
        let (ok, _) = relays::publish_all(&self.profile.relays, &json, &event.id).await;
        if ok == 0 {
            return Err("No relay took the transaction. Nothing was sent; try again.".into());
        }
        pending.txid = spend.txid.to_string();
        pending.fee = spend.fee;
        pending.spent = spend
            .tx
            .input
            .iter()
            .map(|i| i.previous_output.to_string())
            .collect();
        pending.at = now_secs();
        let txid = pending.txid.clone();
        self.pending.update(|l| l.insert(0, pending));
        self.save_pending();
        self.arm_refresh();
        Ok(txid)
    }

    fn ready(&self, auth: &AuthStore) -> Result<(Rc<Snapshot>, Spender, ScriptBuf), String> {
        let snap = self
            .snapshot_untracked()
            .ok_or("The chain has not loaded yet.")?;
        let spender = self.spender(auth).ok_or("Unlock your wallet to send.")?;
        let me = spender.script();
        Ok((snap, spender, me))
    }

    /// Send the chain's asset, optionally as a tip on a post.
    pub async fn send_asset(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        amount: u64,
        tip_event: Option<String>,
    ) -> Result<String, String> {
        let memos: Vec<String> = tip_event
            .iter()
            .map(|e| format!("{}{e}", chain::TIP_PREFIX))
            .collect();
        let kind = if tip_event.is_some() {
            PendingKind::Tip
        } else {
            PendingKind::Asset
        };
        self.send_asset_with(auth, to, amount, memos, kind, tip_event, None)
            .await
    }

    /// Settle a poker hand: the chain's asset to the winner with
    /// `hand:<root>` beside the tally, so the chain says which hand it paid
    /// for.
    pub async fn send_asset_for_hand(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        amount: u64,
        root: &str,
    ) -> Result<String, String> {
        let memos = vec![nostr_bbs_poker::rules::hand_memo(root)];
        self.send_asset_with(
            auth,
            to,
            amount,
            memos,
            PendingKind::Hand,
            None,
            Some(root.to_string()),
        )
        .await
    }

    /// Pay one transfer a group hand owes (forum ADR-2041): the asset to
    /// one winner with `hand:<root>` and `from:<payer>` beside the tally, so
    /// the chain says which hand it paid and whose debt it clears.
    pub async fn send_asset_for_group_hand(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        amount: u64,
        root: &str,
        payer: &str,
    ) -> Result<String, String> {
        let memos = vec![
            nostr_bbs_poker::rules::hand_memo(root),
            nostr_bbs_poker::group::from_memo(payer),
        ];
        self.send_asset_with(
            auth,
            to,
            amount,
            memos,
            PendingKind::Hand,
            None,
            Some(root.to_string()),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_asset_with(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        amount: u64,
        memos: Vec<String>,
        kind: PendingKind,
        tip_event: Option<String>,
        hand_root: Option<String>,
    ) -> Result<String, String> {
        let asset = self.asset()?;
        let (snap, spender, me) = self.ready(auth)?;
        if to == me {
            return Err("That is your own wallet.".into());
        }
        let coins = snap.coins(&me, &self.held());
        let t = spender
            .build(|signer| {
                build_transfer(
                    &TransferRequest {
                        chain: snap.state.document(),
                        coins: &coins,
                        view: &snap.assets,
                        tip_height: snap.height(),
                        asset,
                        to: &to.to_hex_string(),
                        amount,
                        memos: &memos,
                        fee: None,
                    },
                    signer,
                    &Permissive,
                )
            })
            .map_err(|e| explain(e, self.ticker()))?;
        let spend = self.signed(&spender, t.spend, &coins, &me).await?;
        self.deliver(
            spend,
            Pending {
                txid: String::new(),
                kind,
                to: to.to_hex_string(),
                asset: amount,
                sats: 0,
                fee: 0,
                spent: vec![],
                tip_event,
                hand_root,
                at: 0,
            },
        )
        .await
    }

    /// Send plain sats (never from an asset carrier).
    pub async fn send_sats(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        sats: u64,
    ) -> Result<String, String> {
        let (snap, spender, me) = self.ready(auth)?;
        if to == me {
            return Err("That is your own wallet.".into());
        }
        let coins = snap.coins(&me, &self.held());
        let plain = sort_coins(&coins, &snap.assets, None).plain;
        let spend = spender
            .build(|signer| {
                build_spend(
                    &SpendRequest {
                        chain: snap.state.document(),
                        coins: &plain,
                        tip_height: snap.height(),
                        to: &to.to_hex_string(),
                        amount: sats,
                        fee: None,
                    },
                    signer,
                    &Permissive,
                )
            })
            .map_err(|e| explain(e, self.ticker()))?;
        let spend = self.signed(&spender, spend, &coins, &me).await?;
        self.deliver(
            spend,
            Pending {
                txid: String::new(),
                kind: PendingKind::Sats,
                to: to.to_hex_string(),
                asset: 0,
                sats,
                fee: 0,
                spent: vec![],
                tip_event: None,
                hand_root: None,
                at: 0,
            },
        )
        .await
    }

    /// Provision a member or an agent: the chain's asset on a carrier and
    /// sats for their fees, in one transaction.
    pub async fn provision(
        &self,
        auth: &AuthStore,
        to: ScriptBuf,
        units: u64,
        sats: u64,
    ) -> Result<String, String> {
        let (snap, spender, me) = self.ready(auth)?;
        if to == me {
            return Err("That is your own wallet.".into());
        }
        let coins = snap.coins(&me, &self.held());
        let spend = spender
            .build(|signer| {
                chain::build_provision(&snap, &coins, signer, &to, units, sats, self.ticker())
            })
            .map_err(|e| match e {
                chain::ProvisionError::Wallet(w) => explain(w, self.ticker()),
                chain::ProvisionError::Plain(m) => m,
            })?;
        let spend = self.signed(&spender, spend, &coins, &me).await?;
        self.deliver(
            spend,
            Pending {
                txid: String::new(),
                kind: PendingKind::Provision,
                to: to.to_hex_string(),
                asset: units,
                sats,
                fee: 0,
                spent: vec![],
                tip_event: None,
                hand_root: None,
                at: 0,
            },
        )
        .await
    }

    /// Ask this chain's faucet for a starter pack (kind 23501). Signed with a
    /// throwaway key: the request names only the chain and the address to pay.
    /// Refused, with nothing published, for a chain whose pin has no faucet
    /// ([`chain::faucet_refusal`]): nobody would answer it.
    pub async fn request_faucet(&self, pubkey_hex: &str) -> Result<usize, String> {
        if let Some(refusal) = chain::faucet_refusal(self.pin(), self.ticker()) {
            return Err(refusal);
        }
        let address =
            chain::address_of(self.pin(), pubkey_hex).ok_or("No wallet address for this key.")?;
        let secret = random_32().ok_or("This browser has no secure random source.")?;
        let signer = SecretKeySigner::from_bytes(&secret).map_err(|e| e.to_string())?;
        let ev = sign_faucet_request(&signer, self.profile.id, &address, now_secs())
            .map_err(|e| e.to_string())?;
        let json = serde_json::to_string(&ev).map_err(|e| e.to_string())?;
        let (ok, _) = relays::publish_all(&self.profile.relays, &json, &ev.id).await;
        if ok == 0 {
            return Err("No relay took the request. Try again in a moment.".into());
        }
        self.arm_refresh_for_faucet();
        Ok(ok)
    }

    fn arm_refresh_for_faucet(&self) {
        let store = *self;
        for delay in [30_000, 90_000] {
            gloo::timers::callback::Timeout::new(delay, move || store.reload()).forget();
        }
    }
}

/// Wallet errors in words a member can act on; `ticker` names the asset.
pub fn explain(e: sidestr_wallet::Error, ticker: &str) -> String {
    use sidestr_wallet::Error as E;
    match e {
        E::Insufficient { have, need } => format!(
            "Not enough sats for this and its fee: you have {have}, it needs {need}. Transfers cost a small fee in sats."
        ),
        E::InsufficientForFee { fee, .. } => {
            format!("Not enough sats left for the fee ({fee} sats).")
        }
        E::Asset(m) if m.starts_with("holds ") => format!(
            "Not enough {ticker}: you hold {}.",
            m["holds ".len()..].replace("of the asset,", &format!("{ticker},"))
        ),
        E::Dust { min, .. } => format!("The smallest payment is {min} sats."),
        E::BadDestination(_) => "That is not a wallet address.".into(),
        E::BadAmount => "Enter an amount above zero.".into(),
        other => other.to_string(),
    }
}

/// The change a member's unmined transfers return to them: what the coins
/// they spend carry (`all` less `free`) beyond what the transfers send.
fn incoming_units(all: u64, free: u64, sent: u64) -> u64 {
    all.saturating_sub(free).saturating_sub(sent)
}

/// `total` with the tips among `pending` that pay the author of `event_id`.
fn with_pending_tips(
    mut total: TipTotal,
    pending: &[Pending],
    event_id: &str,
    author_pubkey: &str,
) -> TipTotal {
    let Some(author) = chain::script_of(author_pubkey).map(|s| s.to_hex_string()) else {
        return total;
    };
    for p in pending {
        let on_post = p.tip_event.as_deref();
        if on_post.is_some_and(|e| e.eq_ignore_ascii_case(event_id))
            && p.to.eq_ignore_ascii_case(&author)
        {
            total.asset += p.asset;
            total.count += 1;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    #[test]
    fn change_from_an_unmined_transfer_is_incoming() {
        // one coin of 49_900 spent to pay 2: 49_898 comes back
        assert_eq!(incoming_units(49_900, 0, 2), 49_898);
        // nothing pending: nothing incoming
        assert_eq!(incoming_units(500, 500, 0), 0);
        // a stale pending entry never makes the count go negative
        assert_eq!(incoming_units(10, 10, 5), 0);
    }

    use super::*;

    /// A tip not mined yet counts by the same rule as one that is.
    #[test]
    fn a_pending_tip_counts_only_when_it_pays_the_post_s_author() {
        let (author, other, post) = ("ab".repeat(32), "cd".repeat(32), "ef".repeat(32));
        let sent = |to: &str, tip_event: Option<&String>| Pending {
            txid: "00".repeat(32),
            kind: PendingKind::Tip,
            to: chain::script_of(to).unwrap().to_hex_string(),
            asset: 5,
            sats: 0,
            fee: 0,
            spent: vec![],
            tip_event: tip_event.cloned(),
            hand_root: None,
            at: 0,
        };
        let on_chain = TipTotal { asset: 7, count: 1 };
        let total = |p: &[Pending]| with_pending_tips(on_chain, p, &post, &author);
        let two = TipTotal {
            asset: 12,
            count: 2,
        };
        assert_eq!(total(&[sent(&author, Some(&post))]), two);
        assert_eq!(total(&[sent(&other, Some(&post))]), on_chain);
        assert_eq!(total(&[sent(&author, Some(&other))]), on_chain);
        assert_eq!(total(&[sent(&author, None)]), on_chain);
        assert_eq!(
            with_pending_tips(on_chain, &[sent(&author, Some(&post))], &post, "no key"),
            on_chain
        );
    }

    #[test]
    fn pending_lists_are_kept_per_chain() {
        let me = "ab".repeat(32);
        let a = pending_key(chain::CHAIN_ID, &me);
        let b = pending_key(chain::TXBT4_CHAIN_ID, &me);
        assert_ne!(a, b);
        assert!(a.contains("sidestr:dreamlab.") && b.contains("sidestr:dreamlab-txbt4."));
        // only dreamlab inherits the list kept before there were two chains
        assert_eq!(
            legacy_pending_key(chain::CHAIN_ID, &me),
            Some(format!("sidestr.pending.{me}"))
        );
        assert_eq!(legacy_pending_key(chain::TXBT4_CHAIN_ID, &me), None);
        assert_ne!(legacy_pending_key(chain::CHAIN_ID, &me), Some(a.clone()));
        // the testnet5 chain has its own list and inherits nothing
        let c = pending_key(chain::TBTC5_CHAIN_ID, &me);
        assert!(c != a && c != b && c.contains("sidestr:dream."));
        assert_eq!(legacy_pending_key(chain::TBTC5_CHAIN_ID, &me), None);
    }

    /// A transfer whose coin another mined transaction spent can never
    /// land and stops counting as paid; an unknown coin and a fresh one keep
    /// it pending, and the chain showing it ends it.
    #[test]
    fn a_pending_transfer_whose_coin_was_spent_elsewhere_is_dropped() {
        let snap = chain::replay(
            &chain::DREAMLAB,
            None,
            include_bytes!("testdata/blocks.dat"),
            None,
        )
        .unwrap();
        // a coin the chain created and has since spent
        let spent = snap
            .txs
            .iter()
            .flat_map(|t| {
                (0..t.outs.len() as u32).map(move |v| OutPoint::new(t.txid.parse().unwrap(), v))
            })
            .find(|op| !snap.unspent(op))
            .expect("the test chain spends some coin");
        let unspent = *snap.state.utxo().keys().next().unwrap();
        let unknown = OutPoint::new("11".repeat(32).parse::<Txid>().unwrap(), 0);
        let now = 1_000_000;
        let p = |coin: OutPoint, txid: &str, at: u64| Pending {
            txid: txid.into(),
            kind: PendingKind::Asset,
            to: "5120".into(),
            asset: 2,
            sats: 0,
            fee: 507,
            spent: vec![coin.to_string()],
            tip_event: None,
            hand_root: Some("ab".repeat(32)),
            at,
        };
        let mine = "22".repeat(32);
        assert_eq!(fate(&p(spent, &mine, now), &snap, now), Fate::Refused);
        assert_eq!(fate(&p(unspent, &mine, now), &snap, now), Fate::Waiting);
        assert_eq!(fate(&p(unknown, &mine, now), &snap, now), Fate::Waiting);
        let old = now - PENDING_TTL - 1;
        assert_eq!(fate(&p(unspent, &mine, old), &snap, now), Fate::Expired);
        let shown = snap.txs.last().unwrap().txid.clone();
        assert_eq!(fate(&p(unspent, &shown, now), &snap, now), Fate::Mined);
    }

    /// A pending list saved before ADR-2021 still reads.
    #[test]
    fn a_pending_list_from_before_two_chains_still_reads() {
        let old = r#"[{"txid":"t","kind":"dream","to":"5120","dream":40,"sats":0,"fee":200,"spent":[],"at":1}]"#;
        let list: Vec<Pending> = serde_json::from_str(old).unwrap();
        assert_eq!(list[0].kind, PendingKind::Asset);
        assert_eq!(list[0].asset, 40);
        let again = serde_json::to_string(&list).unwrap();
        assert!(again.contains(r#""kind":"asset""#) && again.contains(r#""asset":40"#));
    }

    #[test]
    fn errors_name_the_chains_asset() {
        let e = explain(
            // sidestr-wallet 0.5.3 asset.rs: "holds {have} of the asset, {n} asked"
            sidestr_wallet::Error::Asset("holds 3 of the asset, 5 asked".into()),
            "BLAKES7",
        );
        assert_eq!(e, "Not enough BLAKES7: you hold 3 BLAKES7, 5 asked.");
    }
}
