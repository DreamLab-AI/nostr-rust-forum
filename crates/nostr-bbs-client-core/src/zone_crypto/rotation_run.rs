//! Rotation registry, async shell (ADR-2040).
//!
//! The endpoint calls ([`RotationStore`]) and the rotation itself
//! ([`run_rotation`]) around the pure decisions in [`super::rotation`]. Nothing
//! here runs unless the client flag is on and a probe has found the relay's
//! registry on. Only a `404` turns it off for the session; any other failure
//! leaves it unresolved and is retried (see [`RotationStore::probe_admin`] and
//! [`RotationStore::resolve_gate`]).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use serde_json::json;
use wasm_bindgen_futures::spawn_local;

use super::auto_grant::{report_summary, send_grants, GrantReport, OnRecorded, ZoneRule};
use super::keyset::{floor_mint, plan_mint, MintPlan};
use super::rotation::{
    self as rot, fan_out, parse_admin_list, parse_admin_probe, parse_claim, parse_complete,
    parse_dismiss, parse_heartbeat, parse_member_probe, CallError, ClaimInfo, ClaimReply,
    ClaimWatch, CompleteReply, Discharge, DischargeInput, DismissReply, HeldKey, RotationState,
};
use super::store::{channel_zone, ZoneKeyStore};
use super::ZoneKey;
use crate::auth::nip98::{
    fetch_with_nip98_get_signer, fetch_with_nip98_post_signer, Nip98ClientError,
};
use crate::relay::RelayConnection;
use crate::stores::channels::ChannelStore;

fn now_ms() -> f64 {
    js_sys::Date::now()
}

fn now_secs() -> u64 {
    (now_ms() / 1000.0) as u64
}

/// Resolve after `ms` milliseconds.
async fn sleep_ms(ms: u32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(win) = web_sys::window() {
            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms as i32);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

fn api(path: &str) -> String {
    format!("{}{}", crate::utils::relay_url::relay_api_base(), path)
}

fn call_error(e: Nip98ClientError) -> CallError {
    match e {
        Nip98ClientError::HttpStatus(status) => CallError {
            status: Some(status),
            body: String::new(),
        },
        Nip98ClientError::ServerError(s) => CallError::from_server_text(&s),
        other => CallError {
            status: None,
            body: other.to_string(),
        },
    }
}

/// `GET` through the admin tabs' NIP-98 helper.
async fn get(path: &str, signer: &dyn Signer) -> Result<String, CallError> {
    fetch_with_nip98_get_signer(&api(path), signer)
        .await
        .map_err(call_error)
}

/// `POST` a JSON body through the admin tabs' NIP-98 helper.
async fn post(
    path: &str,
    body: &serde_json::Value,
    signer: &dyn Signer,
) -> Result<String, CallError> {
    fetch_with_nip98_post_signer(&api(path), &body.to_string(), signer)
        .await
        .map_err(call_error)
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// The answer of [`RotationStore::resolve_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// What to do about the registry.
    pub gate: rot::Gate,
    /// The admin list was read by this very call, so the zone entries are
    /// current and need no further refresh.
    pub fresh: bool,
}

/// What this session knows about the relay's rotation registry. Off until a
/// probe says otherwise.
#[derive(Clone, Copy)]
pub struct RotationStore {
    state: RwSignal<RotationState>,
}

/// Provide the store to the component tree (call once, in `App`).
pub fn provide_rotation_store() -> RotationStore {
    let store = RotationStore {
        state: RwSignal::new(RotationState::default()),
    };
    provide_context(store);
    // A different sign-in starts with nothing known: another identity's debts,
    // exclusions and probe results never carry over.
    let auth = crate::auth::use_auth();
    Effect::new(move |_| {
        let me = auth.state().with(|s| s.pubkey.clone());
        let me = me.filter(|p| !p.is_empty());
        // Only on a real change: an update notifies every reader.
        if store.state.with_untracked(|s| s.owner != me) {
            store.state.update(|s| s.switch_owner(me.as_deref()));
        }
    });
    store
}

/// The store, if provided.
pub fn try_use_rotation_store() -> Option<RotationStore> {
    use_context::<RotationStore>()
}

impl RotationStore {
    /// The state, for reactive views.
    pub fn state(&self) -> RwSignal<RotationState> {
        self.state
    }

    /// Whether the admin endpoints are known to be on (untracked).
    pub fn admin_on(&self) -> bool {
        self.state.with_untracked(RotationState::admin_on)
    }

    /// Whether the admin endpoints are known to be on (tracked).
    pub fn admin_on_tracked(&self) -> bool {
        self.state.with(RotationState::admin_on)
    }

    /// Whether the admin probe has been made for `owner` this sign-in.
    pub fn admin_probed(&self, owner: &str) -> bool {
        self.state
            .with_untracked(|s| s.owner.as_deref() == Some(owner) && s.admin != rot::Probe::Unknown)
    }

    /// Pubkeys to leave out of every grant, by zone (empty while off).
    pub fn removed_snapshot(&self) -> HashMap<String, HashSet<String>> {
        self.state.with_untracked(RotationState::excluded_by_zone)
    }

    /// Whether readers of `zone` should be told a rotation is pending (tracked).
    pub fn zone_pending(&self, zone: &str) -> bool {
        self.state.with(|s| s.zone_pending(zone))
    }

    /// Remember why `zone` was not rotated automatically.
    pub fn note(&self, zone: &str, text: String) {
        let _ = self.state.try_update(|s| {
            s.notes.insert(zone.to_string(), text);
        });
    }

    /// Forget the note for `zone`.
    pub fn clear_note(&self, zone: &str) {
        let _ = self.state.try_update(|s| {
            s.notes.remove(zone);
        });
    }

    /// The gate for `owner` (untracked): [`rot::Gate::Legacy`] whenever the
    /// client flag is off, whatever the state.
    pub fn gate(&self, owner: &str) -> rot::Gate {
        let flag = super::inbox_key::zone_rotation_enabled();
        let unknown = rot::registry_gate(flag, rot::Probe::Unknown);
        self.state
            .try_with_untracked(|s| {
                if s.owner.as_deref() == Some(owner) {
                    rot::registry_gate(flag, s.admin)
                } else {
                    unknown
                }
            })
            .unwrap_or(unknown)
    }

    /// One `GET /api/admin/zone-rotation` if the probe is unsettled and none is
    /// under way (and, unless `explicit`, its backoff has passed). Returns
    /// whether a request was made.
    async fn admin_attempt(&self, signer: &dyn Signer, owner: &str, explicit: bool) -> bool {
        let begin = self
            .state
            .try_update(|s| {
                s.switch_owner(Some(owner));
                s.begin_admin_probe(now_ms(), explicit)
            })
            .unwrap_or(false);
        if !begin {
            return false;
        }
        let r = parse_admin_probe(get(rot::PATH_LIST, signer).await);
        let _ = self.state.try_update(|s| {
            if s.owner.as_deref() == Some(owner) {
                s.finish_admin_probe(r);
            }
        });
        true
    }

    /// The admin probe, made at sign-in and when the Encryption tab opens.
    /// Only with the client flag on (`ZONE_ROTATION_ENABLED`); with it off this
    /// returns at once and sends nothing.
    ///
    /// One attempt is awaited, so a caller that reads the state next sees its
    /// answer. A `404` turns the registry off for the session; anything else
    /// leaves it unresolved, and with `retry` the attempt is repeated in the
    /// background (at most [`rot::PROBE_RETRIES`] times, with a growing delay).
    /// `retry` is for a signer that does not prompt: every attempt is a
    /// signature.
    pub async fn probe_admin(&self, signer: Rc<dyn Signer>, owner: &str, retry: bool) {
        if !super::inbox_key::zone_rotation_enabled() {
            return;
        }
        self.admin_attempt(&*signer, owner, false).await;
        if retry && self.gate(owner) == rot::Gate::Unresolved {
            let (this, owner) = (*self, owner.to_string());
            spawn_local(async move {
                for failures in 1..=rot::PROBE_RETRIES {
                    sleep_ms(rot::probe_backoff_ms(failures) as u32).await;
                    if this.gate(&owner) != rot::Gate::Unresolved {
                        return;
                    }
                    this.admin_attempt(&*signer, &owner, false).await;
                }
            });
        }
    }

    /// What the admin's action should do about the registry. With the client
    /// flag off: [`rot::Gate::Legacy`] at once, with no request and no state
    /// touched. Otherwise, when the probe has not settled, make one attempt now
    /// (waiting out one already under way) and answer from it:
    /// [`rot::Gate::Unresolved`] means the caller must refuse rather than mint
    /// or grant without the registry's exclusions.
    pub async fn resolve_gate(&self, signer: &dyn Signer, owner: &str) -> Resolved {
        if !super::inbox_key::zone_rotation_enabled() {
            return Resolved {
                gate: rot::Gate::Legacy,
                fresh: false,
            };
        }
        let mut fresh = false;
        if self.gate(owner) == rot::Gate::Unresolved {
            if self.admin_attempt(signer, owner, true).await {
                fresh = true;
            } else {
                // Another attempt is under way: wait for it (bounded), and if
                // the state is still unsettled and nothing is under way, ask.
                for _ in 0..40 {
                    let busy = self
                        .state
                        .try_with_untracked(|s| s.admin_probing(now_ms()))
                        .unwrap_or(false);
                    if !busy {
                        break;
                    }
                    sleep_ms(250).await;
                }
                if self.gate(owner) == rot::Gate::Unresolved
                    && self.admin_attempt(signer, owner, true).await
                {
                    fresh = true;
                }
            }
        }
        let gate = self.gate(owner);
        Resolved {
            gate,
            fresh: fresh && gate == rot::Gate::Registry,
        }
    }

    /// The member probe, `GET /api/zone-rotation/pending`: one attempt, not at
    /// all once the admin probe has settled. A `404` is final; anything else is
    /// asked again by a later call, after a backoff.
    pub async fn probe_member(&self, signer: &dyn Signer, owner: &str) {
        if !super::inbox_key::zone_rotation_enabled() {
            return;
        }
        let begin = self
            .state
            .try_update(|s| {
                s.switch_owner(Some(owner));
                s.begin_member_probe(now_ms(), false)
            })
            .unwrap_or(false);
        if !begin {
            return;
        }
        let r = parse_member_probe(get(rot::PATH_PENDING, signer).await);
        let _ = self.state.try_update(|s| {
            if s.owner.as_deref() == Some(owner) {
                s.finish_member_probe(r);
            }
        });
    }

    /// Adopt a pending key of `zone` that the relay's last list shows as the
    /// zone's latest complete epoch: the completion went through and only its
    /// reply was lost. Marks it delivered and returns its epoch. Needs this
    /// admin's own grant in the ledger as well; grants nothing.
    pub async fn adopt_completed(&self, keys: ZoneKeyStore, me: &str, zone: &str) -> Option<u32> {
        if !self.admin_on() {
            return None;
        }
        let entry = self
            .state
            .try_with_untracked(|s| s.zone(zone).cloned())
            .flatten();
        let held = held_keys(keys, zone);
        let key = rot::completed_pending(entry.as_ref(), &held)?.clone();
        if !keys
            .grants_sent(zone, key.epoch)
            .await
            .contains(&me.to_ascii_lowercase())
        {
            return None;
        }
        keys.mark_delivered(me, zone, key.epoch, &key.pubkey);
        Some(key.epoch)
    }

    /// Ask the relay whether a pending rotation key's completion already went
    /// through, for a zone the admin list no longer shows (a cleared debt drops
    /// the zone from the list, so [`Self::adopt_completed`] cannot see it).
    ///
    /// Repeats the `complete` call: the relay answers `200` to the admin who
    /// completed that epoch and `409` otherwise. The caller must have checked
    /// that the zone has no claim, so the call can only confirm, never finish
    /// an unfinished rotation. Needs this admin's own grant in the ledger;
    /// marks the key delivered and returns true on confirmation.
    pub async fn confirm_completed(
        &self,
        signer: &dyn Signer,
        keys: ZoneKeyStore,
        me: &str,
        zone: &str,
        epoch: u32,
        pubkey: &str,
    ) -> bool {
        if !self.admin_on() {
            return false;
        }
        if !keys
            .grants_sent(zone, epoch)
            .await
            .contains(&me.to_ascii_lowercase())
        {
            return false;
        }
        if !matches!(
            complete_call(signer, zone, epoch).await,
            Ok(CompleteReply::Done { .. })
        ) {
            return false;
        }
        keys.mark_delivered(me, zone, epoch, pubkey);
        true
    }

    /// Re-read the admin list after this admin's own action, or on request.
    /// No request is made while the registry is off.
    pub async fn refresh(&self, signer: &dyn Signer) -> Result<(), String> {
        if !self.admin_on() {
            return Ok(());
        }
        let list = parse_admin_list(get(rot::PATH_LIST, signer).await)?;
        let _ = self.state.try_update(|s| s.set_zones(list));
        Ok(())
    }

    /// `POST /api/admin/zone-rotation/dismiss`, then refresh.
    pub async fn dismiss(
        &self,
        signer: &dyn Signer,
        zone: &str,
        seq: u64,
        reason: &str,
    ) -> Result<DismissReply, String> {
        let body = json!({ "zone": zone, "seq": seq, "reason": reason });
        let reply = parse_dismiss(post(rot::PATH_DISMISS, &body, signer).await)?;
        let _ = self.refresh(signer).await;
        Ok(reply)
    }
}

// ---------------------------------------------------------------------------
// Endpoint calls
// ---------------------------------------------------------------------------

async fn claim_call(
    signer: &dyn Signer,
    zone: &str,
    epoch_pubkey: &str,
    floor_epoch: u32,
) -> Result<ClaimReply, String> {
    let body = json!({ "zone": zone, "epoch_pubkey": epoch_pubkey, "floor_epoch": floor_epoch });
    parse_claim(post(rot::PATH_CLAIM, &body, signer).await)
}

async fn complete_call(
    signer: &dyn Signer,
    zone: &str,
    epoch: u32,
) -> Result<CompleteReply, String> {
    let body = json!({ "zone": zone, "epoch": epoch });
    parse_complete(post(rot::PATH_COMPLETE, &body, signer).await)
}

// ---------------------------------------------------------------------------
// Deciding to rotate
// ---------------------------------------------------------------------------

/// Where `plan_mint` stands for `rule`, read without tracking: the same
/// inputs the Encryption card uses for Create and Rotate.
pub fn mint_plan_untracked(
    keys: ZoneKeyStore,
    channels: ChannelStore,
    rule: &ZoneRule,
    me: &str,
) -> MintPlan {
    let zone_id = &rule.id;
    let seen: Vec<(u32, String)> = keys.epochs_seen.with_untracked(|m| {
        m.iter()
            .filter(|((z, channel), _)| {
                z == zone_id
                    && channel_zone(channels, channel).is_some_and(|(cz, _, _)| &cz == zone_id)
            })
            .flat_map(|(_, epochs)| epochs.iter().map(|(e, id)| (*e, id.clone())))
            .collect()
    });
    let held_latest = keys.all_for_zone(zone_id).iter().map(|k| k.epoch).max();
    let ready = channels.msg_eose_received.get_untracked() && keys.ready_for(Some(me));
    floor_mint(
        plan_mint(
            zone_id,
            held_latest,
            &keys.device_epochs_for(zone_id),
            &seen,
            ready,
        ),
        rule.history_from_epoch,
    )
}

/// The keys held for a zone, reduced for [`rot::resume_decision`].
pub fn held_keys(keys: ZoneKeyStore, zone: &str) -> Vec<HeldKey> {
    keys.all_for_zone(zone)
        .into_iter()
        .map(|k| HeldKey {
            epoch: k.epoch,
            pubkey: k.pubkey,
            pending_delivery: k.pending_delivery,
        })
        .collect()
}

/// The automatic-discharge decision for `rule`, from the store's current
/// state and this device's keys.
pub fn decide_zone(
    rotation: RotationStore,
    keys: ZoneKeyStore,
    channels: ChannelStore,
    rule: &ZoneRule,
    me: &str,
    extension: bool,
) -> Discharge {
    let Some(zone) = rotation.state.with_untracked(|s| s.zone(&rule.id).cloned()) else {
        return Discharge::Skip(rot::Skip::NoDebt);
    };
    let held = held_keys(keys, &rule.id);
    let held_latest = held.iter().map(|k| k.epoch).max();
    let unheld = keys.unheld_epochs(&rule.id);
    let mint = mint_plan_untracked(keys, channels, rule, me);
    rot::discharge_decision(&DischargeInput {
        me,
        zone: &zone,
        extension,
        held_latest,
        unheld_epochs: &unheld,
        held: &held,
        mint: &mint,
    })
}

// ---------------------------------------------------------------------------
// The rotation
// ---------------------------------------------------------------------------

/// Everything a rotation needs, prepared and confirmed by the caller.
pub struct RotateJob {
    /// The zone-key store.
    pub store: ZoneKeyStore,
    /// The relay connection grants go out on.
    pub relay: RelayConnection,
    /// This admin's signer.
    pub signer: Rc<dyn Signer>,
    /// The registry state, refreshed once the rotation ends.
    pub rotation: RotationStore,
    /// The signed-in admin.
    pub me: String,
    /// The zone.
    pub rule: ZoneRule,
    /// The new key (`pending_delivery` set), or the held key being resumed.
    /// Its epoch is replaced by the relay's.
    pub key: ZoneKey,
    /// `key` is already stored here: resume rather than store it again.
    pub resumed: bool,
    /// The floor to claim with (see [`rot::claim_floor`]).
    pub floor_epoch: u32,
    /// Who should receive the key: this admin's gate-approved targets.
    pub recipients: Vec<String>,
    /// Pubkeys of the roster's admins.
    pub admins: HashSet<String>,
    /// Called after each grant the relay accepts and the ledger records.
    pub on_recorded: OnRecorded,
}

/// How a rotation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotateOutcome {
    /// Every grant landed, the relay was told, and the key is in use.
    Completed {
        /// The registered epoch.
        epoch: u32,
        /// The debt is cleared (false: a later removal arrived).
        cleared: bool,
        /// What the grants did.
        report: GrantReport,
        /// The relay cut the removed list short, so not everyone removed was
        /// left out by name.
        removed_truncated: bool,
    },
    /// Some grant did not land (or the key did not reach this admin's own
    /// account), so the relay was not told. The key stays pending here and a
    /// further Rotate resumes the same epoch.
    Undelivered {
        /// The registered epoch.
        epoch: u32,
        /// What the grants did.
        report: GrantReport,
        /// See [`RotateOutcome::Completed`].
        removed_truncated: bool,
    },
    /// Another admin holds the claim; nothing was minted.
    Held(ClaimInfo),
    /// This admin's own live claim, made with a different key (another device
    /// or an earlier attempt), holds the zone; nothing was minted or granted.
    OwnClaim(ClaimInfo),
    /// The relay refused the claim.
    Refused(String),
    /// The claim or the completion could not be decided; nothing more was sent.
    Failed(String),
    /// The claim was lost mid-run; granting stopped.
    Lost {
        /// The registered epoch.
        epoch: u32,
        /// What the grants did before it stopped.
        report: GrantReport,
        /// See [`RotateOutcome::Completed`].
        removed_truncated: bool,
    },
    /// The relay assigned a different epoch than the key being resumed.
    EpochMismatch {
        /// Epoch of the key held here.
        held: u32,
        /// Epoch the relay assigned.
        assigned: u32,
    },
}

impl RotateOutcome {
    /// Whether the admin needs to do something about the outcome.
    pub fn is_problem(&self) -> bool {
        !matches!(self, RotateOutcome::Completed { cleared: true, .. })
    }

    /// Whether the relay cut the removed list short for this rotation.
    pub fn removed_truncated(&self) -> bool {
        matches!(
            self,
            RotateOutcome::Completed {
                removed_truncated: true,
                ..
            } | RotateOutcome::Undelivered {
                removed_truncated: true,
                ..
            } | RotateOutcome::Lost {
                removed_truncated: true,
                ..
            }
        )
    }

    /// The outcome in words for `zone`, with a warning when the removed list
    /// was cut short.
    pub fn message(&self, zone: &str) -> String {
        let text = self.base_message(zone);
        if self.removed_truncated() {
            format!("{text} {}", rot::TRUNCATION_WARNING)
        } else {
            text
        }
    }

    fn base_message(&self, zone: &str) -> String {
        match self {
            RotateOutcome::Completed {
                epoch,
                cleared,
                report,
                ..
            } => {
                let sent = report_summary(report).map(|s| s.text).unwrap_or_default();
                let tail = if *cleared {
                    "The rotation owed for this zone is done."
                } else {
                    "Another removal arrived meanwhile, so a further rotation is owed."
                };
                format!("Zone {zone} rotated to key epoch {epoch}. {sent} {tail}")
                    .replace("  ", " ")
            }
            RotateOutcome::Undelivered { epoch, report, .. } => format!(
                "Key epoch {epoch} of zone {zone} did not reach everyone, so it is not in use \
                 yet. {} Rotate again to finish: it resumes this epoch.",
                report_summary(report).map(|s| s.text).unwrap_or_default()
            ),
            RotateOutcome::Held(c) => format!(
                "Zone {zone} is being rotated by {}\u{2026} since {}. Nothing was created.",
                c.claimed_by.get(..8).unwrap_or(&c.claimed_by),
                rot::utc_minute(c.claimed_at)
            ),
            RotateOutcome::OwnClaim(c) => format!(
                "Zone {zone} is already being rotated under your own name since {}, from another \
                 device or an earlier attempt here. Nothing was created or granted. Wait about 90 \
                 seconds, then reopen the Encryption tab.",
                rot::utc_minute(c.claimed_at)
            ),
            RotateOutcome::Refused(why) => format!("The relay refused to rotate {zone}: {why}"),
            RotateOutcome::Failed(why) => format!("Zone {zone} was not rotated: {why}"),
            RotateOutcome::Lost { epoch, report, .. } => format!(
                "The rotation of zone {zone} to key epoch {epoch} was taken over or abandoned, \
                 so granting stopped after {} grant(s). The key is not in use. Check the \
                 Encryption tab, then rotate again.",
                report.accepted
            ),
            RotateOutcome::EpochMismatch { held, assigned } => format!(
                "Zone {zone}: the relay assigned epoch {assigned}, but the unfinished key here is \
                 epoch {held}. Nothing was sent. The relay's claim for epoch {assigned} stays open \
                 for about 90 seconds; after that, rotate again to start a new epoch."
            ),
        }
    }
}

/// Add two stage reports (their member sets are disjoint).
pub fn add_reports(a: GrantReport, b: GrantReport) -> GrantReport {
    GrantReport {
        accepted: a.accepted + b.accepted,
        rejected: a.rejected + b.rejected,
        unconfirmed: a.unconfirmed + b.unconfirmed,
        failed: a.failed + b.failed,
        withheld: a.withheld + b.withheld,
        members: a.members + b.members,
    }
}

/// Run a rotation through the registry, in ADR-2040 decision 5's order:
/// claim; persist the new key here; grant it to this admin and the other
/// admins; grant it to members, a chunk at a time with the claim checked
/// between chunks; report completion; and only then use the key.
///
/// A heartbeat goes out every 30 s meanwhile. A lost claim (a `409`, or no
/// accepted heartbeat for 75 s) stops the granting. A key that did not reach
/// everyone is not reported complete and stays pending, so the next Rotate
/// resumes it (the grant ledger skips what was already sent).
pub async fn run_rotation(job: RotateJob) -> RotateOutcome {
    let RotateJob {
        store,
        relay,
        signer,
        rotation,
        me,
        rule,
        mut key,
        resumed,
        floor_epoch,
        recipients,
        admins,
        on_recorded,
    } = job;
    let zone = rule.id.clone();

    // 1. Claim. A 409 means the zone is held, by someone else or by this admin
    // under another key: mint and grant nothing.
    let (epoch, removed, removed_truncated) =
        match claim_call(&*signer, &zone, &key.pubkey, floor_epoch).await {
            Ok(ClaimReply::Granted {
                epoch,
                removed,
                removed_truncated,
                ..
            }) => (epoch, removed, removed_truncated),
            Ok(ClaimReply::Held(c)) if rot::is_own_claim(&me, &c) => {
                return RotateOutcome::OwnClaim(c)
            }
            Ok(ClaimReply::Held(c)) => return RotateOutcome::Held(c),
            Ok(ClaimReply::Refused(why)) => return RotateOutcome::Refused(why),
            Err(e) => return RotateOutcome::Failed(e),
        };
    // A claim the relay granted for an epoch this key cannot serve is left to
    // lapse (about 90 s): the registry offers no way to release it, and
    // completing or dismissing would be wrong. No heartbeat has been started
    // yet (step 3 below), so nothing keeps it alive.
    if resumed && epoch != key.epoch {
        return RotateOutcome::EpochMismatch {
            held: key.epoch,
            assigned: epoch,
        };
    }
    key.epoch = epoch;

    // The claim's removed list joins the state's, whatever the roster says.
    let removed: HashSet<String> = removed.into_iter().collect();
    let _ = rotation.state.try_update(|s| {
        if let Some(z) = s.zones.iter_mut().find(|z| z.zone == zone) {
            for pk in &removed {
                if !z.removed.iter().any(|r| r.pubkey.eq_ignore_ascii_case(pk)) {
                    z.removed.push(rot::Removed {
                        pubkey: pk.clone(),
                        removed_at: now_secs(),
                        reason: String::new(),
                    });
                }
            }
        }
    });
    let recipients = rot::without_excluded(recipients, Some(&removed));

    // 2. Persist the key before any grant leaves.
    if !resumed {
        if let Err(why) = store.insert_local(key.clone()).await {
            return RotateOutcome::Failed(why);
        }
    }

    // 3. Keep the claim alive while grants go out.
    let watch = Rc::new(RefCell::new(ClaimWatch::new(now_ms())));
    let stop = Rc::new(Cell::new(false));
    {
        let (signer, watch, stop, zone) =
            (signer.clone(), watch.clone(), stop.clone(), zone.clone());
        spawn_local(async move {
            loop {
                sleep_ms(rot::HEARTBEAT_EVERY_MS).await;
                if stop.get() {
                    break;
                }
                let body = json!({ "zone": zone, "epoch": epoch });
                let reply = parse_heartbeat(post(rot::PATH_HEARTBEAT, &body, &*signer).await);
                if stop.get() {
                    break;
                }
                watch.borrow_mut().record(&reply, now_ms());
                // Lost (a 409, or a 403 for a demoted admin): nothing left to keep alive.
                if reply == rot::HeartbeatReply::Lost {
                    break;
                }
            }
        });
    }
    let finish = |outcome: RotateOutcome| {
        stop.set(true);
        outcome
    };

    // 4. Grants: this admin and the other admins, then members in chunks.
    let already = store.grants_sent(&zone, epoch).await;
    let self_ok = Rc::new(Cell::new(already.contains(&me.to_ascii_lowercase())));
    let recorded: OnRecorded = {
        let (me, self_ok, inner) = (me.to_ascii_lowercase(), self_ok.clone(), on_recorded);
        Rc::new(move |k: &ZoneKey, pk: &str| {
            if pk.eq_ignore_ascii_case(&me) {
                self_ok.set(true);
            }
            inner(k, pk);
        })
    };
    let order = fan_out(&recipients, &me, &admins, rot::MEMBER_CHUNK);
    let stages = std::iter::once(order.admins).chain(order.members);
    let mut report = GrantReport::default();
    for stage in stages {
        if watch.borrow().is_lost(now_ms()) {
            return finish(RotateOutcome::Lost {
                epoch,
                report,
                removed_truncated,
            });
        }
        let todo: Vec<String> = stage
            .into_iter()
            .filter(|pk| !already.contains(pk))
            .collect();
        if todo.is_empty() {
            continue;
        }
        let r = send_grants(
            store,
            &relay,
            &*signer,
            vec![(key.clone(), todo)],
            recorded.clone(),
        )
        .await;
        report = add_reports(report, r);
    }
    if watch.borrow().is_lost(now_ms()) {
        return finish(RotateOutcome::Lost {
            epoch,
            report,
            removed_truncated,
        });
    }
    if !self_ok.get() || report.problems() > 0 {
        return finish(RotateOutcome::Undelivered {
            epoch,
            report,
            removed_truncated,
        });
    }

    // 5. Tell the relay, then use the key.
    let outcome = match complete_call(&*signer, &zone, epoch).await {
        Ok(CompleteReply::Done { cleared, .. }) => {
            store.mark_delivered(&me, &zone, epoch, &key.pubkey);
            RotateOutcome::Completed {
                epoch,
                cleared,
                report,
                removed_truncated,
            }
        }
        // The relay did not apply it: never mark the key delivered.
        Ok(CompleteReply::Lost) => RotateOutcome::Lost {
            epoch,
            report,
            removed_truncated,
        },
        // The reply may have been lost after the relay committed: the key is
        // kept pending, and reopening the tab adopts it if the relay lists
        // this epoch as complete (`RotationStore::adopt_completed`).
        Err(e) => RotateOutcome::Failed(rot::complete_failure_text(&e)),
    };
    stop.set(true);
    let _ = rotation.refresh(&*signer).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(accepted: usize, failed: usize) -> GrantReport {
        GrantReport {
            accepted,
            failed,
            members: accepted,
            ..GrantReport::default()
        }
    }

    #[test]
    fn stage_reports_add_up() {
        let r = add_reports(report(3, 1), report(5, 0));
        assert_eq!(
            (r.accepted, r.failed, r.members, r.problems()),
            (8, 1, 8, 1)
        );
    }

    #[test]
    fn outcomes_say_what_happened_and_which_need_action() {
        let done = RotateOutcome::Completed {
            epoch: 4,
            cleared: true,
            report: report(10, 0),
            removed_truncated: false,
        };
        assert!(!done.is_problem());
        let m = done.message("z1");
        assert!(
            m.contains("rotated to key epoch 4") && m.contains("is done"),
            "{m}"
        );
        let more = RotateOutcome::Completed {
            epoch: 4,
            cleared: false,
            report: report(1, 0),
            removed_truncated: false,
        };
        assert!(more.is_problem());
        assert!(more.message("z1").contains("further rotation is owed"));
        let held = RotateOutcome::Held(ClaimInfo {
            epoch: 5,
            claimed_by: "bb00000000000000000000000000000000000000000000000000000000000002".into(),
            claimed_at: 77,
            heartbeat_at: 80,
            live: false,
        });
        let m = held.message("z1");
        assert!(
            m.contains("bb000000")
                && m.contains("since 1970-01-01 00:01 UTC")
                && m.contains("Nothing was created"),
            "{m}"
        );
        assert!(RotateOutcome::Lost {
            epoch: 4,
            report: report(2, 0),
            removed_truncated: false,
        }
        .message("z1")
        .contains("granting stopped after 2"));
        assert!(RotateOutcome::Undelivered {
            epoch: 4,
            report: report(2, 1),
            removed_truncated: false,
        }
        .message("z1")
        .contains("resumes this epoch"));
        assert!(RotateOutcome::EpochMismatch {
            held: 3,
            assigned: 5
        }
        .message("z1")
        .contains("assigned epoch 5"));
    }

    #[test]
    fn an_own_claim_is_not_described_as_another_admins() {
        let own = RotateOutcome::OwnClaim(ClaimInfo {
            epoch: 5,
            claimed_by: "aa".repeat(32),
            claimed_at: 77,
            heartbeat_at: 80,
            live: false,
        });
        assert!(own.is_problem());
        let m = own.message("z1");
        assert!(
            m.contains("your own name") && m.contains("Nothing was created or granted"),
            "{m}"
        );
        assert!(!m.contains("is being rotated by"), "{m}");
    }

    #[test]
    fn a_cut_removed_list_is_warned_about_in_every_outcome_that_granted() {
        let t = |o: RotateOutcome| o.message("z1");
        let warn = rot::TRUNCATION_WARNING;
        assert!(t(RotateOutcome::Completed {
            epoch: 4,
            cleared: true,
            report: report(1, 0),
            removed_truncated: true,
        })
        .contains(warn));
        assert!(t(RotateOutcome::Undelivered {
            epoch: 4,
            report: report(1, 1),
            removed_truncated: true,
        })
        .contains(warn));
        assert!(t(RotateOutcome::Lost {
            epoch: 4,
            report: report(1, 0),
            removed_truncated: true,
        })
        .contains(warn));
        let plain = RotateOutcome::Completed {
            epoch: 4,
            cleared: true,
            report: report(1, 0),
            removed_truncated: false,
        };
        assert!(!plain.message("z1").contains(warn));
    }

    #[test]
    fn a_failed_completion_says_to_reopen_not_to_rotate_again() {
        let m = rot::complete_failure_text("Could not report completion: HTTP 502");
        assert!(m.contains("Reopen or refresh"), "{m}");
    }

    #[test]
    fn a_mismatched_orphan_claim_tells_the_admin_to_wait_for_it_to_lapse() {
        let m = RotateOutcome::EpochMismatch {
            held: 3,
            assigned: 5,
        }
        .message("z1");
        assert!(m.contains("about 90 seconds"), "{m}");
    }
}
