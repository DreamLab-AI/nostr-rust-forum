//! Rotation registry, client half (ADR-2040).
//!
//! A removal from an encrypted zone owes a key rotation. The relay records the
//! debt and registers epochs; an admin browser discharges it. This module is
//! the part with no I/O: the wire types and their parsing, the per-session
//! state, and every decision as a pure function (see `rotation_run` for the
//! async shell that calls the endpoints).
//!
//! # Off by default
//!
//! The relay feature is dark unless `ZONE_ROTATION_ENABLED` is set; with it
//! unset (or on an older relay) every endpoint answers `404 {"error":"Not
//! found"}`. The client learns whether rotation is on only from those
//! endpoints ([`RotationState::begin_admin_probe`],
//! [`RotationState::begin_member_probe`]). Only a `404` means the registry is
//! off for the session ([`Probe::Off`]); any other failure (a 5xx, a network
//! blip, a `401` from clock skew) leaves the answer unknown ([`Probe::Unknown`])
//! and is retried, with a bounded backoff in the background and at once when
//! the admin next uses the registry. [`registry_gate`] is the one decision every
//! caller makes from it: with the client flag off it is always
//! [`Gate::Legacy`], whatever the state, so an unresolved probe can only matter
//! when the feature has been switched on.
//!
//! Until a probe says on, [`RotationState`] reports nothing: no debts, no
//! excluded pubkeys, no pending zones. Every consumer reads that state, so
//! "off" is the identity: the planners return what they returned before this
//! module existed ([`rotation_path`] is [`RotationPath::Legacy`],
//! [`RotationState::excluded_by_zone`] is empty).

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::keyset::MintPlan;

/// `GET`: every zone that owes a rotation or has a live claim (admin).
pub const PATH_LIST: &str = "/api/admin/zone-rotation";
/// `POST`: claim a zone's rotation (admin).
pub const PATH_CLAIM: &str = "/api/admin/zone-rotation/claim";
/// `POST`: keep a claim alive (admin).
pub const PATH_HEARTBEAT: &str = "/api/admin/zone-rotation/heartbeat";
/// `POST`: report a rotation finished (admin).
pub const PATH_COMPLETE: &str = "/api/admin/zone-rotation/complete";
/// `POST`: clear a debt with a recorded reason (admin).
pub const PATH_DISMISS: &str = "/api/admin/zone-rotation/dismiss";
/// `GET`: zones with an open debt that the caller can read (any member).
pub const PATH_PENDING: &str = "/api/zone-rotation/pending";

/// How often a claim is kept alive while grants go out. The relay treats a
/// claim as live for 90 s after its last heartbeat.
pub const HEARTBEAT_EVERY_MS: u32 = 30_000;
/// With no heartbeat accepted for this long the claim is treated as lost: the
/// relay lets another admin take it over at 90 s, so stop before that.
pub const CLAIM_LOST_AFTER_MS: f64 = 75_000.0;
/// Members granted between two checks that the claim is still held. At the
/// client's 8 events/s send limit 200 grants take about 25 s.
pub const MEMBER_CHUNK: usize = 200;

/// The relay's refusal of a post while a `freeze` zone's rotation is overdue.
pub const REFUSAL_PENDING: &str = "blocked: zone key rotation pending";
/// The relay's refusal of a post under an epoch a newer one has replaced.
pub const REFUSAL_SUPERSEDED: &str = "blocked: zone key epoch superseded";

// ---------------------------------------------------------------------------
// Transport errors
// ---------------------------------------------------------------------------

/// A failed call: the HTTP status when the relay answered, and its body.
///
/// The NIP-98 helpers fold a non-2xx answer into one string,
/// `"HTTP 409: {body}"` for a POST and `"HTTP 404"` (no body) for a GET.
/// [`CallError::from_server_text`] undoes that; any other failure (no
/// network, no browser, a signer that refused) has no status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallError {
    /// HTTP status, when the relay answered.
    pub status: Option<u16>,
    /// The response body, or the failure text.
    pub body: String,
}

impl CallError {
    /// Parse the text of a `Nip98ClientError::ServerError`.
    pub fn from_server_text(text: &str) -> Self {
        let Some(rest) = text.strip_prefix("HTTP ") else {
            return Self {
                status: None,
                body: text.to_string(),
            };
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let Ok(status) = digits.parse::<u16>() else {
            return Self {
                status: None,
                body: text.to_string(),
            };
        };
        let body = rest[digits.len()..]
            .strip_prefix(": ")
            .unwrap_or("")
            .to_string();
        Self {
            status: Some(status),
            body,
        }
    }

    /// The `error` string of a JSON error body, or the raw body.
    pub fn message(&self) -> String {
        serde_json::from_str::<ErrorBody>(&self.body)
            .ok()
            .and_then(|b| b.error)
            .unwrap_or_else(|| match self.status {
                Some(s) if self.body.is_empty() => format!("HTTP {s}"),
                _ => self.body.clone(),
            })
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: Option<String>,
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// A pubkey removed from a zone while a rotation is owed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Removed {
    /// 64-hex pubkey.
    pub pubkey: String,
    /// Unix seconds the removal was recorded.
    #[serde(default)]
    pub removed_at: u64,
    /// Why (`removed`, `cohort_revoked`, `admin_revoked`, `reset`, `config`).
    #[serde(default)]
    pub reason: String,
}

/// A rotation claim as the relay lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClaimInfo {
    /// The epoch number the relay assigned.
    pub epoch: u32,
    /// Admin holding the claim.
    pub claimed_by: String,
    /// Unix seconds the claim was made.
    #[serde(default)]
    pub claimed_at: u64,
    /// Unix seconds of the last heartbeat.
    #[serde(default)]
    pub heartbeat_at: u64,
    /// Whether the last heartbeat is under 90 s old. Absent from a `409` body.
    #[serde(default)]
    pub live: bool,
}

/// A zone's `rotate_on_removal` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// After a grace period the relay refuses posts until the rotation completes.
    Freeze,
    /// Posting continues while the rotation is owed. Anything unrecognised
    /// reads as this, the relay's default.
    #[default]
    #[serde(other)]
    Owed,
}

/// One zone of `GET /api/admin/zone-rotation`.
///
/// A zone listed only for a live claim has no debt: `seq` is 0 and
/// `owed_since` and `reason` are null. Use [`ZoneOwed::owes`], not presence in
/// the list, to ask whether a rotation is owed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ZoneOwed {
    /// Zone id.
    pub zone: String,
    /// The debt's sequence number (0 with no debt).
    #[serde(default)]
    pub seq: u64,
    /// Unix seconds the debt opened; `None` when the zone owes nothing.
    #[serde(default)]
    pub owed_since: Option<u64>,
    /// Why the debt opened.
    #[serde(default)]
    pub reason: Option<String>,
    /// Who was removed (admin-only data).
    #[serde(default)]
    pub removed: Vec<Removed>,
    /// `owed` or `freeze`.
    #[serde(default)]
    pub mode: Mode,
    /// Unix seconds posting freezes, in `freeze` mode with a debt.
    #[serde(default)]
    pub freeze_at: Option<u64>,
    /// The newest epoch the relay has registered as complete.
    #[serde(default)]
    pub latest_complete_epoch: Option<u32>,
    /// The zone's claim, live or not.
    #[serde(default)]
    pub claim: Option<ClaimInfo>,
    /// The relay cut `removed` short: it is too long to exclude everyone by
    /// name. Absent from older relays.
    #[serde(default)]
    pub removed_truncated: bool,
}

/// What to tell an admin when the removed list was cut short.
pub const TRUNCATION_WARNING: &str = "The list of removed members was too long for the relay to \
     send in full, so the new key cannot leave all of them out by name. Review who still has \
     access to this zone before relying on this rotation.";

impl ZoneOwed {
    /// Whether a rotation is owed (an open debt).
    pub fn owes(&self) -> bool {
        self.owed_since.is_some()
    }

    /// The removed pubkeys, lowercase.
    pub fn removed_set(&self) -> HashSet<String> {
        self.removed
            .iter()
            .map(|r| r.pubkey.to_ascii_lowercase())
            .collect()
    }
}

/// `GET /api/admin/zone-rotation`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AdminList {
    /// Zones that owe or have a live claim.
    pub zones: Vec<ZoneOwed>,
    /// The relay's clock, unix seconds.
    #[serde(default)]
    pub now: u64,
}

#[derive(Deserialize)]
struct PendingBody {
    zones: Vec<String>,
}

/// What a probe learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probed<T> {
    /// A `404`: the feature is off, or the relay predates it. Final for the
    /// session.
    Off,
    /// Nothing decided: another status (5xx, `401`, `403`), no network, or a
    /// `200` whose body does not parse. The state stays unknown and the probe
    /// is made again later.
    Retry,
    /// The relay answered.
    On(T),
}

/// A probe's reading of one answer.
fn read_probe<T>(r: Result<String, CallError>, parse: impl FnOnce(&str) -> Option<T>) -> Probed<T> {
    match r {
        Ok(body) => parse(&body).map_or(Probed::Retry, Probed::On),
        Err(e) if e.status == Some(404) => Probed::Off,
        Err(_) => Probed::Retry,
    }
}

/// Read the admin probe (`GET /api/admin/zone-rotation`).
pub fn parse_admin_probe(r: Result<String, CallError>) -> Probed<AdminList> {
    read_probe(r, |b| serde_json::from_str::<AdminList>(b).ok())
}

/// Read the member probe (`GET /api/zone-rotation/pending`): the zone ids.
pub fn parse_member_probe(r: Result<String, CallError>) -> Probed<Vec<String>> {
    read_probe(r, |b| {
        serde_json::from_str::<PendingBody>(b).ok().map(|p| p.zones)
    })
}

/// Read a later admin list (a refresh once rotation is known to be on).
pub fn parse_admin_list(r: Result<String, CallError>) -> Result<AdminList, String> {
    let body = r.map_err(|e| format!("Could not read rotation state: {}", e.message()))?;
    serde_json::from_str(&body).map_err(|e| format!("Could not read rotation state: {e}"))
}

/// The relay's answer to a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimReply {
    /// This admin holds the claim for the relay-assigned `epoch`.
    Granted {
        /// The epoch number to use for the key.
        epoch: u32,
        /// The debt sequence the claim covers.
        debt_seq: u64,
        /// Pubkeys to leave out of every grant (lowercase).
        removed: Vec<String>,
        /// The relay cut `removed` short.
        removed_truncated: bool,
    },
    /// Someone else holds a claim on the zone.
    Held(ClaimInfo),
    /// The relay refused the request (400), with its reason.
    Refused(String),
}

#[derive(Deserialize)]
struct GrantedBody {
    epoch: u32,
    #[serde(default)]
    debt_seq: u64,
    #[serde(default)]
    removed: Vec<String>,
    #[serde(default)]
    removed_truncated: bool,
}

#[derive(Deserialize)]
struct HeldBody {
    claim: ClaimInfo,
}

/// Read the answer to `POST .../claim`. `Err` is a failure to decide
/// (network, 5xx, an unreadable body): never mint on it.
pub fn parse_claim(r: Result<String, CallError>) -> Result<ClaimReply, String> {
    match r {
        Ok(body) => {
            let g: GrantedBody = serde_json::from_str(&body)
                .map_err(|e| format!("Could not read the claim answer: {e}"))?;
            Ok(ClaimReply::Granted {
                epoch: g.epoch,
                debt_seq: g.debt_seq,
                removed: g
                    .removed
                    .into_iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                removed_truncated: g.removed_truncated,
            })
        }
        Err(e) if e.status == Some(409) => serde_json::from_str::<HeldBody>(&e.body)
            .map(|h| ClaimReply::Held(h.claim))
            .map_err(|_| "The zone is already claimed by another rotation.".to_string()),
        Err(e) if e.status == Some(400) => Ok(ClaimReply::Refused(e.message())),
        Err(e) => Err(format!(
            "The relay could not take the claim: {}",
            e.message()
        )),
    }
}

/// The answer to a heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatReply {
    /// The claim is held and refreshed.
    Alive,
    /// `409`: the claim is no longer this admin's. A `403` reads the same:
    /// this account is no longer an admin, so it must stop granting at once.
    Lost,
    /// No answer that decides it (network, 5xx, and `401`, which can be clock
    /// skew on the signed request).
    Unknown,
}

/// Read the answer to `POST .../heartbeat`.
pub fn parse_heartbeat(r: Result<String, CallError>) -> HeartbeatReply {
    match r {
        Ok(_) => HeartbeatReply::Alive,
        Err(e) if matches!(e.status, Some(409 | 403)) => HeartbeatReply::Lost,
        Err(_) => HeartbeatReply::Unknown,
    }
}

/// The answer to a completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompleteReply {
    /// Recorded. `cleared` is false when a later removal arrived: the debt
    /// stands and a further rotation is owed.
    Done {
        /// Whether the debt was cleared.
        cleared: bool,
        /// The debt's current sequence.
        seq: u64,
    },
    /// `409`: the claim is no longer this admin's.
    Lost,
}

#[derive(Deserialize)]
struct CompleteBody {
    #[serde(default)]
    cleared: bool,
    #[serde(default)]
    seq: u64,
}

/// Read the answer to `POST .../complete`. `Err` is a failure to decide.
pub fn parse_complete(r: Result<String, CallError>) -> Result<CompleteReply, String> {
    match r {
        Ok(body) => {
            let c: CompleteBody = serde_json::from_str(&body)
                .map_err(|e| format!("Could not read the completion answer: {e}"))?;
            Ok(CompleteReply::Done {
                cleared: c.cleared,
                seq: c.seq,
            })
        }
        Err(e) if e.status == Some(409) => Ok(CompleteReply::Lost),
        Err(e) => Err(format!("Could not report completion: {}", e.message())),
    }
}

/// The words for a completion call that failed to decide. The relay may have
/// committed before the reply was lost, so the admin is sent to reopen the
/// tab first. The relay lists a zone only while it owes a rotation or has a
/// live claim, so the key is adopted there (see [`completed_pending`]) only if
/// the zone is still listed; hence "if the relay still lists it".
pub fn complete_failure_text(error: &str) -> String {
    format!(
        "{error} The key is kept here. Reopen or refresh the Encryption tab: if the relay \
         still lists this zone and shows the rotation as recorded, it is picked up there; \
         otherwise rotate again."
    )
}

/// The answer to a dismissal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DismissReply {
    /// The debt is cleared.
    Cleared,
    /// `409`: a later removal arrived since the debt was read; reload.
    Changed,
    /// `404`: there is no open debt (already cleared).
    NoDebt,
    /// `400`: refused, with the reason (an empty reason, usually).
    Refused(String),
}

/// Read the answer to `POST .../dismiss`. `Err` is a failure to decide.
pub fn parse_dismiss(r: Result<String, CallError>) -> Result<DismissReply, String> {
    match r {
        Ok(_) => Ok(DismissReply::Cleared),
        Err(e) if e.status == Some(409) => Ok(DismissReply::Changed),
        Err(e) if e.status == Some(404) => Ok(DismissReply::NoDebt),
        Err(e) if e.status == Some(400) => Ok(DismissReply::Refused(e.message())),
        Err(e) => Err(format!("Could not dismiss: {}", e.message())),
    }
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

/// Whether a probe has settled, and what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Probe {
    /// Not settled: not asked yet, or the last answer decided nothing (see
    /// [`Probed::Retry`]). Everything that reads the registry's data treats it
    /// as off; [`registry_gate`] is what tells the two apart.
    #[default]
    Unknown,
    /// The relay answered `404`: off for the session.
    Off,
    /// The relay serves the registry.
    On,
}

/// How often a probe has been tried, and whether one is under way.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct ProbeTries {
    in_flight: bool,
    /// Attempts that decided nothing.
    failures: u32,
    /// When the last attempt began (ms).
    last_begin_ms: f64,
}

impl ProbeTries {
    /// Take the single in-flight slot. `explicit` skips the backoff timer (the
    /// admin is using the registry now) but never the slot.
    fn begin(&mut self, now_ms: f64, explicit: bool) -> bool {
        if self.in_flight && !self.is_stale(now_ms) {
            return false;
        }
        if !explicit && now_ms < self.last_begin_ms + probe_backoff_ms(self.failures) {
            return false;
        }
        self.in_flight = true;
        self.last_begin_ms = now_ms;
        true
    }

    /// A request that has not answered in [`PROBE_STALE_MS`] is abandoned
    /// (the fetch has no timeout of its own, and a signer prompt may never be
    /// answered): the slot is free again, or no later probe could ever run.
    fn is_stale(&self, now_ms: f64) -> bool {
        self.in_flight && now_ms - self.last_begin_ms >= PROBE_STALE_MS
    }

    fn settle(&mut self, decided: bool) {
        self.in_flight = false;
        self.failures = if decided { 0 } else { self.failures + 1 };
    }
}

/// How long to leave a probe alone after `failures` undecided answers: none
/// before the first, then 2 s doubling, never more than a minute.
pub fn probe_backoff_ms(failures: u32) -> f64 {
    if failures == 0 {
        return 0.0;
    }
    (2_000.0 * 2f64.powi(failures.min(16) as i32 - 1)).min(60_000.0)
}

/// How long a probe request may stay unanswered before its slot is reused.
pub const PROBE_STALE_MS: f64 = 20_000.0;

/// Background retries of an undecided admin probe, after the first attempt.
pub const PROBE_RETRIES: u32 = 3;

/// What a caller does about the registry. The one decision every consumer
/// (Create, Rotate, Grant, the sign-in sweep) makes from the client flag and
/// the probe, so "unknown" can never be read as "off" by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// No registry: the behaviour from before ADR-2040. Always the answer with
    /// the client flag off, and after a `404`.
    Legacy,
    /// The registry is on: rotate through it and exclude the removed.
    Registry,
    /// The flag is on but the probe has not settled. Do not mint or grant into
    /// an encrypted zone: probe first, and refuse if it still does not settle.
    Unresolved,
}

/// The gate for `flag_on` (see `zone_rotation_enabled`) and the admin probe.
pub fn registry_gate(flag_on: bool, admin: Probe) -> Gate {
    match (flag_on, admin) {
        (false, _) | (true, Probe::Off) => Gate::Legacy,
        (true, Probe::On) => Gate::Registry,
        (true, Probe::Unknown) => Gate::Unresolved,
    }
}

/// What this session knows about rotation. The default is "off".
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RotationState {
    /// Identity the state belongs to; a different sign-in starts afresh.
    pub owner: Option<String>,
    /// The admin probe.
    pub admin: Probe,
    /// The member probe (pending list).
    pub member: Probe,
    admin_tries: ProbeTries,
    member_tries: ProbeTries,
    /// Zones in the last admin list.
    pub zones: Vec<ZoneOwed>,
    /// A member's zones with an open debt.
    pub pending: Vec<String>,
    /// Why a zone was not rotated automatically, by zone id.
    pub notes: HashMap<String, String>,
}

impl RotationState {
    /// Start `owner`'s session: a different identity discards everything.
    pub fn switch_owner(&mut self, owner: Option<&str>) {
        if self.owner.as_deref() != owner {
            *self = Self {
                owner: owner.map(str::to_string),
                ..Self::default()
            };
        }
    }

    /// Whether the admin endpoints are on.
    pub fn admin_on(&self) -> bool {
        self.admin == Probe::On
    }

    /// Whether an admin probe is under way at `now_ms` (one unanswered for
    /// [`PROBE_STALE_MS`] is not).
    pub fn admin_probing(&self, now_ms: f64) -> bool {
        self.admin_tries.in_flight && !self.admin_tries.is_stale(now_ms)
    }

    /// Take the admin probe's slot: `true` when the caller should make the
    /// request now. Only while the probe is unsettled and none is in flight;
    /// a background call (`explicit` false) also waits out the backoff.
    pub fn begin_admin_probe(&mut self, now_ms: f64, explicit: bool) -> bool {
        self.admin == Probe::Unknown && self.admin_tries.begin(now_ms, explicit)
    }

    /// Take the member probe's slot (see
    /// [`begin_admin_probe`](Self::begin_admin_probe)). Not once the admin
    /// probe has settled: it decides both sides.
    pub fn begin_member_probe(&mut self, now_ms: f64, explicit: bool) -> bool {
        self.admin == Probe::Unknown
            && self.member == Probe::Unknown
            && self.member_tries.begin(now_ms, explicit)
    }

    /// Record the admin probe. Only a `404` turns the registry off for the
    /// session (and silences the member side, which the same flag decides); an
    /// undecided answer leaves everything as it was, to be asked again.
    pub fn finish_admin_probe(&mut self, p: Probed<AdminList>) {
        self.admin_tries.settle(!matches!(p, Probed::Retry));
        match p {
            Probed::On(list) => {
                self.admin = Probe::On;
                self.zones = list.zones;
            }
            Probed::Off => {
                self.admin = Probe::Off;
                self.member = Probe::Off;
                self.zones.clear();
                self.pending.clear();
            }
            Probed::Retry => {}
        }
    }

    /// Record the member probe (same rule as
    /// [`finish_admin_probe`](Self::finish_admin_probe)).
    pub fn finish_member_probe(&mut self, p: Probed<Vec<String>>) {
        self.member_tries.settle(!matches!(p, Probed::Retry));
        match p {
            Probed::On(zones) => {
                self.member = Probe::On;
                self.pending = zones;
            }
            Probed::Off => {
                self.member = Probe::Off;
                self.pending.clear();
            }
            Probed::Retry => {}
        }
    }

    /// Replace the zone list after a refresh. Ignored unless admin is on.
    pub fn set_zones(&mut self, list: AdminList) {
        if self.admin_on() {
            self.zones = list.zones;
        }
    }

    /// The zone's entry in the last admin list.
    pub fn zone(&self, zone: &str) -> Option<&ZoneOwed> {
        self.zones.iter().find(|z| z.zone == zone)
    }

    /// Whether `zone` owes a rotation (admin view; false when off).
    pub fn owes(&self, zone: &str) -> bool {
        self.admin_on() && self.zone(zone).is_some_and(ZoneOwed::owes)
    }

    /// Whether to tell a reader of `zone` that a rotation is pending: an
    /// admin from the admin list, a member from the pending list. Always
    /// false while off.
    pub fn zone_pending(&self, zone: &str) -> bool {
        if self.admin_on() {
            return self.owes(zone);
        }
        self.member == Probe::On && self.pending.iter().any(|z| z == zone)
    }

    /// Pubkeys to leave out of every grant, by zone: the removed list of each
    /// zone with an open debt. Empty while off, so the planners are untouched.
    pub fn excluded_by_zone(&self) -> HashMap<String, HashSet<String>> {
        if !self.admin_on() {
            return HashMap::new();
        }
        self.zones
            .iter()
            .filter(|z| z.owes())
            .map(|z| (z.zone.clone(), z.removed_set()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// `recipients` without the pubkeys in `excluded` (compared in lowercase).
/// The one place a removed pubkey is subtracted from a grant: applied by
/// [`gate_split`](super::auto_grant::gate_split), which every grant path
/// passes through. With nothing excluded it is the identity.
pub fn without_excluded(
    recipients: impl IntoIterator<Item = String>,
    excluded: Option<&HashSet<String>>,
) -> Vec<String> {
    recipients
        .into_iter()
        .filter(|pk| excluded.is_none_or(|e| !e.contains(&pk.to_ascii_lowercase())))
        .collect()
}

/// How a rotation goes about choosing its epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationPath {
    /// The behaviour from before the registry: the epoch comes from
    /// [`plan_mint`](super::keyset::plan_mint) and nothing is claimed.
    Legacy,
    /// Claim the zone; the relay assigns the epoch, never below `floor_epoch`.
    Registry {
        /// What this device considers safe: the planned epoch minus one.
        floor_epoch: u32,
    },
}

/// The floor to claim with for `plan`: one below the epoch the plan would
/// mint, so the relay never assigns lower than this device would. `None` for
/// `Wait` and `Blocked`, which are honoured exactly as without the registry.
pub fn claim_floor(plan: &MintPlan) -> Option<u32> {
    match plan {
        MintPlan::Mint { epoch, .. } => Some(epoch.saturating_sub(1)),
        MintPlan::Wait | MintPlan::Blocked(_) => None,
    }
}

/// Which path a rotation takes. With the registry off it is always
/// [`RotationPath::Legacy`], whatever `plan` is.
pub fn rotation_path(registry_on: bool, plan: &MintPlan) -> RotationPath {
    match (registry_on, claim_floor(plan)) {
        (true, Some(floor_epoch)) => RotationPath::Registry { floor_epoch },
        _ => RotationPath::Legacy,
    }
}

/// Whether to resume an unfinished claim rather than mint again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
    /// Re-claim with this held key's pubkey; the epoch must come back as `epoch`.
    Key {
        /// The held key's epoch (the claim's).
        epoch: u32,
        /// The held key's pubkey, sent as `epoch_pubkey`.
        pubkey: String,
    },
    /// Nothing to resume.
    Fresh,
}

/// A held key, reduced to what resume needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKey {
    /// Epoch.
    pub epoch: u32,
    /// Epoch pubkey, 64 hex.
    pub pubkey: String,
    /// Created on this device and not yet delivered.
    pub pending_delivery: bool,
}

/// Resume when `me` holds the zone's claim and this device holds a pending
/// key for the claim's epoch (a page reload mid fan-out). A claim of someone
/// else, or an epoch whose key is not held here, is never resumed: any other
/// device starts a new epoch.
pub fn resume_decision(me: &str, claim: Option<&ClaimInfo>, held: &[HeldKey]) -> Resume {
    let Some(c) = claim.filter(|c| c.claimed_by.eq_ignore_ascii_case(me)) else {
        return Resume::Fresh;
    };
    held.iter()
        .find(|k| k.epoch == c.epoch && k.pending_delivery)
        .map_or(Resume::Fresh, |k| Resume::Key {
            epoch: k.epoch,
            pubkey: k.pubkey.clone(),
        })
}

/// What an admin is told when the registry's state cannot be settled and the
/// action would otherwise mint or grant without its exclusions.
pub const REGISTRY_UNREACHABLE: &str = "Could not reach the rotation registry; try again.";

/// What the Encryption tab does about this zone's pending (undelivered) key
/// when the admin presses "Grant to members missing it".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingKeyAction {
    /// Nothing special: the plain grant, as before the registry. Also the only
    /// answer with the registry off, with no pending key, and for a pending
    /// first key (a Create is never registered, so it has no claim to hold).
    Plain,
    /// This admin's own unfinished claim: finish it through the registry.
    Resume,
    /// The relay lists this epoch as the zone's latest complete one: the
    /// completion went through but its reply was lost. The caller marks the key
    /// delivered (after [`completed_pending`]'s checks), granting nothing.
    AlreadyComplete,
    /// A rotation key with no claim of this admin's behind it (the registry
    /// abandoned it, or the zone is not listed): a plain grant would deliver an
    /// epoch the registry no longer expects. Rotate again.
    RotateAgain,
}

/// Decide what a pending key means under the registry. `held` is every key
/// held for the zone, `pending` the newest one when it is undelivered, `zone`
/// the zone's entry in a fresh admin list (`None` when it is not listed: no
/// debt and no claim).
pub fn pending_key_action(
    gate: Gate,
    me: &str,
    zone: Option<&ZoneOwed>,
    held: &[HeldKey],
    pending: Option<&HeldKey>,
) -> PendingKeyAction {
    let (Gate::Registry, Some(p)) = (gate, pending) else {
        return PendingKeyAction::Plain;
    };
    if completed_pending(zone, held).is_some_and(|k| k == p) {
        return PendingKeyAction::AlreadyComplete;
    }
    if resume_decision(me, zone.and_then(|z| z.claim.as_ref()), held) != Resume::Fresh {
        return PendingKeyAction::Resume;
    }
    // A pending key above a delivered one is a rotation; the first key of a
    // zone is a Create.
    if held
        .iter()
        .any(|k| k.epoch < p.epoch && !k.pending_delivery)
    {
        PendingKeyAction::RotateAgain
    } else {
        PendingKeyAction::Plain
    }
}

/// The pending key whose epoch the relay lists as the zone's latest complete
/// one. The relay never reissues an epoch number, so a key pending here at that
/// epoch is the one whose completion went through (the list has no pubkey to
/// compare; the caller also requires the grant ledger to show this admin's own
/// grant).
pub fn completed_pending<'a>(zone: Option<&ZoneOwed>, held: &'a [HeldKey]) -> Option<&'a HeldKey> {
    let done = zone?.latest_complete_epoch?;
    held.iter().find(|k| k.epoch == done && k.pending_delivery)
}

/// Whether a `409` on a claim names this admin: their own live claim, made
/// with another epoch key (another device, or an earlier attempt). Nothing is
/// minted or granted; wait for it to lapse.
pub fn is_own_claim(me: &str, claim: &ClaimInfo) -> bool {
    claim.claimed_by.eq_ignore_ascii_case(me)
}

/// What this device knows when deciding to rotate a zone.
#[derive(Debug, Clone)]
pub struct DischargeInput<'a> {
    /// The signed-in admin.
    pub me: &'a str,
    /// The zone's entry in the admin list.
    pub zone: &'a ZoneOwed,
    /// Signer is a NIP-07 extension (every signature may prompt).
    pub extension: bool,
    /// Newest epoch this identity holds for the zone, pending keys included.
    pub held_latest: Option<u32>,
    /// Epochs of the zone's posts that this device holds no key for.
    pub unheld_epochs: &'a [u32],
    /// Keys held for the zone.
    pub held: &'a [HeldKey],
    /// What `plan_mint` (and the history floor) say.
    pub mint: &'a MintPlan,
}

/// Why a zone was not rotated automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// No open debt.
    NoDebt,
    /// Another admin holds a live claim.
    ClaimedBy {
        /// The admin.
        admin: String,
        /// Unix seconds the claim was made.
        since: u64,
    },
    /// This admin's own live claim, for a key this device does not hold
    /// (another device is working on it).
    OwnClaimElsewhere,
    /// This device does not hold the zone's newest key.
    NotNewest,
    /// The message sync has not finished.
    Waiting,
    /// `plan_mint` refused.
    Blocked(String),
    /// Posts use an epoch above the one this rotation would mint, which needs
    /// an admin's confirmation.
    NeedsConfirmation,
}

impl Skip {
    /// What to tell the admin, or `None` when nothing needs saying.
    pub fn explain(&self, zone: &str) -> Option<String> {
        match self {
            Skip::NoDebt | Skip::Waiting => None,
            Skip::ClaimedBy { admin, since } => Some(format!(
                "Zone {zone} is being rotated by {}… since {}.",
                admin.get(..8).unwrap_or(admin),
                utc_minute(*since)
            )),
            Skip::OwnClaimElsewhere => Some(format!(
                "Zone {zone} is being rotated from another device of yours."
            )),
            Skip::NotNewest => Some(format!(
                "Zone {zone} owes a key rotation, but this device does not hold its newest key, \
                 so it did not rotate. Rotate from a device that holds it."
            )),
            Skip::Blocked(why) => Some(format!(
                "Zone {zone} owes a key rotation but was not rotated: {why}"
            )),
            Skip::NeedsConfirmation => Some(format!(
                "Zone {zone} owes a key rotation, but its posts name a newer key epoch than this \
                 device would create. Use Rotate now to review it."
            )),
        }
    }
}

/// What to do about a zone that may owe a rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discharge {
    /// Rotate now without asking; `resume` is set when finishing an
    /// unfinished claim.
    Rotate {
        /// Pubkey of the held key to resume with, if any.
        resume: Option<Resume>,
    },
    /// A NIP-07 signer would prompt for every grant: show the debt and let
    /// the admin start it.
    Ask,
    /// Do nothing, and say why.
    Skip(Skip),
}

/// Whether this device holds the zone's newest key: it holds one, nothing the
/// relay registered as complete is above it, and no post names a higher
/// epoch it lacks.
pub fn holds_newest(
    held_latest: Option<u32>,
    latest_complete: Option<u32>,
    unheld_epochs: &[u32],
) -> bool {
    held_latest.is_some_and(|h| {
        latest_complete.is_none_or(|c| h >= c) && unheld_epochs.iter().all(|u| *u <= h)
    })
}

/// The automatic-discharge decision for one zone (ADR-2040 decision 8).
///
/// In order: no debt; another admin's live claim; an unfinished claim of this
/// admin's whose key is held here (resume, skipping the mint checks); this
/// admin's own live claim elsewhere; a device without the newest key; the
/// planner's `Wait`, `Blocked` and higher-epoch confirmation (an automatic
/// rotation never asks, so it does not rotate); then, with an extension
/// signer, ask; otherwise rotate.
pub fn discharge_decision(i: &DischargeInput<'_>) -> Discharge {
    if !i.zone.owes() {
        return Discharge::Skip(Skip::NoDebt);
    }
    let claim = i.zone.claim.as_ref();
    let own = |c: &ClaimInfo| c.claimed_by.eq_ignore_ascii_case(i.me);
    if let Some(c) = claim.filter(|c| c.live && !own(c)) {
        return Discharge::Skip(Skip::ClaimedBy {
            admin: c.claimed_by.clone(),
            since: c.claimed_at,
        });
    }
    let resume = resume_decision(i.me, claim, i.held);
    if resume != Resume::Fresh {
        return if i.extension {
            Discharge::Ask
        } else {
            Discharge::Rotate {
                resume: Some(resume),
            }
        };
    }
    if claim.is_some_and(|c| c.live && own(c)) {
        return Discharge::Skip(Skip::OwnClaimElsewhere);
    }
    if !holds_newest(i.held_latest, i.zone.latest_complete_epoch, i.unheld_epochs) {
        return Discharge::Skip(Skip::NotNewest);
    }
    match i.mint {
        MintPlan::Wait => return Discharge::Skip(Skip::Waiting),
        MintPlan::Blocked(why) => return Discharge::Skip(Skip::Blocked(why.clone())),
        MintPlan::Mint {
            higher_seen: Some(_),
            ..
        } => return Discharge::Skip(Skip::NeedsConfirmation),
        MintPlan::Mint { .. } => {}
    }
    if i.extension {
        Discharge::Ask
    } else {
        Discharge::Rotate { resume: None }
    }
}

/// A fan-out in the order ADR-2040 decision 5 sets: this admin and the other
/// admins first, then members in chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanOut {
    /// `me` first, then the other admins.
    pub admins: Vec<String>,
    /// Members, in chunks of at most `chunk`, in the order given.
    pub members: Vec<Vec<String>>,
}

/// Order `recipients` for a rotation: `me` is always in the first stage (the
/// new key reaches its creator before anyone else), the admins in
/// `admin_set` follow, and every other recipient goes in `chunk`-sized
/// member stages with a claim check between each.
pub fn fan_out(
    recipients: &[String],
    me: &str,
    admin_set: &HashSet<String>,
    chunk: usize,
) -> FanOut {
    let me = me.to_ascii_lowercase();
    let mut admins = vec![me.clone()];
    let mut members = Vec::new();
    let mut seen = HashSet::from([me]);
    for pk in recipients {
        let pk = pk.to_ascii_lowercase();
        if !seen.insert(pk.clone()) {
            continue;
        }
        if admin_set.contains(&pk) {
            admins.push(pk);
        } else {
            members.push(pk);
        }
    }
    FanOut {
        admins,
        members: members
            .chunks(chunk.max(1))
            .map(<[String]>::to_vec)
            .collect(),
    }
}

/// Tracks whether a claim is still held while grants go out.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClaimWatch {
    last_ok_ms: f64,
    lost: bool,
}

impl ClaimWatch {
    /// A claim just taken at `now_ms`.
    pub fn new(now_ms: f64) -> Self {
        Self {
            last_ok_ms: now_ms,
            lost: false,
        }
    }

    /// Record a heartbeat answer at `now_ms`.
    pub fn record(&mut self, reply: &HeartbeatReply, now_ms: f64) {
        match reply {
            HeartbeatReply::Alive => self.last_ok_ms = now_ms,
            HeartbeatReply::Lost => self.lost = true,
            HeartbeatReply::Unknown => {}
        }
    }

    /// Whether to stop: the relay said so, or nothing was accepted for
    /// [`CLAIM_LOST_AFTER_MS`] (another admin may take the claim at 90 s).
    pub fn is_lost(&self, now_ms: f64) -> bool {
        self.lost || now_ms - self.last_ok_ms >= CLAIM_LOST_AFTER_MS
    }

    /// Mark the claim lost (a `409` from complete).
    pub fn mark_lost(&mut self) {
        self.lost = true;
    }
}

/// `secs` (unix) as `YYYY-MM-DD HH:MM UTC`.
pub fn utc_minute(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3_600,
        rem % 3_600 / 60
    )
}

/// Whether a relay refusal means the zone's key was superseded: the client
/// should look for the new grant.
pub fn is_superseded_refusal(message: &str) -> bool {
    message.contains(REFUSAL_SUPERSEDED)
}

/// Words for a relay refusal that is about key rotation, or `None`. `asks`:
/// the member's keys are opened by a signing extension, so the new one is
/// looked for only when the member says so.
pub fn explain_rotation_refusal(message: &str, asks: bool) -> Option<String> {
    if message.contains(REFUSAL_PENDING) {
        Some(
            "Posting in this zone is paused until an admin rotates the zone key. \
             Your message was not sent."
                .to_string(),
        )
    } else if is_superseded_refusal(message) {
        Some(
            if asks {
                "Your message was not sent: this zone has a new key, which you do not have yet. \
                 It may be in a private message your signing extension has not opened. Press \
                 \"Check my keys\", then send again. Without that button, an admin still has to \
                 send you the key."
            } else {
                "Your message was not sent: this zone has a new key, which this page is now \
                 looking for. Try again in a moment. If that does not help, an admin still has \
                 to send you the key."
            }
            .to_string(),
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const OTHER: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
    const GONE: &str = "cc00000000000000000000000000000000000000000000000000000000000003";

    fn err(status: u16, body: &str) -> CallError {
        CallError {
            status: Some(status),
            body: body.to_string(),
        }
    }

    fn zone(owed: bool) -> ZoneOwed {
        ZoneOwed {
            zone: "z1".into(),
            seq: 3,
            owed_since: owed.then_some(100),
            reason: owed.then(|| "removed".to_string()),
            removed: vec![Removed {
                pubkey: GONE.to_uppercase(),
                removed_at: 100,
                reason: "removed".into(),
            }],
            mode: Mode::Owed,
            freeze_at: None,
            latest_complete_epoch: Some(2),
            claim: None,
            removed_truncated: false,
        }
    }

    fn claim(by: &str, epoch: u32, live: bool) -> ClaimInfo {
        ClaimInfo {
            epoch,
            claimed_by: by.into(),
            claimed_at: 50,
            heartbeat_at: 60,
            live,
        }
    }

    fn mint(epoch: u32, higher: Option<u32>) -> MintPlan {
        MintPlan::Mint {
            epoch,
            note: None,
            higher_seen: higher,
        }
    }

    fn held(epoch: u32, pending: bool) -> HeldKey {
        HeldKey {
            epoch,
            pubkey: format!("{epoch:064x}"),
            pending_delivery: pending,
        }
    }

    // -- Transport and parsing ------------------------------------------------

    #[test]
    fn server_error_text_is_split_into_status_and_body() {
        let e = CallError::from_server_text(r#"HTTP 409: {"error":"x","claim":{}}"#);
        assert_eq!(e.status, Some(409));
        assert_eq!(e.body, r#"{"error":"x","claim":{}}"#);
        let e = CallError::from_server_text("HTTP 404");
        assert_eq!((e.status, e.body.as_str()), (Some(404), ""));
        let e = CallError::from_server_text("Fetch error: offline");
        assert_eq!(e.status, None);
        assert_eq!(e.body, "Fetch error: offline");
        assert_eq!(CallError::from_server_text("HTTP abc").status, None);
        assert_eq!(err(404, "").message(), "HTTP 404");
        assert_eq!(
            err(400, r#"{"error":"Unknown zone"}"#).message(),
            "Unknown zone"
        );
    }

    // Contract change (ADR-2040 review): the former test asserted that ANY
    // failure turned the registry off for the session. Only a 404 does now;
    // everything else is "unknown, ask again".
    #[test]
    fn only_a_404_on_a_probe_means_off() {
        let not_found = || Err(err(404, r#"{"error":"Not found"}"#));
        assert_eq!(parse_admin_probe(not_found()), Probed::Off);
        assert_eq!(parse_member_probe(not_found()), Probed::Off);
        assert_eq!(parse_admin_probe(Err(err(404, ""))), Probed::Off);
    }

    #[test]
    fn any_other_failure_or_junk_on_a_probe_is_undecided() {
        let network = || Err(CallError::from_server_text("Fetch error: offline"));
        assert_eq!(parse_admin_probe(network()), Probed::Retry);
        assert_eq!(parse_member_probe(network()), Probed::Retry);
        for status in [401, 403, 429, 500, 502, 503] {
            assert_eq!(
                parse_admin_probe(Err(err(status, ""))),
                Probed::Retry,
                "{status}"
            );
            assert_eq!(
                parse_member_probe(Err(err(status, ""))),
                Probed::Retry,
                "{status}"
            );
        }
        assert_eq!(parse_admin_probe(Ok("<html>".into())), Probed::Retry);
        assert_eq!(
            parse_member_probe(Ok(r#"{"nope":1}"#.into())),
            Probed::Retry
        );
    }

    #[test]
    fn the_admin_list_parses_with_and_without_a_debt() {
        let body = format!(
            r#"{{"zones":[
              {{"zone":"z1","seq":3,"owed_since":100,"reason":"removed",
                "removed":[{{"pubkey":"{GONE}","removed_at":100,"reason":"removed"}}],
                "mode":"freeze","freeze_at":900,"latest_complete_epoch":2,
                "claim":{{"epoch":3,"claimed_by":"{OTHER}","claimed_at":5,"heartbeat_at":6,"live":true}}}},
              {{"zone":"z2","seq":0,"owed_since":null,"reason":null,"removed":[],
                "mode":"owed","freeze_at":null,"latest_complete_epoch":null,
                "claim":{{"epoch":1,"claimed_by":"{ME}","claimed_at":5,"heartbeat_at":6,"live":false}}}}
            ],"now":1000}}"#
        );
        let Probed::On(list) = parse_admin_probe(Ok(body)) else {
            panic!("on");
        };
        assert_eq!(list.now, 1000);
        let (a, b) = (&list.zones[0], &list.zones[1]);
        assert!(a.owes() && !b.owes());
        assert_eq!(a.mode, Mode::Freeze);
        assert_eq!(a.freeze_at, Some(900));
        assert!(a.claim.as_ref().is_some_and(|c| c.live));
        assert_eq!(b.reason, None);
        assert_eq!(b.mode, Mode::Owed);
        assert_eq!(a.removed_set(), HashSet::from([GONE.to_string()]));
    }

    #[test]
    fn an_unknown_mode_reads_as_owed() {
        let z: ZoneOwed = serde_json::from_str(r#"{"zone":"z","mode":"later"}"#).unwrap();
        assert_eq!(z.mode, Mode::Owed);
    }

    #[test]
    fn the_member_list_parses() {
        assert_eq!(
            parse_member_probe(Ok(r#"{"zones":["a","b"]}"#.into())),
            Probed::On(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn a_claim_answer_parses_for_each_status() {
        let ok = format!(
            r#"{{"epoch":4,"debt_seq":3,"removed":["{}"]}}"#,
            GONE.to_uppercase()
        );
        assert_eq!(
            parse_claim(Ok(ok)),
            Ok(ClaimReply::Granted {
                epoch: 4,
                debt_seq: 3,
                removed: vec![GONE.to_string()],
                removed_truncated: false,
            })
        );
        let conflict = format!(
            r#"{{"error":"Zone rotation is already claimed","claim":{{"epoch":4,"claimed_by":"{OTHER}","claimed_at":7,"heartbeat_at":9}}}}"#
        );
        match parse_claim(Err(err(409, &conflict))) {
            Ok(ClaimReply::Held(c)) => {
                assert_eq!(
                    (c.epoch, c.claimed_by.as_str(), c.claimed_at),
                    (4, OTHER, 7)
                );
                assert!(!c.live);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_claim(Err(err(400, r#"{"error":"Zone is not encrypted"}"#))),
            Ok(ClaimReply::Refused("Zone is not encrypted".into()))
        );
        assert!(parse_claim(Err(err(500, r#"{"error":"Claim failed"}"#))).is_err());
        assert!(parse_claim(Ok("nope".into())).is_err());
        assert!(parse_claim(Err(CallError::from_server_text("Fetch error: x"))).is_err());
        // A 409 whose body cannot be read still never mints.
        assert!(parse_claim(Err(err(409, "x"))).is_err());
    }

    #[test]
    fn heartbeat_complete_and_dismiss_answers_parse() {
        assert_eq!(
            parse_heartbeat(Ok(r#"{"ok":true,"heartbeat_at":5}"#.into())),
            HeartbeatReply::Alive
        );
        assert_eq!(
            parse_heartbeat(Err(err(409, r#"{"error":"Claim not held"}"#))),
            HeartbeatReply::Lost
        );
        assert_eq!(parse_heartbeat(Err(err(500, ""))), HeartbeatReply::Unknown);
        // A demoted admin stops at once; a 401 may be clock skew and is retried.
        assert_eq!(parse_heartbeat(Err(err(403, ""))), HeartbeatReply::Lost);
        assert_eq!(parse_heartbeat(Err(err(401, ""))), HeartbeatReply::Unknown);
        let mut w = ClaimWatch::new(0.0);
        w.record(&parse_heartbeat(Err(err(403, ""))), 1.0);
        assert!(w.is_lost(1.0));
        let mut w = ClaimWatch::new(0.0);
        w.record(&parse_heartbeat(Err(err(401, ""))), 1.0);
        assert!(!w.is_lost(1.0));
        assert_eq!(
            parse_complete(Ok(r#"{"cleared":true,"seq":3}"#.into())),
            Ok(CompleteReply::Done {
                cleared: true,
                seq: 3
            })
        );
        assert_eq!(
            parse_complete(Ok(r#"{"cleared":false,"seq":4}"#.into())),
            Ok(CompleteReply::Done {
                cleared: false,
                seq: 4
            })
        );
        assert_eq!(parse_complete(Err(err(409, "{}"))), Ok(CompleteReply::Lost));
        assert!(parse_complete(Err(err(500, ""))).is_err());
        assert_eq!(
            parse_dismiss(Ok(r#"{"cleared":true,"seq":3}"#.into())),
            Ok(DismissReply::Cleared)
        );
        assert_eq!(
            parse_dismiss(Err(err(409, r#"{"error":"changed","seq":4}"#))),
            Ok(DismissReply::Changed)
        );
        assert_eq!(parse_dismiss(Err(err(404, "{}"))), Ok(DismissReply::NoDebt));
        assert_eq!(
            parse_dismiss(Err(err(400, r#"{"error":"A reason is required"}"#))),
            Ok(DismissReply::Refused("A reason is required".into()))
        );
        assert!(parse_dismiss(Err(err(502, ""))).is_err());
    }

    // -- State ----------------------------------------------------------------

    #[test]
    fn the_default_state_is_off_and_reports_nothing() {
        let s = RotationState::default();
        assert!(!s.admin_on());
        assert!(!s.owes("z1"));
        assert!(!s.zone_pending("z1"));
        assert!(s.excluded_by_zone().is_empty());
    }

    #[test]
    fn a_probe_is_claimed_once_at_a_time_per_sign_in() {
        let mut s = RotationState::default();
        s.switch_owner(Some(ME));
        assert!(s.begin_admin_probe(0.0, false));
        assert!(!s.begin_admin_probe(0.0, false));
        assert!(s.begin_member_probe(0.0, false));
        assert!(!s.begin_member_probe(0.0, false));
        // Even an explicit action waits for the request under way.
        assert!(!s.begin_admin_probe(1.0, true));
        // The same identity keeps its state; a new sign-in starts afresh.
        s.switch_owner(Some(ME));
        assert!(!s.begin_admin_probe(0.0, false));
        s.switch_owner(Some(OTHER));
        assert!(s.begin_admin_probe(0.0, false));
    }

    #[test]
    fn an_undecided_probe_stays_unknown_and_is_retried_after_a_backoff() {
        let mut s = RotationState::default();
        s.switch_owner(Some(ME));
        assert!(s.begin_admin_probe(1_000.0, false));
        s.finish_admin_probe(Probed::Retry);
        // Still unknown, nothing silenced, the member side untouched.
        assert_eq!((s.admin, s.member), (Probe::Unknown, Probe::Unknown));
        assert!(!s.admin_probing(1_000.0));
        // Not again at once in the background, but an explicit action may.
        assert!(!s.begin_admin_probe(1_001.0, false));
        assert!(!s.begin_admin_probe(2_999.0, false));
        assert!(s.begin_admin_probe(3_000.0, false));
        s.finish_admin_probe(Probed::Retry);
        // The delay grows, to a bound.
        assert!(!s.begin_admin_probe(3_000.0 + 3_999.0, false));
        assert!(s.begin_admin_probe(3_000.0 + 4_000.0, false));
        s.finish_admin_probe(Probed::Retry);
        assert!(
            s.begin_admin_probe(7_001.0, true),
            "explicit skips the timer"
        );
        s.finish_admin_probe(Probed::On(AdminList {
            zones: vec![zone(true)],
            now: 1,
        }));
        assert!(s.admin_on());
        // Settled: no further probes.
        assert!(!s.begin_admin_probe(1e12, true));
    }

    #[test]
    fn a_probe_that_never_answers_does_not_wedge_the_session() {
        let mut s = RotationState::default();
        s.switch_owner(Some(ME));
        assert!(s.begin_admin_probe(0.0, false));
        assert!(s.admin_probing(1.0));
        // Hung: not reusable at first, even by an explicit action...
        assert!(!s.begin_admin_probe(PROBE_STALE_MS - 1.0, true));
        assert!(s.admin_probing(PROBE_STALE_MS - 1.0));
        // ...but abandoned after the bound.
        assert!(!s.admin_probing(PROBE_STALE_MS));
        assert!(s.begin_admin_probe(PROBE_STALE_MS, true));
    }

    #[test]
    fn the_backoff_doubles_and_is_bounded() {
        assert_eq!(probe_backoff_ms(0), 0.0);
        assert_eq!(probe_backoff_ms(1), 2_000.0);
        assert_eq!(probe_backoff_ms(2), 4_000.0);
        assert_eq!(probe_backoff_ms(3), 8_000.0);
        assert_eq!(probe_backoff_ms(50), 60_000.0);
        assert_eq!(probe_backoff_ms(u32::MAX), 60_000.0);
    }

    #[test]
    fn an_undecided_member_probe_is_retried_and_a_404_is_final() {
        let mut s = RotationState::default();
        assert!(s.begin_member_probe(0.0, false));
        s.finish_member_probe(Probed::Retry);
        assert_eq!(s.member, Probe::Unknown);
        assert!(!s.begin_member_probe(1.0, false));
        assert!(s.begin_member_probe(2_000.0, false));
        s.finish_member_probe(Probed::Off);
        assert_eq!(s.member, Probe::Off);
        assert!(!s.begin_member_probe(1e12, true));
    }

    #[test]
    fn the_gate_is_legacy_whatever_the_probe_while_the_flag_is_off() {
        for p in [Probe::Unknown, Probe::Off, Probe::On] {
            assert_eq!(registry_gate(false, p), Gate::Legacy, "{p:?}");
        }
        assert_eq!(registry_gate(true, Probe::Off), Gate::Legacy);
        assert_eq!(registry_gate(true, Probe::On), Gate::Registry);
        assert_eq!(registry_gate(true, Probe::Unknown), Gate::Unresolved);
    }

    #[test]
    fn an_off_probe_silences_everything_for_the_session() {
        let mut s = RotationState::default();
        s.finish_admin_probe(Probed::On(AdminList {
            zones: vec![zone(true)],
            now: 1,
        }));
        assert!(s.zone_pending("z1"));
        assert!(!s.excluded_by_zone().is_empty());
        let mut off = RotationState::default();
        off.finish_admin_probe(Probed::Off);
        assert_eq!(off.admin, Probe::Off);
        assert_eq!(off.member, Probe::Off);
        assert!(!off.zone_pending("z1"));
        // A late list cannot turn it back on.
        off.set_zones(AdminList {
            zones: vec![zone(true)],
            now: 1,
        });
        assert!(off.zones.is_empty());
    }

    #[test]
    fn members_see_pending_zones_and_admins_see_owing_ones() {
        let mut m = RotationState::default();
        m.finish_member_probe(Probed::On(vec!["z1".into()]));
        assert!(m.zone_pending("z1"));
        assert!(!m.zone_pending("z2"));
        assert!(m.excluded_by_zone().is_empty());
        let mut off = RotationState::default();
        off.finish_member_probe(Probed::Off);
        off.pending = vec!["z1".into()];
        assert!(!off.zone_pending("z1"));
        // A zone listed only for a claim owes nothing.
        let mut a = RotationState::default();
        a.finish_admin_probe(Probed::On(AdminList {
            zones: vec![zone(false)],
            now: 1,
        }));
        assert!(!a.zone_pending("z1"));
        assert!(a.excluded_by_zone().is_empty());
    }

    // -- Exclusion --------------------------------------------------------------

    #[test]
    fn excluded_pubkeys_are_dropped_whatever_their_case() {
        let ex = HashSet::from([GONE.to_string()]);
        let got = without_excluded(
            vec![ME.to_string(), GONE.to_uppercase(), OTHER.to_string()],
            Some(&ex),
        );
        assert_eq!(got, vec![ME.to_string(), OTHER.to_string()]);
        let all = vec![ME.to_string(), GONE.to_string()];
        assert_eq!(without_excluded(all.clone(), None), all);
    }

    // -- Path -------------------------------------------------------------------

    #[test]
    fn with_the_registry_off_every_plan_takes_the_legacy_path() {
        for plan in [
            MintPlan::Wait,
            MintPlan::Blocked("x".into()),
            mint(1, None),
            mint(5, Some(9)),
        ] {
            assert_eq!(
                rotation_path(false, &plan),
                RotationPath::Legacy,
                "{plan:?}"
            );
        }
    }

    #[test]
    fn the_claim_floor_is_one_below_the_planned_epoch() {
        assert_eq!(claim_floor(&mint(1, None)), Some(0));
        assert_eq!(claim_floor(&mint(5, Some(9))), Some(4));
        assert_eq!(claim_floor(&MintPlan::Wait), None);
        assert_eq!(claim_floor(&MintPlan::Blocked("x".into())), None);
        assert_eq!(
            rotation_path(true, &mint(5, None)),
            RotationPath::Registry { floor_epoch: 4 }
        );
        // Wait and Blocked keep their outcome with the registry on.
        assert_eq!(rotation_path(true, &MintPlan::Wait), RotationPath::Legacy);
        assert_eq!(
            rotation_path(true, &MintPlan::Blocked("x".into())),
            RotationPath::Legacy
        );
    }

    // -- Resume -----------------------------------------------------------------

    #[test]
    fn resume_needs_my_claim_and_the_pending_key_of_its_epoch() {
        let keys = [held(2, false), held(3, true)];
        let key3 = Resume::Key {
            epoch: 3,
            pubkey: format!("{:064x}", 3),
        };
        assert_eq!(resume_decision(ME, Some(&claim(ME, 3, true)), &keys), key3);
        // A dead claim of mine resumes too: the key is the proof.
        assert_eq!(resume_decision(ME, Some(&claim(ME, 3, false)), &keys), key3);
        assert_eq!(
            resume_decision(&ME.to_uppercase(), Some(&claim(ME, 3, true)), &keys),
            key3
        );
        // Someone else's claim, no claim, or an epoch not held here: fresh.
        assert_eq!(
            resume_decision(ME, Some(&claim(OTHER, 3, true)), &keys),
            Resume::Fresh
        );
        assert_eq!(resume_decision(ME, None, &keys), Resume::Fresh);
        assert_eq!(
            resume_decision(ME, Some(&claim(ME, 4, true)), &keys),
            Resume::Fresh
        );
        // A delivered key (no longer pending) is not an unfinished rotation.
        assert_eq!(
            resume_decision(ME, Some(&claim(ME, 2, true)), &keys),
            Resume::Fresh
        );
    }

    // -- Discharge --------------------------------------------------------------

    fn input<'a>(
        z: &'a ZoneOwed,
        extension: bool,
        held_latest: Option<u32>,
        unheld: &'a [u32],
        keys: &'a [HeldKey],
        plan: &'a MintPlan,
    ) -> DischargeInput<'a> {
        DischargeInput {
            me: ME,
            zone: z,
            extension,
            held_latest,
            unheld_epochs: unheld,
            held: keys,
            mint: plan,
        }
    }

    #[test]
    fn discharge_decision_table() {
        let plan = mint(3, None);
        let rotate = Discharge::Rotate { resume: None };

        // debt, local signer, newest key held: rotate
        let z = zone(true);
        assert_eq!(
            discharge_decision(&input(&z, false, Some(2), &[], &[], &plan)),
            rotate
        );
        // no debt
        let none = zone(false);
        assert_eq!(
            discharge_decision(&input(&none, false, Some(2), &[], &[], &plan)),
            Discharge::Skip(Skip::NoDebt)
        );
        // a live claim by someone else
        let mut other = zone(true);
        other.claim = Some(claim(OTHER, 3, true));
        assert_eq!(
            discharge_decision(&input(&other, false, Some(2), &[], &[], &plan)),
            Discharge::Skip(Skip::ClaimedBy {
                admin: OTHER.into(),
                since: 50
            })
        );
        // a dead claim by someone else can be taken over
        other.claim = Some(claim(OTHER, 3, false));
        assert_eq!(
            discharge_decision(&input(&other, false, Some(2), &[], &[], &plan)),
            rotate
        );
        // NIP-07: ask, never rotate
        assert_eq!(
            discharge_decision(&input(&z, true, Some(2), &[], &[], &plan)),
            Discharge::Ask
        );
        // missing newest key: none held, behind the registry, or posts ahead
        assert_eq!(
            discharge_decision(&input(&z, false, None, &[], &[], &plan)),
            Discharge::Skip(Skip::NotNewest)
        );
        assert_eq!(
            discharge_decision(&input(&z, false, Some(1), &[], &[], &plan)),
            Discharge::Skip(Skip::NotNewest)
        );
        assert_eq!(
            discharge_decision(&input(&z, false, Some(2), &[4], &[], &plan)),
            Discharge::Skip(Skip::NotNewest)
        );
        // the planner's own outcomes are honoured
        assert_eq!(
            discharge_decision(&input(&z, false, Some(2), &[], &[], &MintPlan::Wait)),
            Discharge::Skip(Skip::Waiting)
        );
        assert_eq!(
            discharge_decision(&input(
                &z,
                false,
                Some(2),
                &[],
                &[],
                &MintPlan::Blocked("b".into())
            )),
            Discharge::Skip(Skip::Blocked("b".into()))
        );
        assert_eq!(
            discharge_decision(&input(&z, false, Some(2), &[], &[], &mint(3, Some(7)))),
            Discharge::Skip(Skip::NeedsConfirmation)
        );
    }

    #[test]
    fn discharge_resumes_my_unfinished_claim_without_the_mint_checks() {
        let mut z = zone(true);
        z.claim = Some(claim(ME, 3, true));
        let keys = [held(2, false), held(3, true)];
        // `plan_mint` would say 4 and the newest-key test sees epoch 3 above 2,
        // but the held pending key of the claim decides.
        let plan = mint(4, None);
        let resume = Resume::Key {
            epoch: 3,
            pubkey: format!("{:064x}", 3),
        };
        assert_eq!(
            discharge_decision(&input(&z, false, Some(3), &[], &keys, &plan)),
            Discharge::Rotate {
                resume: Some(resume)
            }
        );
        assert_eq!(
            discharge_decision(&input(&z, true, Some(3), &[], &keys, &plan)),
            Discharge::Ask
        );
        // My live claim for a key not held here: another device is at it.
        assert_eq!(
            discharge_decision(&input(
                &z,
                false,
                Some(2),
                &[],
                &[held(2, false)],
                &mint(3, None)
            )),
            Discharge::Skip(Skip::OwnClaimElsewhere)
        );
        // My dead claim without its key: start afresh.
        z.claim = Some(claim(ME, 3, false));
        assert_eq!(
            discharge_decision(&input(
                &z,
                false,
                Some(2),
                &[],
                &[held(2, false)],
                &mint(3, None)
            )),
            Discharge::Rotate { resume: None }
        );
    }

    #[test]
    fn skips_explain_themselves_but_the_routine_ones_stay_quiet() {
        assert!(Skip::NoDebt.explain("z1").is_none());
        assert!(Skip::Waiting.explain("z1").is_none());
        let t = Skip::NotNewest.explain("z1").unwrap();
        assert!(t.contains("z1") && t.contains("newest key"), "{t}");
        let t = Skip::ClaimedBy {
            admin: OTHER.into(),
            since: 0,
        }
        .explain("z1")
        .unwrap();
        assert!(t.contains("bb000000"), "{t}");
        assert!(t.contains("since 1970-01-01 00:00 UTC"), "{t}");
    }

    #[test]
    fn unix_seconds_read_as_a_utc_minute() {
        assert_eq!(utc_minute(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_minute(951_782_400 + 3_661), "2000-02-29 01:01 UTC");
        assert_eq!(utc_minute(1_000_000_000), "2001-09-09 01:46 UTC");
        assert_eq!(utc_minute(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(utc_minute(4_102_444_799), "2099-12-31 23:59 UTC");
    }

    // -- Ordering ---------------------------------------------------------------

    #[test]
    fn admins_are_granted_before_members_and_members_are_chunked() {
        let admins = HashSet::from([OTHER.to_string()]);
        let members: Vec<String> = (0..5).map(|i| format!("{i:064x}")).collect();
        let mut all = members.clone();
        all.insert(1, OTHER.to_uppercase());
        all.insert(3, ME.to_string());
        let f = fan_out(&all, ME, &admins, 2);
        assert_eq!(f.admins, vec![ME.to_string(), OTHER.to_string()]);
        assert_eq!(f.members.len(), 3);
        assert_eq!(f.members.concat(), members);
        assert!(f.members.iter().all(|c| c.len() <= 2));
        // `me` leads even when the plan does not name them.
        let f = fan_out(&members, ME, &admins, 200);
        assert_eq!(f.admins, vec![ME.to_string()]);
        assert_eq!(f.members, vec![members]);
    }

    #[test]
    fn a_removed_pubkey_gets_no_grant_in_any_stage() {
        let ex = HashSet::from([GONE.to_string()]);
        let roster = vec![GONE.to_string(), OTHER.to_string(), ME.to_string()];
        let planned = without_excluded(roster, Some(&ex));
        let f = fan_out(&planned, ME, &HashSet::new(), 10);
        let all: Vec<&String> = f.admins.iter().chain(f.members.iter().flatten()).collect();
        assert!(!all.iter().any(|p| p.as_str() == GONE));
    }

    // -- Claim watch ------------------------------------------------------------

    #[test]
    fn a_claim_is_lost_on_409_or_after_75_seconds_of_silence() {
        let mut w = ClaimWatch::new(0.0);
        assert!(!w.is_lost(74_000.0));
        assert!(w.is_lost(75_000.0));
        w.record(&HeartbeatReply::Alive, 30_000.0);
        assert!(!w.is_lost(100_000.0));
        w.record(&HeartbeatReply::Unknown, 60_000.0);
        assert!(!w.is_lost(100_000.0));
        assert!(w.is_lost(105_000.0));
        let mut w = ClaimWatch::new(0.0);
        w.record(&HeartbeatReply::Lost, 1_000.0);
        assert!(w.is_lost(1_000.0));
        let mut w = ClaimWatch::new(0.0);
        w.mark_lost();
        assert!(w.is_lost(0.0));
    }

    // -- Refusals ---------------------------------------------------------------

    #[test]
    fn the_two_relay_refusals_get_plain_messages() {
        for asks in [false, true] {
            let p = explain_rotation_refusal("blocked: zone key rotation pending", asks).unwrap();
            assert!(p.contains("paused until an admin rotates the zone key"));
            assert!(explain_rotation_refusal("rate limited", asks).is_none());
        }
        let superseded =
            |asks| explain_rotation_refusal("blocked: zone key epoch superseded", asks).unwrap();
        assert!(superseded(false).contains("this page is now looking for"));
        assert!(superseded(true).contains("Press \"Check my keys\""));
        assert!(!superseded(true).contains("looking for"));
        assert!(is_superseded_refusal(
            "OK false blocked: zone key epoch superseded"
        ));
        assert!(!is_superseded_refusal("blocked: zone key rotation pending"));
    }

    // -- Truncation, pinned strings, pending keys --------------------------------

    #[test]
    fn a_cut_removed_list_parses_and_defaults_to_whole() {
        let z: ZoneOwed = serde_json::from_str(r#"{"zone":"z","removed_truncated":true}"#).unwrap();
        assert!(z.removed_truncated);
        let z: ZoneOwed = serde_json::from_str(r#"{"zone":"z"}"#).unwrap();
        assert!(!z.removed_truncated);
        let Ok(ClaimReply::Granted {
            removed_truncated, ..
        }) = parse_claim(Ok(
            r#"{"epoch":2,"removed":[],"removed_truncated":true}"#.into()
        ))
        else {
            panic!("granted");
        };
        assert!(removed_truncated);
        let Ok(ClaimReply::Granted {
            removed_truncated, ..
        }) = parse_claim(Ok(r#"{"epoch":2,"removed":[]}"#.into()))
        else {
            panic!("granted");
        };
        assert!(!removed_truncated);
    }

    /// The paths and the two refusals are written out in the relay crate as
    /// well. A change on either side must change this test, so drift fails.
    #[test]
    fn the_wire_strings_shared_with_the_relay_are_pinned() {
        assert_eq!(PATH_LIST, "/api/admin/zone-rotation");
        assert_eq!(PATH_CLAIM, "/api/admin/zone-rotation/claim");
        assert_eq!(PATH_HEARTBEAT, "/api/admin/zone-rotation/heartbeat");
        assert_eq!(PATH_COMPLETE, "/api/admin/zone-rotation/complete");
        assert_eq!(PATH_DISMISS, "/api/admin/zone-rotation/dismiss");
        assert_eq!(PATH_PENDING, "/api/zone-rotation/pending");
        assert_eq!(REFUSAL_PENDING, "blocked: zone key rotation pending");
        assert_eq!(REFUSAL_SUPERSEDED, "blocked: zone key epoch superseded");
        // And the readers of those refusals still recognise them.
        assert!(is_superseded_refusal(REFUSAL_SUPERSEDED));
        assert!(explain_rotation_refusal(REFUSAL_PENDING, false).is_some());
        assert!(explain_rotation_refusal(REFUSAL_SUPERSEDED, false).is_some());
    }

    #[test]
    fn a_claim_naming_me_is_my_own() {
        assert!(is_own_claim(ME, &claim(&ME.to_uppercase(), 3, true)));
        assert!(!is_own_claim(ME, &claim(OTHER, 3, true)));
    }

    #[test]
    fn a_failed_completion_sends_the_admin_to_reopen_first() {
        let t = complete_failure_text("Could not report completion: HTTP 502");
        assert!(t.contains("Reopen or refresh the Encryption tab"), "{t}");
        assert!(t.contains("HTTP 502"));
    }

    fn zone_with(latest_complete: Option<u32>, claim: Option<ClaimInfo>) -> ZoneOwed {
        ZoneOwed {
            latest_complete_epoch: latest_complete,
            claim,
            ..zone(true)
        }
    }

    #[test]
    fn with_the_registry_not_on_a_pending_key_is_always_the_plain_grant() {
        let keys = [held(2, false), held(3, true)];
        let z = zone_with(Some(3), None);
        for gate in [Gate::Legacy, Gate::Unresolved] {
            assert_eq!(
                pending_key_action(gate, ME, Some(&z), &keys, Some(&keys[1])),
                PendingKeyAction::Plain
            );
        }
        // No pending key: nothing to decide.
        assert_eq!(
            pending_key_action(Gate::Registry, ME, Some(&z), &keys, None),
            PendingKeyAction::Plain
        );
    }

    #[test]
    fn a_pending_rotation_key_without_my_claim_is_not_granted_plainly() {
        let keys = [held(2, false), held(3, true)];
        // The claim was abandoned (Lost): gone from the list, or someone else's.
        for z in [
            None,
            Some(zone_with(Some(2), None)),
            Some(zone_with(Some(2), Some(claim(OTHER, 4, true)))),
        ] {
            assert_eq!(
                pending_key_action(Gate::Registry, ME, z.as_ref(), &keys, Some(&keys[1])),
                PendingKeyAction::RotateAgain,
                "{z:?}"
            );
        }
        // My claim for another epoch than the pending key's is not a claim on it.
        let z = zone_with(Some(2), Some(claim(ME, 4, true)));
        assert_eq!(
            pending_key_action(Gate::Registry, ME, Some(&z), &keys, Some(&keys[1])),
            PendingKeyAction::RotateAgain
        );
    }

    #[test]
    fn my_own_claim_on_the_pending_epoch_resumes() {
        let keys = [held(2, false), held(3, true)];
        let z = zone_with(Some(2), Some(claim(ME, 3, true)));
        assert_eq!(
            pending_key_action(Gate::Registry, ME, Some(&z), &keys, Some(&keys[1])),
            PendingKeyAction::Resume
        );
    }

    #[test]
    fn a_first_pending_key_is_a_create_and_keeps_its_plain_retry() {
        let keys = [held(1, true)];
        assert_eq!(
            pending_key_action(Gate::Registry, ME, None, &keys, Some(&keys[0])),
            PendingKeyAction::Plain
        );
    }

    #[test]
    fn a_pending_key_at_the_latest_complete_epoch_is_already_complete() {
        let keys = [held(2, false), held(3, true)];
        let z = zone_with(Some(3), None);
        assert_eq!(
            pending_key_action(Gate::Registry, ME, Some(&z), &keys, Some(&keys[1])),
            PendingKeyAction::AlreadyComplete
        );
        assert_eq!(completed_pending(Some(&z), &keys), Some(&keys[1]));
        // Not for a delivered key, another epoch, or a zone that is not listed.
        assert_eq!(
            completed_pending(Some(&zone_with(Some(2), None)), &keys),
            None
        );
        assert_eq!(
            completed_pending(Some(&zone_with(Some(4), None)), &keys),
            None
        );
        assert_eq!(completed_pending(Some(&zone_with(None, None)), &keys), None);
        assert_eq!(completed_pending(None, &keys), None);
        // A key older than the latest complete one is superseded, not complete.
        let z = zone_with(Some(5), None);
        assert_eq!(
            pending_key_action(Gate::Registry, ME, Some(&z), &keys, Some(&keys[1])),
            PendingKeyAction::RotateAgain
        );
    }
}
