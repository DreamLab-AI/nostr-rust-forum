//! Agent Control Surface Protocol — governance types for the nostr-bbs relay.
//!
//! Defines the domain model for agent-published control panels rendered by the
//! forum client, and the broker case aggregate for human-in-the-loop governance
//! decisions.
//!
//! ## Nostr Event Kinds
//!
//! | Kind  | Name              | Publisher | Purpose                                   |
//! |-------|-------------------|-----------|-------------------------------------------|
//! | 31400 | PanelDefinition   | Agent     | Declare a control panel (schema, actions)  |
//! | 31401 | PanelState        | Agent     | Publish current panel data snapshot        |
//! | 31402 | ActionRequest     | Agent     | Request human decision                     |
//! | 31403 | ActionResponse    | Human     | Respond to an action request               |
//! | 31404 | PanelUpdate       | Agent     | Incremental state diff                     |
//! | 31405 | PanelRetired      | Agent     | Retire a control panel                     |
//!
//! All events use `d`-tag addressing (NIP-33 parameterized replaceable).

use crate::event::NostrEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

// ── Contract version ────────────────────────────────────────────────────────

/// Version of the governance contract (`contracts/governance/v1`) that this
/// module implements. A new version may refuse or read differently what an
/// older one applied.
pub const CONTRACT_VERSION: u32 = 1;

/// Revision of that version: its last amendment. A relay names both in its
/// NIP-11 document, so a producer can tell which refusals to expect.
pub const CONTRACT_REVISION: &str = "1.1";

// ── Event kind constants ────────────────────────────────────────────────────

pub const KIND_PANEL_DEFINITION: u64 = 31400;
pub const KIND_PANEL_STATE: u64 = 31401;
pub const KIND_ACTION_REQUEST: u64 = 31402;
pub const KIND_ACTION_RESPONSE: u64 = 31403;
pub const KIND_PANEL_UPDATE: u64 = 31404;
pub const KIND_PANEL_RETIRED: u64 = 31405;

pub const GOVERNANCE_KIND_RANGE: std::ops::RangeInclusive<u64> = 31400..=31405;

// ── Panel Definition ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PanelSchema {
    ActionInbox,
    Dashboard,
    ConfigForm,
    StatusBoard,
    ChatBridge,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PanelCapability {
    BulkAction,
    Filter,
    Search,
    Sort,
    Export,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FieldType {
    String,
    Int,
    Float,
    Bool,
    Json,
    Enum,
    Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub field_type: FieldType,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ActionStyle {
    Primary,
    Secondary,
    Destructive,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionDef {
    pub id: String,
    pub label: String,
    pub style: ActionStyle,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LayoutHint {
    InboxTable,
    Kanban,
    CardGrid,
    SplitDetail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanelDefinition {
    pub title: String,
    pub description: String,
    #[serde(default = "default_version")]
    pub version: String,
    pub schema: PanelSchema,
    pub fields: Vec<FieldDef>,
    pub actions: Vec<ActionDef>,
    pub layout: LayoutHint,
    #[serde(default)]
    pub capabilities: Vec<PanelCapability>,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u32,
    /// Operator-declared task-property triple for every action this panel
    /// raises (ADR-2011). Absent on legacy panels, which constrain nothing.
    #[serde(default)]
    pub task_properties: Option<TaskProperties>,
    /// Share of otherwise-suppressible requests shown anyway (FR6.3). `None`
    /// means [`DEFAULT_CALIBRATION_SAMPLE_RATE`].
    #[serde(default)]
    pub calibration_sample_rate: Option<f32>,
    /// Age in hours past which a pending case is escalated (FR4.3). `None`
    /// means [`DEFAULT_MAX_PENDING_HOURS`].
    #[serde(default)]
    pub max_pending_hours: Option<u32>,
    /// The one agent pubkey whose `probe`-tagged requests count as probes
    /// (FR6.4). `None` means this panel honours no probes.
    #[serde(default)]
    pub probe_agent: Option<String>,
}

impl PanelDefinition {
    /// The panel's effective calibration/ageing/probe policy, with each field
    /// falling back to its documented default independently.
    pub fn policy(&self) -> PanelPolicy {
        PanelPolicy {
            calibration_sample_rate: self
                .calibration_sample_rate
                .filter(|r| r.is_finite())
                .map(|r| r.clamp(0.0, 1.0))
                .unwrap_or(DEFAULT_CALIBRATION_SAMPLE_RATE),
            max_pending_hours: self
                .max_pending_hours
                .filter(|h| *h > 0)
                .unwrap_or(DEFAULT_MAX_PENDING_HOURS),
            probe_agent: self.probe_agent.clone(),
        }
    }
}

fn default_version() -> String {
    "1.0.0".into()
}

fn default_refresh() -> u32 {
    30
}

// ── Action Request / Response ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionPriority {
    Critical,
    High,
    Medium,
    Low,
}

impl ActionPriority {
    /// Parse the `priority` tag label (`critical`, `high`, `medium`, `low`),
    /// case-insensitively.
    pub fn parse(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    /// Numeric rank stored in `broker_cases.priority`; higher is more urgent.
    /// `Medium` is 50, the column's default.
    pub fn rank(&self) -> u32 {
        match self {
            Self::Critical => 100,
            Self::High => 75,
            Self::Medium => 50,
            Self::Low => 25,
        }
    }
}

/// The numeric priority stored for a 31402's `priority` tag value.
///
/// The contract's tag is a label ([`ActionPriority`]); the forum client and the
/// probe publish labels. A legacy plain integer is still accepted, capped at
/// 100 so that no tag value outranks `critical`. An absent or unrecognised
/// value is 50, the same as `medium`.
///
/// ```
/// use nostr_bbs_core::governance::priority_rank;
/// assert_eq!(priority_rank(Some("critical")), 100);
/// assert_eq!(priority_rank(Some("low")), 25);
/// assert_eq!(priority_rank(Some("90")), 90);
/// assert_eq!(priority_rank(Some("1000")), 100);
/// assert_eq!(priority_rank(Some("urgent")), 50);
/// assert_eq!(priority_rank(None), 50);
/// ```
pub fn priority_rank(tag: Option<&str>) -> u32 {
    let Some(tag) = tag else { return 50 };
    ActionPriority::parse(tag)
        .map(|p| p.rank())
        .or_else(|| tag.trim().parse::<u32>().ok().map(|n| n.min(100)))
        .unwrap_or(50)
}

/// Agent-declared risk tier for a governance action request (F7).
///
/// Declared by the agent on the 31402 ActionRequest. It is the design answer to
/// approval fatigue: the member surface suppresses `Low`-tier requests so a
/// member sees only the requests a tier says warrant attention. Suppression is
/// a view filter — the underlying 31403/31402 events still exist and remain
/// auditable through the admin surface and the decisions read API (ADR-106
/// Decision 4). If REC-6 later supplies a relay-side default it overrides this
/// agent-declared tier; until then the agent's declaration stands.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    /// Default tier: an unlabelled or unrecognised request is shown to members
    /// (fail-open on visibility).
    #[default]
    Medium,
    High,
    Critical,
}

impl RiskTier {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskTier::Low => "low",
            RiskTier::Medium => "medium",
            RiskTier::High => "high",
            RiskTier::Critical => "critical",
        }
    }

    /// Parse a persisted/tag risk-tier string. Unrecognised values fall back to
    /// `Medium` so an unlabelled request is shown (fail-open on visibility).
    pub fn parse(s: &str) -> RiskTier {
        match s {
            "low" => RiskTier::Low,
            "high" => RiskTier::High,
            "critical" => RiskTier::Critical,
            _ => RiskTier::Medium,
        }
    }

    /// Whether the member surface suppresses a request at this tier (F7).
    ///
    /// Only `Low` is suppressed; medium and above always warrant member
    /// attention. An absent tier is treated as `Medium` (shown) by callers.
    pub fn is_member_suppressed(self) -> bool {
        matches!(self, RiskTier::Low)
    }
}

// ── Task properties: the operator-declared human–agent boundary (ADR-2011) ──

/// How far an outcome can be checked after the fact.
///
/// The first leg of the task-property triple (arXiv 2609.12482, ADR-2011).
/// Ordering is *tightness*: `Inspectable` is the loosest, `Opaque` the
/// tightest. A request may move a property up this ordering and never down.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Verifiability {
    /// The result can be read back and checked directly.
    #[default]
    Inspectable,
    /// Some of the result is checkable; some is not.
    Partial,
    /// Nothing about the result can be checked from outside.
    Opaque,
}

/// Whether the act can be undone.
///
/// Second leg of the triple. Tightness order: `Reversible` < `Compensable` <
/// `Irreversible`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// The act can be undone, restoring the prior state exactly.
    #[default]
    Reversible,
    /// The act cannot be undone but its harm can be paid back or repaired.
    Compensable,
    /// Once done, done.
    Irreversible,
}

/// What is at risk if the act is wrong.
///
/// Third leg of the triple. Tightness order: `Bounded` < `Significant` <
/// `Critical`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Stakes {
    /// A loss the operator has already accepted as a cost of doing business.
    #[default]
    Bounded,
    /// A loss that would need explaining.
    Significant,
    /// A loss the operator cannot absorb.
    Critical,
}

impl Verifiability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inspectable => "inspectable",
            Self::Partial => "partial",
            Self::Opaque => "opaque",
        }
    }
    /// Parse a tag value. An unrecognised value falls back to the **loosest**
    /// variant, because an unrecognised string must never silently *lower* a
    /// panel's declared property through the tightening-only merge: it is the
    /// merge that raises, and a loose fallback simply defers to the other side.
    pub fn parse(s: &str) -> Self {
        match s {
            "partial" => Self::Partial,
            "opaque" => Self::Opaque,
            _ => Self::Inspectable,
        }
    }
}

impl Reversibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reversible => "reversible",
            Self::Compensable => "compensable",
            Self::Irreversible => "irreversible",
        }
    }
    /// See [`Verifiability::parse`] for why an unknown value is the loosest.
    pub fn parse(s: &str) -> Self {
        match s {
            "compensable" => Self::Compensable,
            "irreversible" => Self::Irreversible,
            _ => Self::Reversible,
        }
    }
}

impl Stakes {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bounded => "bounded",
            Self::Significant => "significant",
            Self::Critical => "critical",
        }
    }
    /// See [`Verifiability::parse`] for why an unknown value is the loosest.
    pub fn parse(s: &str) -> Self {
        match s {
            "significant" => Self::Significant,
            "critical" => Self::Critical,
            _ => Self::Bounded,
        }
    }
}

/// Tag name carrying [`Verifiability`] on a 31400 panel or 31402 request.
pub const TAG_TP_VERIFIABILITY: &str = "tp-verifiability";
/// Tag name carrying [`Reversibility`].
pub const TAG_TP_REVERSIBILITY: &str = "tp-reversibility";
/// Tag name carrying [`Stakes`].
pub const TAG_TP_STAKES: &str = "tp-stakes";
/// Tag name carrying the panel's calibration sample rate (31400).
pub const TAG_CALIBRATION_SAMPLE_RATE: &str = "calibration-sample-rate";
/// Tag name carrying the panel's pending-case deadline in hours (31400).
pub const TAG_MAX_PENDING_HOURS: &str = "max-pending-hours";
/// Tag name carrying the panel's registered probe-agent pubkey (31400).
pub const TAG_PROBE_AGENT: &str = "probe-agent";
/// Tag name carrying a seeded probe's digest on a 31402 request.
///
/// Invariant 7 (DDD §6) asks that this tag never be rendered before the case is
/// decided. **What the relay actually enforces is narrower than that, and this
/// comment says so rather than restating the aspiration as fact:**
///
/// - the tag is deleted from the `event_tags` index, so no client can find a
///   probe by subscribing to `#probe`;
/// - `broker_cases.probe_digest` is withheld from every REST projection of an
///   undecided case;
/// - a `probe` tag from any pubkey other than the panel's registered probe
///   agent is discarded rather than recorded, so it cannot corrupt the catch
///   rate.
///
/// The tag nevertheless **remains on the raw signed 31402** served over REQ.
/// Removing it would invalidate the signature that the forum and BBS clients
/// both verify strictly (`verify_event_strict`), so the probe would disappear
/// from the queue rather than render blind — the opposite of what the feature
/// needs. Blindness on the rendered surface is therefore the client's
/// responsibility, and the catch rate assumes reviewers read that surface
/// rather than raw relay events. Closing this properly means keeping the digest
/// off the signed event altogether; that is ADR-2011's `review_trigger`.
pub const TAG_PROBE: &str = "probe";

/// Default share of `Low`/`Reversible` requests shown rather than suppressed,
/// so reviewers keep exposure to routine agent output (C5/C6, FR6.3).
pub const DEFAULT_CALIBRATION_SAMPLE_RATE: f32 = 0.1;

/// Default age at which a still-pending case is escalated (FR4.3).
pub const DEFAULT_MAX_PENDING_HOURS: u32 = 72;

/// The governance role that may decide a case only when an admin has delegated
/// that specific case to it (FR6.2, DDD §6 invariant 6).
pub const ROLE_REVIEWER: &str = "reviewer";

/// The operator-declared properties of the *task*, which set the human–agent
/// boundary (ADR-2011).
///
/// Declared on a [`PanelDefinition`] (31400) by the operator who publishes the
/// panel, and optionally restated on an [`ActionRequest`] (31402) by the
/// requesting agent — where it may only **tighten**, never loosen, the panel's
/// declaration. This is the whole point: the party with the strongest incentive
/// to under-tier its own work cannot lower the boundary.
///
/// `Default` is the loosest triple, which is the correct reading of *absence*:
/// a panel that declared nothing constrains nothing, and the request's own
/// declaration (or the relay's advertised default) decides.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskProperties {
    #[serde(default)]
    pub verifiability: Verifiability,
    #[serde(default)]
    pub reversibility: Reversibility,
    #[serde(default)]
    pub stakes: Stakes,
}

impl TaskProperties {
    pub fn new(verifiability: Verifiability, reversibility: Reversibility, stakes: Stakes) -> Self {
        Self {
            verifiability,
            reversibility,
            stakes,
        }
    }

    /// Read the triple from an event's tags.
    ///
    /// Returns `None` when **no** `tp-*` tag is present — the honest reading of
    /// a legacy event that declared nothing, distinct from one that declared
    /// the loosest triple. When at least one leg is present the missing legs
    /// take their loosest value, which is safe under [`Self::merge`]: a loose
    /// leg can only ever defer to the other side, never lower it.
    pub fn from_tags(tags: &[Vec<String>]) -> Option<Self> {
        let v = extract_tag(tags, TAG_TP_VERIFIABILITY);
        let r = extract_tag(tags, TAG_TP_REVERSIBILITY);
        let s = extract_tag(tags, TAG_TP_STAKES);
        if v.is_none() && r.is_none() && s.is_none() {
            return None;
        }
        Some(Self {
            verifiability: v.map(Verifiability::parse).unwrap_or_default(),
            reversibility: r.map(Reversibility::parse).unwrap_or_default(),
            stakes: s.map(Stakes::parse).unwrap_or_default(),
        })
    }

    /// The three tags a publisher stamps on a 31400/31402 to declare this triple.
    pub fn to_tags(self) -> Vec<Vec<String>> {
        vec![
            vec![
                TAG_TP_VERIFIABILITY.to_string(),
                self.verifiability.as_str().to_string(),
            ],
            vec![
                TAG_TP_REVERSIBILITY.to_string(),
                self.reversibility.as_str().to_string(),
            ],
            vec![TAG_TP_STAKES.to_string(), self.stakes.as_str().to_string()],
        ]
    }

    /// Combine the panel's declaration with the request's, taking the **tighter**
    /// value on every leg independently.
    ///
    /// DDD §6 invariant 2 ("tightening only"): the result is never looser than
    /// `panel` on any leg, whatever the request claims. A request declaring
    /// `Reversible` against a panel declaring `Irreversible` does not lower the
    /// boundary — it is simply ignored on that leg.
    pub fn merge(panel: TaskProperties, request: TaskProperties) -> TaskProperties {
        TaskProperties {
            verifiability: panel.verifiability.max(request.verifiability),
            reversibility: panel.reversibility.max(request.reversibility),
            stakes: panel.stakes.max(request.stakes),
        }
    }

    /// Merge where either side may be absent. `None` on both sides means
    /// nothing was declared anywhere, which stays `None` rather than collapsing
    /// to the loosest triple — the caller needs that distinction to decide
    /// whether to fall back to the relay's advertised default.
    pub fn merge_opt(
        panel: Option<&TaskProperties>,
        request: Option<&TaskProperties>,
    ) -> Option<TaskProperties> {
        match (panel, request) {
            (None, None) => None,
            (Some(p), None) => Some(*p),
            (None, Some(r)) => Some(*r),
            (Some(p), Some(r)) => Some(Self::merge(*p, *r)),
        }
    }

    /// The lowest [`RiskTier`] this triple permits (ADR-2011 §2).
    ///
    /// `Irreversible` reversibility or `Critical` stakes floors the case at
    /// `High`; `Opaque` verifiability floors it at `Medium`. Anything else
    /// imposes no floor of its own (`Low`) and defers to the declared tier and
    /// the relay's advertised default.
    pub fn tier_floor(self) -> RiskTier {
        if self.reversibility == Reversibility::Irreversible || self.stakes == Stakes::Critical {
            RiskTier::High
        } else if self.verifiability == Verifiability::Opaque {
            RiskTier::Medium
        } else {
            RiskTier::Low
        }
    }

    /// Whether this triple forbids member-surface suppression outright.
    ///
    /// `Opaque` work is the case the paper singles out: nobody downstream can
    /// check it, so it is never hidden from the people who could.
    pub fn forbids_suppression(self) -> bool {
        self.verifiability == Verifiability::Opaque
            || self.reversibility == Reversibility::Irreversible
            || self.stakes == Stakes::Critical
    }
}

/// The tier that actually governs a case (ADR-2011 §2) — the only tier stored,
/// rendered, or used for suppression.
///
/// - `panel_props` — the operator's declaration on the 31400.
/// - `request_props` — the agent's optional restatement on the 31402; merged
///   tightening-only.
/// - `declared` — the agent's own `risk_tier`. Telemetry from here on: it can
///   raise the effective tier but never lower it below the properties' floor.
/// - `advertised_default` — the relay's `ESCALATION_DEFAULT_TIER`, as advertised
///   in NIP-11. An entirely unlabelled request folds to exactly this.
///
/// Total and pure: every combination of inputs yields a tier, and the same
/// inputs always yield the same tier.
pub fn effective_tier(
    panel_props: Option<&TaskProperties>,
    request_props: Option<&TaskProperties>,
    declared: Option<RiskTier>,
    advertised_default: RiskTier,
) -> RiskTier {
    let merged = TaskProperties::merge_opt(panel_props, request_props);
    match (declared, merged) {
        // Nothing declared anywhere: the relay's advertised posture applies,
        // rather than the accidental `Medium` of an absent tag (ADR-2011 §3).
        (None, None) => advertised_default,
        // A tier but no properties: the agent's declaration stands on its own.
        (Some(d), None) => d,
        // Properties but no tier: the floor, but never below what the relay
        // advertises it escalates at.
        (None, Some(p)) => advertised_default.max(p.tier_floor()),
        // Both: the tighter of the two.
        (Some(d), Some(p)) => d.max(p.tier_floor()),
    }
}

/// The tier under ADR-2024's operator-bound rule (Decision 3).
///
/// Identical to [`effective_tier`] except where the operator has declared
/// nothing: with no panel properties, the advertised default is a floor
/// rather than a fallback, so an agent's own inputs (its `risk_tier` and any
/// properties it restates on the request) can only raise the boundary.
/// Under [`effective_tier`], a request that cites no panel and declares `low`
/// sets its own boundary; under this rule it folds up to the default.
///
/// `panel_props` must come from the panel the operator bound to the agent,
/// never from a panel the request chose; that binding is the relay's job.
///
/// Kept separate from [`effective_tier`] because that function is shared with
/// the client's boundary view, and the relay computes both answers during the
/// `warn` rollout phase while still storing the legacy one.
pub fn effective_tier_bound(
    panel_props: Option<&TaskProperties>,
    request_props: Option<&TaskProperties>,
    declared: Option<RiskTier>,
    advertised_default: RiskTier,
) -> RiskTier {
    let tier = effective_tier(panel_props, request_props, declared, advertised_default);
    if panel_props.is_some() {
        tier
    } else {
        tier.max(advertised_default)
    }
}

/// A parsed `31400:<author>:<d>` panel address (NIP-33), as an operator binds
/// it to an agent under ADR-2024.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelAddress {
    /// The panel author's x-only pubkey, lower-case hex.
    pub pubkey: String,
    /// The panel's `d` tag.
    pub d: String,
}

impl PanelAddress {
    /// ADR-2024 Decision 1: a panel is never authored by the agent it governs.
    ///
    /// ```
    /// use nostr_bbs_core::governance::parse_panel_address;
    /// let agent = "aa".repeat(32);
    /// let own = parse_panel_address(&format!("31400:{agent}:p")).unwrap();
    /// assert!(!own.may_govern(&agent));
    /// ```
    pub fn may_govern(&self, agent_pubkey: &str) -> bool {
        !self.pubkey.eq_ignore_ascii_case(agent_pubkey)
    }

    /// The canonical address string, `31400:<lower-case author>:<d>`.
    pub fn to_address(&self) -> String {
        format!("{}:{}:{}", KIND_PANEL_DEFINITION, self.pubkey, self.d)
    }
}

/// Parse a panel address. Only kind 31400, a 64-hex author and a non-empty
/// `d` are accepted; the author is lower-cased, and `d` keeps any further
/// colons (NIP-33 addresses split only twice).
///
/// ```
/// use nostr_bbs_core::governance::parse_panel_address;
/// let author = "BB".repeat(32);
/// let a = parse_panel_address(&format!("31400:{author}:dream:machine")).unwrap();
/// assert_eq!(a.pubkey, "bb".repeat(32));
/// assert_eq!(a.d, "dream:machine");
/// assert!(parse_panel_address(&format!("31402:{author}:p")).is_none());
/// ```
pub fn parse_panel_address(raw: &str) -> Option<PanelAddress> {
    // An operator types this address; its hex is lower-cased first, and the
    // result is then read by the one coordinate parser (canonical kind, 64
    // lower-case hex pubkey), like every `a` value the relay acts on.
    let (head, d) = raw.split_once(':')?;
    let (pubkey, d) = d.split_once(':')?;
    let normalised = format!("{head}:{}:{d}", pubkey.to_ascii_lowercase());
    let c = crate::coordinate::parse_coordinate(&normalised).ok()?;
    if c.kind != KIND_PANEL_DEFINITION || c.d.is_empty() {
        return None;
    }
    Some(PanelAddress {
        pubkey: c.pubkey.to_string(),
        d: c.d.to_string(),
    })
}

/// Whether the member surface may suppress this case (FR3.2, DDD §6).
///
/// Suppression is a view filter over the *effective* tier, with two overrides
/// that the tier alone cannot express: a triple that forbids suppression
/// outright, and a calibration sample, which exists precisely to be seen.
pub fn is_member_suppressed_effective(
    props: Option<&TaskProperties>,
    effective: RiskTier,
    calibration_sample: bool,
) -> bool {
    if calibration_sample {
        return false;
    }
    if props.map(|p| p.forbids_suppression()).unwrap_or(false) {
        return false;
    }
    effective.is_member_suppressed()
}

/// Tag name carrying the relay's calibration selection key, never published.
///
/// Not a tag at all, in fact — the constant names the environment variable the
/// relay reads. It lives here so the one place that documents the selection
/// mechanism also names the thing that secures it.
pub const ENV_CALIBRATION_SELECTION_KEY: &str = "CALIBRATION_SELECTION_KEY";

/// Whether a request is a calibration sample (FR6.3, DDD §3).
///
/// `HMAC-SHA256(selection_key, request_id)`, first 8 bytes read as a big-endian
/// `u64`, divided by `u64::MAX`, compared against `rate`.
///
/// ## Why this is keyed
///
/// The obvious implementation — `sha256(request_id) < rate` — is deterministic
/// and clock-free, which is what FR6.3 asks for, and **still broken**. The
/// request id is the 31402's `d` tag, which on a NIP-33 parameterized-
/// replaceable event the *requesting agent chooses freely*, and the rate is
/// published on the panel for anyone to read. An agent can therefore grind `d`
/// tags offline until it finds one that never lands below the rate, and opt out
/// of oversight entirely. That is precisely the failure ADR-2011 exists to
/// remove — the party with the incentive to escape scrutiny deciding whether it
/// is scrutinised — reappearing one level down.
///
/// Keying the selection under a secret the agent does not hold makes membership
/// unpredictable: the agent can still choose its `d` tag, but it cannot tell
/// which choice escapes. Everything FR6.3 actually required is preserved —
/// the result is deterministic for a given `(key, request_id)`, identical on
/// every node holding the key, and no wall clock is involved.
///
/// ## Operator responsibility
///
/// The security property is the **secrecy of `selection_key`**. An empty or
/// publicly-known key reduces this to the grindable form above. The relay reads
/// it from [`ENV_CALIBRATION_SELECTION_KEY`]; an unset key is a misconfiguration
/// that the relay reports rather than silently tolerating, and it deliberately
/// still samples, because silently disabling oversight is the worse failure.
///
/// A rate at or below zero samples nothing; a rate at or above one samples
/// everything.
pub fn is_calibration_sample(selection_key: &[u8], request_id: &str, rate: f32) -> bool {
    // NaN is handled explicitly rather than by inverting `>`: a rate that is
    // not a number samples nothing, which is the conservative reading.
    if rate.is_nan() || rate <= 0.0 {
        return false;
    }
    if rate >= 1.0 {
        return true;
    }
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    // `new_from_slice` on HMAC accepts a key of any length (it is hashed or
    // zero-padded to the block size per RFC 2104), so this cannot fail for a
    // variable-length operator secret.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(selection_key)
        .expect("HMAC accepts a key of any length");
    mac.update(request_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut head = [0u8; 8];
    head.copy_from_slice(&tag[..8]);
    let position = u64::from_be_bytes(head) as f64 / u64::MAX as f64;
    position < rate as f64
}

/// The calibration/ageing/probe policy an operator declares on a panel
/// (FR6.3, FR6.4, FR4.3).
///
/// Read from 31400 tags so it travels with the panel rather than living in
/// relay configuration: the operator who declares what the panel does also
/// declares how its cases are sampled, when they go stale, and who is allowed
/// to seed probes into them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanelPolicy {
    /// Share of otherwise-suppressible requests shown to reviewers anyway.
    pub calibration_sample_rate: f32,
    /// Age in hours past which a still-pending case is escalated.
    pub max_pending_hours: u32,
    /// The one pubkey whose `probe`-tagged requests are honoured as probes.
    pub probe_agent: Option<String>,
}

impl Default for PanelPolicy {
    fn default() -> Self {
        Self {
            calibration_sample_rate: DEFAULT_CALIBRATION_SAMPLE_RATE,
            max_pending_hours: DEFAULT_MAX_PENDING_HOURS,
            probe_agent: None,
        }
    }
}

impl PanelPolicy {
    /// Read the policy from a 31400's tags, defaulting each field independently
    /// so a panel that declares only one of them keeps the defaults for the
    /// rest. An out-of-range rate is clamped to `0.0..=1.0` and a zero deadline
    /// is rejected in favour of the default, because "escalate everything
    /// immediately" is far more likely a typo than an intent.
    pub fn from_tags(tags: &[Vec<String>]) -> Self {
        let rate = extract_tag(tags, TAG_CALIBRATION_SAMPLE_RATE)
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(0.0, 1.0))
            .unwrap_or(DEFAULT_CALIBRATION_SAMPLE_RATE);
        let hours = extract_tag(tags, TAG_MAX_PENDING_HOURS)
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_MAX_PENDING_HOURS);
        let probe_agent = extract_tag(tags, TAG_PROBE_AGENT)
            .filter(|v| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()))
            .map(|v| v.to_ascii_lowercase());
        Self {
            calibration_sample_rate: rate,
            max_pending_hours: hours,
            probe_agent,
        }
    }

    /// The tags a panel publisher stamps to declare this policy.
    pub fn to_tags(&self) -> Vec<Vec<String>> {
        let mut tags = vec![
            vec![
                TAG_CALIBRATION_SAMPLE_RATE.to_string(),
                self.calibration_sample_rate.to_string(),
            ],
            vec![
                TAG_MAX_PENDING_HOURS.to_string(),
                self.max_pending_hours.to_string(),
            ],
        ];
        if let Some(agent) = &self.probe_agent {
            tags.push(vec![TAG_PROBE_AGENT.to_string(), agent.clone()]);
        }
        tags
    }

    /// Whether `pubkey` is this panel's registered probe agent (FR6.4).
    ///
    /// A panel with no registered probe agent honours no probes at all: a
    /// `probe` tag from an arbitrary agent is not a probe, it is noise that
    /// would corrupt the catch rate.
    pub fn is_probe_agent(&self, pubkey: &str) -> bool {
        self.probe_agent
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(pubkey))
    }
}

// ── Human rationale on a consequential decision (FR2.2) ─────────────────────

/// The minimum length, in Unicode scalar values, of a human rationale on a
/// decision whose effective tier is `High` or `Critical`.
///
/// Counted in **scalars**, not bytes and not UTF-16 units, so a reviewer
/// writing in a script with multi-byte characters is not asked for more words
/// than one writing in ASCII. Matches VisionClaw's `check_rationale`.
pub const MIN_HUMAN_RATIONALE_CHARS: usize = 20;

/// Why a 31403 was refused for want of a human rationale (FR2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RationaleError {
    /// No rationale at all, or nothing but whitespace.
    #[error("a rationale is required at this tier")]
    Missing,
    /// Present, but shorter than [`MIN_HUMAN_RATIONALE_CHARS`] after trimming.
    #[error("rationale is {chars} characters; at least {min} are required", min = MIN_HUMAN_RATIONALE_CHARS)]
    TooShort { chars: usize },
}

impl RationaleError {
    /// The machine-readable token the relay returns in its `OK` false message.
    ///
    /// One token for both variants deliberately: the client needs to know that
    /// a rationale is required, and telling an unauthorised caller *how close*
    /// they were tells them nothing useful. The human-readable difference stays
    /// in the `Display` text.
    pub fn reason(self) -> &'static str {
        "rationale_required"
    }
}

/// Whether an outcome is a human decision on the requested act, and so needs
/// the human's own words at a consequential tier (FR2.2).
///
/// `approve`, `reject`, `amend` and `delegate` resolve the case a human was
/// asked about, and so do `promote` and `demote` on an ontology-governance
/// case: there they are the decision itself, and a promote writes to the
/// corpus (ADR-2109). Only `precedent`, which records a scope on an
/// already-decided case, is not gated.
pub fn outcome_requires_rationale(action: &str) -> bool {
    matches!(
        action,
        "approve" | "reject" | "amend" | "delegate" | "promote" | "demote"
    )
}

/// Enforce the FR2.2 rationale rule for a 31403 (ADR-2011).
///
/// A decision whose **effective** tier is `High` or `Critical` must carry a
/// rationale the human actually wrote: present, non-whitespace, and at least
/// [`MIN_HUMAN_RATIONALE_CHARS`] scalars after trimming. Lower tiers, and
/// legacy cases with no effective tier at all, are unchanged.
///
/// This exists as a **relay-side** rule and not only a UI one because a UI rule
/// is a suggestion: the 31403 is a signed event that any client — or any
/// script — can publish directly to the relay. FR2.2's purpose is that a
/// signed decision represents a judgement a human actually formed, and a rule
/// enforced only in the surface that happens to be convenient does not deliver
/// that. Nothing here ever *fills in* a rationale: absence is refused, never
/// papered over (PRD non-functional rule 1).
pub fn check_rationale(
    effective: RiskTier,
    action: &str,
    reasoning: Option<&str>,
) -> Result<(), RationaleError> {
    if !matches!(effective, RiskTier::High | RiskTier::Critical) {
        return Ok(());
    }
    if !outcome_requires_rationale(action) {
        return Ok(());
    }
    let trimmed = reasoning.unwrap_or("").trim();
    if trimmed.is_empty() {
        return Err(RationaleError::Missing);
    }
    let chars = trimmed.chars().count();
    if chars < MIN_HUMAN_RATIONALE_CHARS {
        return Err(RationaleError::TooShort { chars });
    }
    Ok(())
}

#[cfg(test)]
mod rationale_tests {
    use super::*;

    /// A human rationale of exactly the minimum, built from ASTRAL scalars so
    /// the test fails if anyone counts bytes (80) or UTF-16 units (40) instead
    /// of Unicode scalar values (20).
    fn twenty_astral() -> String {
        "\u{1D11E}".repeat(MIN_HUMAN_RATIONALE_CHARS)
    }

    #[test]
    fn nineteen_characters_padded_with_spaces_is_rejected() {
        let nineteen = format!("   {}   ", "a".repeat(19));
        assert_eq!(nineteen.trim().chars().count(), 19);
        assert_eq!(
            check_rationale(RiskTier::High, "approve", Some(&nineteen)),
            Err(RationaleError::TooShort { chars: 19 }),
            "padding must not buy length"
        );
    }

    #[test]
    fn twenty_astral_characters_are_accepted() {
        let rationale = twenty_astral();
        assert_eq!(rationale.chars().count(), 20);
        assert_eq!(rationale.len(), 80, "astral scalars are 4 bytes each");
        assert_eq!(
            check_rationale(RiskTier::Critical, "approve", Some(&rationale)),
            Ok(())
        );
    }

    #[test]
    fn a_low_tier_case_accepts_an_empty_rationale() {
        for tier in [RiskTier::Low, RiskTier::Medium] {
            assert_eq!(check_rationale(tier, "approve", None), Ok(()));
            assert_eq!(check_rationale(tier, "approve", Some("")), Ok(()));
            assert_eq!(check_rationale(tier, "reject", Some("x")), Ok(()));
        }
    }

    #[test]
    fn delegate_on_a_critical_case_without_a_rationale_is_rejected() {
        assert_eq!(
            check_rationale(RiskTier::Critical, "delegate", None),
            Err(RationaleError::Missing)
        );
    }

    /// Every outcome that resolves a case for a human needs the human's words.
    #[test]
    fn all_four_gated_outcomes_are_gated_at_high_and_critical() {
        for tier in [RiskTier::High, RiskTier::Critical] {
            for action in ["approve", "reject", "amend", "delegate"] {
                assert!(
                    check_rationale(tier, action, Some("too short")).is_err(),
                    "{action} at {tier:?} accepted a short rationale"
                );
                assert_eq!(
                    check_rationale(tier, action, Some(&twenty_astral())),
                    Ok(())
                );
            }
        }
    }

    /// `precedent` records a scope on an already-decided case; it is not a
    /// human decision on the requested act, and FR2.2 does not name it.
    #[test]
    fn precedent_is_not_gated() {
        assert_eq!(
            check_rationale(RiskTier::Critical, "precedent", None),
            Ok(())
        );
    }

    /// On an ontology case `promote` and `demote` ARE the decision, and a
    /// promote writes to the corpus: they carry the same rationale rule as
    /// approve, so a scripted 31403 cannot skip what the UI enforces.
    #[test]
    fn promote_and_demote_are_gated_like_approve() {
        for action in ["promote", "demote"] {
            assert_eq!(
                check_rationale(RiskTier::High, action, None),
                Err(RationaleError::Missing)
            );
            assert_eq!(
                check_rationale(RiskTier::Critical, action, Some(&twenty_astral())),
                Ok(())
            );
            assert_eq!(check_rationale(RiskTier::Low, action, None), Ok(()));
        }
    }

    /// Whitespace-only is absence wearing a costume.
    #[test]
    fn whitespace_only_is_missing_not_short() {
        assert_eq!(
            check_rationale(RiskTier::High, "approve", Some("   \t \n ")),
            Err(RationaleError::Missing)
        );
    }

    /// The wire reason the relay sends back, pinned: the client matches on it.
    #[test]
    fn the_refusal_reason_is_the_documented_token() {
        assert_eq!(RationaleError::Missing.reason(), "rationale_required");
        assert_eq!(
            RationaleError::TooShort { chars: 3 }.reason(),
            "rationale_required"
        );
    }
}

// ── Receipt stage ladder (ADR-2010 + FR4) ───────────────────────────────────

/// How far a governance decision has actually got — from the signature through
/// to whether the approved act took effect in the world.
///
/// The first four stages are the relay's (ADR-2010): they certify storage and
/// projection. The **application** stages are the mutation owner's (FR4.1):
/// only the system that performed the act can say whether it happened, and it
/// says so by advancing this ladder through the receipts endpoint. That is what
/// closes the loop for the human who approved it.
///
/// Two stages are *side receipts* ([`Self::is_side_receipt`]): they record
/// something that happened to a case without advancing it toward application,
/// and so never overwrite a ladder stage.
///
/// # The derived `Ord` is declaration order, not a total ranking of outcomes
///
/// `Ord` here is derived, so it ranks variants in the order they are written.
/// That is meaningful for the rungs up to [`Self::ConsumerReceived`], each of
/// which implies the ones before it, and **not** meaningful for the three
/// application outcomes: [`Self::Applied`], [`Self::NotApplied`] and
/// [`Self::AppliedManually`] are mutually exclusive *claims about the world*,
/// exactly one of which is true for any decision. `max()` over them is not
/// "the furthest stage", it is an arbitrary pick — and a consumer that reduces
/// `[Applied, NotApplied]` that way displays a successful application as a
/// failure, which is the FR4.1 counter-example in reverse.
///
/// A consumer reducing several receipts for one decision should therefore
/// compare rungs by order and treat outcomes as a **set**, surfacing more than
/// one as the contradiction it is rather than resolving it. Use
/// [`Self::is_application_stage`] to tell the two halves apart. The trait stays
/// derived because [`can_advance_stage`] and the monotonicity checks depend on
/// it, and because narrowing it would break every existing sort and `BTreeMap`
/// key — the hazard is in reading it as a ranking of outcomes, not in the
/// ordering itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptStage {
    /// The event carries a valid signature and correlates to a case.
    Signed,
    /// The signed envelope is durably stored by the relay. This is what a relay
    /// `OK` actually certifies — and all it certifies.
    RelayAccepted,
    /// The decision row, the case state and this receipt committed together.
    ProjectionCommitted,
    /// Projection was attempted and did not commit. Terminal until a
    /// reconciliation retry supersedes it.
    ProjectionFailed,
    /// The mutation owner has read the decision. It has not acted yet.
    ConsumerReceived,
    /// The mutation owner performed the approved act and it took effect.
    Applied,
    /// The mutation owner did not perform the act, and says so. A denied action
    /// and an approved action whose write failed must never look the same.
    NotApplied,
    /// An operator executed the approved act by hand during an outage (FR7).
    AppliedManually,
    /// Side receipt: the case exceeded the panel's `max_pending_hours` while
    /// still pending (FR4.3).
    EscalatedOnAge,
    /// Side receipt: the case passed its open-case TTL without a decision.
    Expired,
}

impl ReceiptStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::RelayAccepted => "relay-accepted",
            Self::ProjectionCommitted => "projection-committed",
            Self::ProjectionFailed => "projection-failed",
            Self::ConsumerReceived => "consumer-received",
            Self::Applied => "applied",
            Self::NotApplied => "not-applied",
            Self::AppliedManually => "applied-manually",
            Self::EscalatedOnAge => "escalated-on-age",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "signed" => Some(Self::Signed),
            "relay-accepted" => Some(Self::RelayAccepted),
            "projection-committed" => Some(Self::ProjectionCommitted),
            "projection-failed" => Some(Self::ProjectionFailed),
            "consumer-received" => Some(Self::ConsumerReceived),
            "applied" => Some(Self::Applied),
            "not-applied" => Some(Self::NotApplied),
            "applied-manually" => Some(Self::AppliedManually),
            "escalated-on-age" => Some(Self::EscalatedOnAge),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// Position on the monotonic ladder, or `None` for a stage that is not on
    /// it (the two side receipts, and the `projection-failed` error state).
    pub fn ladder_rank(self) -> Option<u8> {
        match self {
            Self::Signed => Some(0),
            Self::RelayAccepted => Some(1),
            Self::ProjectionCommitted => Some(2),
            Self::ConsumerReceived => Some(3),
            Self::Applied | Self::NotApplied | Self::AppliedManually => Some(4),
            Self::ProjectionFailed | Self::EscalatedOnAge | Self::Expired => None,
        }
    }

    /// A record about a case that does not advance it toward application
    /// (DDD §6 invariant 5).
    pub fn is_side_receipt(self) -> bool {
        matches!(self, Self::EscalatedOnAge | Self::Expired)
    }

    /// One of the four stages the mutation owner reports through the receipts
    /// endpoint (FR4.1).
    pub fn is_application_stage(self) -> bool {
        matches!(
            self,
            Self::ConsumerReceived | Self::Applied | Self::NotApplied | Self::AppliedManually
        )
    }

    /// A terminal application stage: the mutation owner has said what happened.
    pub fn is_terminal_application(self) -> bool {
        matches!(
            self,
            Self::Applied | Self::NotApplied | Self::AppliedManually
        )
    }

    /// Whether this stage represents a mutation that actually took effect.
    pub fn is_applied(self) -> bool {
        matches!(
            self,
            Self::ProjectionCommitted | Self::Applied | Self::AppliedManually
        )
    }

    /// Whether a further projection attempt is warranted.
    pub fn awaits_projection(self) -> bool {
        matches!(
            self,
            Self::Signed | Self::RelayAccepted | Self::ProjectionFailed
        )
    }
}

/// Why an application-stage advance was refused (FR4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StageAdvanceError {
    /// The requested stage is not one the mutation owner may report.
    #[error("stage is not an application stage")]
    NotAnApplicationStage,
    /// The receipt has not yet reached `projection-committed`, so there is no
    /// committed decision for a consumer to have received.
    #[error("receipt has not reached projection-committed")]
    NotProjected,
    /// The ladder would move backwards, or sideways within the same rank.
    /// DDD §6 invariant 5: a stage never regresses.
    #[error("stage would regress or repeat")]
    Regression,
    /// `applied | not-applied` must follow an explicit `consumer-received`:
    /// the consumer says it has the decision before it says what it did with it.
    #[error("terminal application stage requires consumer-received first")]
    MissingConsumerReceived,
}

/// Whether a receipt at `current` may advance to `next` (DDD §6 invariant 5).
///
/// Monotonic: `next` must sit strictly higher on the ladder than `current`.
/// `applied` and `not-applied` additionally require an explicit
/// `consumer-received` beforehand, so "the consumer never saw it" and "the
/// consumer saw it and declined" stay distinguishable.
///
/// `applied-manually` is deliberately exempt from that second rule: it is the
/// outage path (FR7), where by construction no consumer received anything —
/// an operator acted by hand on a decision that reached `projection-committed`.
pub fn can_advance_stage(
    current: ReceiptStage,
    next: ReceiptStage,
) -> Result<(), StageAdvanceError> {
    if !next.is_application_stage() {
        return Err(StageAdvanceError::NotAnApplicationStage);
    }
    let current_rank = match current.ladder_rank() {
        // A side receipt or a failed projection is not a ladder position, so
        // there is nothing to advance from.
        None => return Err(StageAdvanceError::NotProjected),
        Some(r) => r,
    };
    if current_rank < ReceiptStage::ProjectionCommitted.ladder_rank().unwrap_or(2) {
        return Err(StageAdvanceError::NotProjected);
    }
    let next_rank = next.ladder_rank().unwrap_or(0);
    if next_rank <= current_rank {
        return Err(StageAdvanceError::Regression);
    }
    if matches!(next, ReceiptStage::Applied | ReceiptStage::NotApplied)
        && current != ReceiptStage::ConsumerReceived
    {
        return Err(StageAdvanceError::MissingConsumerReceived);
    }
    Ok(())
}

// ── Canonical free-form JSON ────────────────────────────────────────────────

/// Serialise free-form JSON with every object's keys in sorted order.
///
/// `serde_json` writes object keys sorted unless any crate in the same build
/// enables its `preserve_order` feature, which Cargo unifies across a
/// workspace and which then switches every map to insertion order. Event
/// content built from a `serde_json::Value` (a proposal's `fields`, a status
/// diff) would get a different id in different builds. Content that carries
/// such a value must be written through this function, or through
/// [`serialize_canonical`] on a struct field, so the bytes are the same in
/// every build and in every consumer.
///
/// The rule (governance contract v1, `contracts/governance/v1/README.md`):
/// object keys are sorted recursively by UTF-16 code unit, the order RFC 8785
/// (JCS) and a JavaScript default `sort()` both use; arrays keep their order;
/// no whitespace is written. Scalars use `serde_json`'s own text. This is the
/// JCS key order, not full JCS: number and string-escape text is not
/// re-normalised.
///
/// ```
/// use nostr_bbs_core::governance::canonical_json_string;
/// let v = serde_json::json!({ "b": { "z": 1, "a": [ { "y": 1, "x": 2 } ] }, "a": null });
/// assert_eq!(
///     canonical_json_string(&v),
///     r#"{"a":null,"b":{"a":[{"x":2,"y":1}],"z":1}}"#
/// );
/// ```
pub fn canonical_json_string(value: &serde_json::Value) -> String {
    serde_json::to_string(&Canonical(value)).expect("a JSON value always serialises")
}

/// Borrowed view of a JSON value that serialises with sorted object keys.
struct Canonical<'a>(&'a serde_json::Value);

impl Serialize for Canonical<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self.0 {
            serde_json::Value::Object(map) => {
                let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                let mut out = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    out.serialize_entry(k, &Canonical(v))?;
                }
                out.end()
            }
            serde_json::Value::Array(items) => {
                let mut out = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    out.serialize_element(&Canonical(item))?;
                }
                out.end()
            }
            scalar => scalar.serialize(serializer),
        }
    }
}

/// `#[serde(serialize_with = "...")]` adapter that writes a free-form
/// `serde_json::Value` with sorted keys. See [`canonical_json_string`].
pub fn serialize_canonical<S: serde::Serializer>(
    value: &serde_json::Value,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    Canonical(value).serialize(serializer)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Free-form case fields. Serialised with every object's keys sorted, so
    /// the content (and so the event id) does not depend on the build's
    /// `serde_json` map ordering; see [`canonical_json_string`].
    #[serde(serialize_with = "serialize_canonical")]
    pub fields: serde_json::Value,
    pub reasoning: Option<String>,
    pub context_url: Option<String>,
    /// Agent-declared risk tier (F7). Absent on legacy requests → treated as
    /// `Medium` (shown) by the member surface.
    #[serde(default)]
    pub risk_tier: Option<RiskTier>,
    /// Agent-declared confidence in the requested action, `0.0..=1.0` (F5).
    /// Displayed at decision time so a human sees the agent's stated confidence
    /// before responding. Absent on legacy requests.
    #[serde(default)]
    pub confidence: Option<f32>,
    /// The agent's optional restatement of the panel's task-property triple
    /// (ADR-2011). Merged tightening-only: it can raise the boundary for this
    /// one request and can never lower the panel's.
    #[serde(default)]
    pub task_properties: Option<TaskProperties>,
    /// Seeded-probe digest (FR6.4). Honoured only from the panel's registered
    /// probe agent, and never rendered before the case is decided (DDD §6
    /// invariant 7).
    #[serde(default)]
    pub probe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResponse {
    pub action: String,
    pub reasoning: String,
}

// ── Tag extraction helpers ──────────────────────────────────────────────────

pub fn is_governance_kind(kind: u64) -> bool {
    GOVERNANCE_KIND_RANGE.contains(&kind)
}

/// The value of an event's `d` tag: that of the FIRST `d` tag, or `None` when
/// that one is absent or bare (`["d"]`), whatever a later one says.
///
/// The relay stores an event under this value (empty for `None`), so it is the
/// only way to read a `d` tag: a reader that skips a bare first one takes the
/// event for another than the one stored.
///
/// ```
/// use nostr_bbs_core::governance::extract_d_tag;
/// let bare = [vec!["d".to_string()], vec!["d".to_string(), "x".to_string()]];
/// assert_eq!(extract_d_tag(&bare), None);
/// assert_eq!(extract_d_tag(&bare[1..]), Some("x"));
/// ```
pub fn extract_d_tag(tags: &[Vec<String>]) -> Option<&str> {
    tags.iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("d"))
        .and_then(|t| t.get(1))
        .map(|s| s.as_str())
}

pub fn extract_tag<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some(name))
        .and_then(|t| t.get(1))
        .map(|s| s.as_str())
}

/// The referenced event id of an `e`-tag carrying a given NIP-10 marker.
///
/// A NIP-10 `e`-tag is `["e", <event_id>, <relay_url>, <marker>]`; the marker is
/// the fourth element. Returns the event id (second element) of the first `e`-tag
/// whose marker matches. This is the reference-integrity mechanism the Judgment
/// Broker canon (`DDD-judgment-broker-context.md` §7a.2) requires for a
/// supersession (`supersedes` marker) and an appeal (`appeal` marker): a
/// superseding kind-31403 / appealing kind-31402 references the prior decision
/// event by `e`-tag, disambiguated from the ordinary request-referencing `e`-tag
/// by its marker.
pub fn extract_e_tag_with_marker<'a>(tags: &'a [Vec<String>], marker: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| {
            t.first().map(|s| s.as_str()) == Some("e")
                && t.get(3).map(|s| s.as_str()) == Some(marker)
        })
        .and_then(|t| t.get(1))
        .map(|s| s.as_str())
}

/// The superseded decision event id referenced by a superseding kind-31403
/// (`DDD-judgment-broker-context.md` §7a.2 — `supersedes` marker).
pub fn extract_supersedes_target(tags: &[Vec<String>]) -> Option<&str> {
    extract_e_tag_with_marker(tags, "supersedes")
}

/// The prior decision event id an appealing kind-31402 cites to reopen a case
/// (`DDD-judgment-broker-context.md` §7a.2 — `appeal` marker).
pub fn extract_appeal_target(tags: &[Vec<String>]) -> Option<&str> {
    extract_e_tag_with_marker(tags, "appeal")
}

// ── Which request a case holds ──────────────────────────────────────────────

/// The reason a relay gives, in `["OK", <id>, false, <reason>]`, for a
/// kind-31402 whose case it would not take: the case named by the request's
/// `d` already exists and holds another request that this one may not replace.
/// The request is not stored. A publisher must read this as a failed publish:
/// decisions on that case bind to the request the case holds, not to this one.
pub const REQUEST_CASE_HELD: &str = "blocked: case_held_by_another_request";

/// Case states in which the request a case holds may still be replaced by a
/// newer request from the case's author.
pub const CASE_STATES_OPEN_TO_REPOST: [&str; 3] = ["open", "under_review", "reopened"];

/// What a relay holds for the case a kind-31402 names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldCase<'a> {
    /// The author of the request that opened the case.
    pub created_by: &'a str,
    /// The case's state (`open`, `approved`, ...).
    pub state: &'a str,
    /// The id of the request the case holds, if any.
    pub request_id: Option<&'a str>,
    /// That request's `created_at`, or `None` when the relay no longer stores
    /// it (it then counts as oldest).
    pub request_created_at: Option<u64>,
}

/// The case id a kind-31402 opens or re-posts: its `d`, or its own id when it
/// has none (as the relay's projection keys it).
pub fn request_case_id(request: &NostrEvent) -> &str {
    extract_d_tag(&request.tags).unwrap_or(&request.id)
}

/// Whether a relay must refuse `request` because its case would not take it.
///
/// A case belongs to the first request that opens it. A later kind-31402 with
/// the same `d` takes the case only when it is by the same author, the case is
/// still undecided ([`CASE_STATES_OPEN_TO_REPOST`]) and it is strictly newer
/// than the request the case holds; this is the condition of the relay's case
/// upsert, checked before storage so that a request the case does not take is
/// answered `OK false` with [`REQUEST_CASE_HELD`] instead of being stored and
/// acknowledged while every decision binds to another request.
///
/// `held` is the case named by the request's `d`, or `None` when there is no
/// such case (the request opens it). A request the case already holds is not
/// refused (a repeat), and an appeal (`appeal`-marked `e`) is not a request
/// for its `d`'s case and is not checked here.
pub fn request_case_refusal(request: &NostrEvent, held: Option<&HeldCase>) -> Option<&'static str> {
    if request.kind != KIND_ACTION_REQUEST || extract_appeal_target(&request.tags).is_some() {
        return None;
    }
    let held = held?;
    if held.request_id == Some(request.id.as_str()) {
        return None;
    }
    let takes = held.created_by == request.pubkey
        && CASE_STATES_OPEN_TO_REPOST.contains(&held.state)
        && request.created_at > held.request_created_at.unwrap_or(0);
    (!takes).then_some(REQUEST_CASE_HELD)
}

// ── Which supersession a decision takes ─────────────────────────────────────

/// The reason a relay gives for a superseding kind-31403 whose `supersedes`
/// `e` tag names no decision it holds.
pub const SUPERSESSION_TARGET_MISSING: &str = "blocked: supersession_target_missing";

/// The reason a relay gives for a superseding kind-31403 whose `supersedes`
/// target is not a canonical event id (64 lower-case hex digits). A relay
/// keys its decision rows by a short form of the id and matches the target
/// against the full id of the decision it holds, so only the full canonical
/// id names a decision. Refused before storage.
pub const SUPERSESSION_TARGET_MALFORMED: &str = "invalid: supersession_target_malformed";

/// The reason a relay gives for a superseding kind-31403 whose target decision
/// belongs to another case than the one its `d` names.
pub const SUPERSESSION_CASE_MISMATCH: &str = "blocked: supersession_case_mismatch";

/// The reason a relay gives for a superseding kind-31403 whose target decision
/// already has another successor: a decision is superseded at most once, and
/// only the current effective decision of a case (the head of its chain) may
/// be superseded. Also the answer to the loser of two supersessions of the
/// same decision that arrive together. The event is not stored.
pub const SUPERSESSION_TARGET_ALREADY_SUPERSEDED: &str =
    "blocked: supersession_target_already_superseded";

/// The reason a relay gives for a superseding kind-31403 whose signer is
/// neither the target decision's signer nor of a strictly higher governance
/// role (`DDD-judgment-broker-context.md` §7a.1).
pub const SUPERSESSION_UNAUTHORISED: &str = "blocked: supersession_unauthorised";

/// The decision id a relay derives from a decision event's id: `dec-` and the
/// first 16 hex characters. A supersession names its target by event id; the
/// relay's decision rows, and their `superseded_by` marks, use this id.
pub fn decision_id_for_event(event_id: &str) -> String {
    let end = event_id
        .char_indices()
        .nth(16)
        .map_or(event_id.len(), |(i, _)| i);
    format!("dec-{}", &event_id[..end])
}

/// What a relay holds for the decision a superseding kind-31403 names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupersededDecision<'a> {
    /// Who signed the decision.
    pub signer: &'a str,
    /// The case the decision belongs to.
    pub case_id: &'a str,
    /// The decision id of its successor, if it has one already.
    pub superseded_by: Option<&'a str>,
}

/// Whether a relay must refuse `response`, a superseding kind-31403, because
/// of the decision it supersedes.
///
/// The target must be named by its full canonical id
/// ([`SUPERSESSION_TARGET_MALFORMED`] otherwise). `target` is the decision
/// named by the `supersedes`-marked `e` tag (`None` when the relay holds no
/// decision whose full event id is that id); `original_rank` and
/// `superseder_rank` are the governance-role ranks
/// ([`broker::governance_role_rank`]) of its signer and of `response`'s
/// signer. In this order the target must exist, belong to the case `d` names,
/// have no successor other than `response` itself (a repeat of the successor
/// is not refused), and the signer must be the target's signer or of a
/// strictly higher role ([`broker::supersede_authority`]).
///
/// A relay checks this before storing the supersession, and takes the
/// target's successor slot in the same step that checks it is free, so of two
/// supersessions of one decision exactly one is stored; the other is refused
/// with [`SUPERSESSION_TARGET_ALREADY_SUPERSEDED`]. Any event that is not a
/// superseding kind-31403 is not checked here.
pub fn supersession_refusal(
    response: &NostrEvent,
    target: Option<&SupersededDecision<'_>>,
    original_rank: u8,
    superseder_rank: u8,
) -> Option<&'static str> {
    if response.kind != KIND_ACTION_RESPONSE {
        return None;
    }
    let named = extract_supersedes_target(&response.tags)?;
    if !crate::coordinate::is_lower_hex64(named) {
        return Some(SUPERSESSION_TARGET_MALFORMED);
    }
    let Some(target) = target else {
        return Some(SUPERSESSION_TARGET_MISSING);
    };
    if extract_d_tag(&response.tags) != Some(target.case_id) {
        return Some(SUPERSESSION_CASE_MISMATCH);
    }
    if target
        .superseded_by
        .is_some_and(|by| by != decision_id_for_event(&response.id))
    {
        return Some(SUPERSESSION_TARGET_ALREADY_SUPERSEDED);
    }
    let authority = broker::supersede_authority(
        target.signer,
        &response.pubkey,
        original_rank,
        superseder_rank,
    );
    (!authority.is_authorised()).then_some(SUPERSESSION_UNAUTHORISED)
}

// ── Which first-order decision a case takes ─────────────────────────────────

/// The reason a relay gives for a first-order kind-31403 (no `supersedes` tag)
/// on a case that has already been decided: its state is `decided`,
/// `delegated`, `promoted`, `precedent`, `superseded` or `closed` (or a legacy
/// `resolved` or `rejected`). The event is not stored, so it never replaces the
/// signer's earlier 31403 on the case, which may be the decision in force. A
/// decided case's outcome changes only through a supersession (an `e` tag
/// marked `supersedes` naming the decision in force), or a fresh decision after
/// an appeal has reopened the case. Also the answer to the loser of two
/// first-order decisions on one open case that arrive together.
pub const DECISION_CASE_ALREADY_DECIDED: &str = "blocked: case_already_decided";

/// The reason a relay gives for a first-order kind-31403 on a case whose stored
/// state it does not recognise. The case needs repair by an operator before
/// anything can decide it; the event is not stored.
pub const DECISION_CASE_STATE_UNKNOWN: &str = "blocked: case_state_unknown";

/// The reason a relay gives for a kind-31403 whose content is not a recognised
/// decision outcome (`{"action": ...}` with the fields that action needs).
pub const DECISION_OUTCOME_MALFORMED: &str = "blocked: decision_outcome_malformed";

/// The reason a relay gives for a first-order kind-31403 whose content names a
/// `system:` decider (`decided_by`) on a case whose effective tier is `high` or
/// `critical`: only a human decides such a case (ADR-2011).
pub const DECISION_HUMAN_REQUIRED: &str = "blocked: decision_human_required";

/// The reason a relay gives for a kind-31403 signed by the author of the
/// request its case holds: nobody decides their own case.
pub const DECISION_SELF_REVIEW: &str = "blocked: self_review";

/// The reason a relay gives for a first-order kind-31403 whose outcome lacks
/// the detail it needs: an `amend` with an empty `diff`, or a `delegate` with
/// an empty `delegate_to`.
pub const DECISION_OUTCOME_INCOMPLETE: &str = "blocked: decision_outcome_incomplete";

/// The reason a relay gives for a first-order `approve` or `promote` on a
/// `contributor_mesh_share` case whose share-state move is not forward.
pub const DECISION_SHARE_TRANSITION_REJECTED: &str = "blocked: decision_share_transition_rejected";

/// Case states in which a first-order decision may still be made. Every other
/// known state is decided ([`DECISION_CASE_ALREADY_DECIDED`]).
pub const CASE_STATES_OPEN_TO_DECISION: [&str; 3] = ["open", "under_review", "reopened"];

/// Case states, including the legacy `resolved` and `rejected`, that already
/// hold a decision.
pub const CASE_STATES_DECIDED: [&str; 8] = [
    "decided",
    "delegated",
    "promoted",
    "precedent",
    "superseded",
    "closed",
    "resolved",
    "rejected",
];

/// What a relay holds for the case a first-order kind-31403 names, once it has
/// established that the case exists and holds the request the decision cites
/// (`response-binding-vectors.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecidableCase<'a> {
    /// The case's state.
    pub state: &'a str,
    /// The author of the request the case holds.
    pub created_by: &'a str,
    /// The case's category (`manual_submission`, `contributor_mesh_share`, ...).
    pub category: &'a str,
    /// The ADR-2011 effective tier, absent on a case projected before it existed.
    pub effective_tier: Option<&'a str>,
    /// The share state a `contributor_mesh_share` case moves from.
    pub from_share_state: Option<&'a str>,
    /// The share state a `contributor_mesh_share` case moves to.
    pub to_share_state: Option<&'a str>,
    /// Whether the relay has already projected this very 31403 onto the case.
    /// A repeat of a projected decision is acknowledged, whatever the state.
    pub decided_by_this: bool,
}

/// Whether a relay must refuse `response`, a first-order kind-31403 (one with
/// no `supersedes`-marked `e` tag), because of the case it decides.
///
/// In this order: a repeat of the decision the relay already projected is
/// admitted; the case must be open to a decision
/// ([`CASE_STATES_OPEN_TO_DECISION`]), or the answer is
/// [`DECISION_CASE_ALREADY_DECIDED`] (or [`DECISION_CASE_STATE_UNKNOWN`]);
/// the content must be a recognised outcome ([`DECISION_OUTCOME_MALFORMED`]);
/// a `system:` decider may not decide a `high` or `critical` case
/// ([`DECISION_HUMAN_REQUIRED`]); and the decision goes through the case
/// aggregate itself ([`broker::DecisionOrchestrator::decide`]), which refuses
/// the case's own requester ([`DECISION_SELF_REVIEW`]), an outcome without its
/// detail ([`DECISION_OUTCOME_INCOMPLETE`]) and a share-state move that is not
/// forward ([`DECISION_SHARE_TRANSITION_REJECTED`]).
///
/// A relay checks this before storing the decision, so a decision its
/// projection would refuse is answered `OK false` and never stored: a stored
/// 31403 replaces the signer's earlier 31403 with the same `d`, which can be
/// the decision in force. Of two first-order decisions on one open case,
/// sequential or concurrent, exactly one is stored; the other gets
/// [`DECISION_CASE_ALREADY_DECIDED`]. Any event that is not a first-order
/// kind-31403 is not checked here.
pub fn first_order_decision_refusal(
    response: &NostrEvent,
    case: &DecidableCase<'_>,
) -> Option<&'static str> {
    use broker::{
        CaseCategory, CaseError, CaseSnapshot, CaseState, DecisionOrchestrator, DecisionOutcome,
        OrchestrationError, ShareState,
    };
    if response.kind != KIND_ACTION_RESPONSE || extract_supersedes_target(&response.tags).is_some()
    {
        return None;
    }
    if case.decided_by_this {
        return None;
    }
    if !CASE_STATES_OPEN_TO_DECISION.contains(&case.state) {
        return Some(if CASE_STATES_DECIDED.contains(&case.state) {
            DECISION_CASE_ALREADY_DECIDED
        } else {
            DECISION_CASE_STATE_UNKNOWN
        });
    }
    let Some(outcome) = DecisionOutcome::from_response_content(&response.content) else {
        return Some(DECISION_OUTCOME_MALFORMED);
    };
    let machine_decider = serde_json::from_str::<serde_json::Value>(&response.content)
        .ok()
        .and_then(|v| {
            v.get("decided_by")
                .and_then(|d| d.as_str())
                .map(|d| d.starts_with("system:"))
        })
        .unwrap_or(false);
    let tier_needs_human = case
        .effective_tier
        .map(RiskTier::parse)
        .is_some_and(|t| matches!(t, RiskTier::High | RiskTier::Critical));
    if machine_decider && tier_needs_human {
        return Some(DECISION_HUMAN_REQUIRED);
    }
    let snapshot = CaseSnapshot {
        id: extract_d_tag(&response.tags)
            .unwrap_or_default()
            .to_string(),
        category: CaseCategory::parse(case.category),
        created_by: case.created_by.to_string(),
        state: CaseState::parse(case.state),
        from_state: case.from_share_state.and_then(ShareState::parse),
        to_state: case.to_share_state.and_then(ShareState::parse),
        latest_decision_id: None,
    };
    let mut aggregate = snapshot.hydrate(response.created_at);
    match DecisionOrchestrator.decide(
        &mut aggregate,
        decision_id_for_event(&response.id),
        outcome,
        &response.pubkey,
        "",
        response.created_at,
    ) {
        Ok(_) => None,
        Err(OrchestrationError::Case(CaseError::SelfReview { .. })) => Some(DECISION_SELF_REVIEW),
        Err(OrchestrationError::Case(CaseError::AlreadyTerminal(_))) => {
            Some(DECISION_CASE_ALREADY_DECIDED)
        }
        Err(OrchestrationError::Case(_)) => Some(DECISION_OUTCOME_INCOMPLETE),
        Err(OrchestrationError::ShareTransitionRejected(_)) => {
            Some(DECISION_SHARE_TRANSITION_REJECTED)
        }
    }
}

// ── A panel's own action, which decides no case ──────────────────────────────

/// Every `action` that decides a case ([`broker::DecisionOutcome`]). A panel
/// action never uses one: a decision must name its case.
pub const DECISION_ACTIONS: [&str; 7] = [
    "approve",
    "reject",
    "amend",
    "delegate",
    "promote",
    "demote",
    "precedent",
];

/// Whether `action`, trimmed and lower-cased, is one of [`DECISION_ACTIONS`].
fn is_decision_word(action: &str) -> bool {
    DECISION_ACTIONS.contains(&action.trim().to_lowercase().as_str())
}

/// The reason a relay gives for a panel action that would replace another kind
/// of response ([`panel_action_would_evict`]). It is not stored.
pub const PANEL_ACTION_REPLACES_RESPONSE: &str = "blocked: panel_action_replaces_response";

/// Whether storing a panel action would delete a response worth keeping.
///
/// A stored 31403 replaces its signer's earlier one with the same `d`. `tags`
/// and `content` are those of a 31403 the signer already holds at the panel
/// action's `d`. A supersession, a decision word ([`DECISION_ACTIONS`], as a
/// kanban approval carries) or an action that cannot be read is worth keeping.
/// Any other action decides nothing and may be replaced, whether or not it
/// names its panel by address: acknowledgements once did not.
///
/// ```
/// use nostr_bbs_core::governance::panel_action_would_evict;
///
/// assert!(panel_action_would_evict(&[], r#"{"action":"approve"}"#));
/// assert!(!panel_action_would_evict(&[], r#"{"action":"acknowledge-alerts"}"#));
/// ```
pub fn panel_action_would_evict(tags: &[Vec<String>], content: &str) -> bool {
    extract_supersedes_target(tags).is_some()
        || serde_json::from_str::<serde_json::Value>(content)
            .ok()
            .as_ref()
            .and_then(|c| c.get("action")?.as_str())
            .is_none_or(is_decision_word)
}

/// The reason a relay gives for a panel action whose panel it does not hold,
/// or that the panel it holds does not declare. It is not stored.
pub const PANEL_ACTION_UNKNOWN: &str = "blocked: panel_action_unknown";

/// A kind-31403 that answers a panel instead of a case ([`panel_action`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelAction<'a> {
    /// The panel's address (kind 31400), from the `a` tag.
    pub panel: crate::coordinate::Coordinate<'a>,
    /// The action pressed, one of the panel's [`PanelDefinition::actions`].
    pub action: String,
}

/// Read `response` as a panel action: the one a panel's own button publishes,
/// such as the dream-machine panel's `acknowledge-alerts`.
///
/// It is a kind-31403 with no `supersedes` tag whose single `a` tag is the
/// canonical address of a panel (`31400:<pubkey>:<d>`) with the `d` the event
/// itself carries, and whose `action`, trimmed and lower-cased, is not one of
/// [`DECISION_ACTIONS`] (a reader that trims must not find a decision in it).
/// `None` for anything else, which stays under the rules for decisions.
///
/// ```
/// use nostr_bbs_core::event::NostrEvent;
/// use nostr_bbs_core::governance::{panel_action, KIND_ACTION_RESPONSE};
///
/// let mut press = NostrEvent {
///     id: "1".repeat(64),
///     pubkey: "2".repeat(64),
///     created_at: 1_000,
///     kind: KIND_ACTION_RESPONSE,
///     tags: vec![
///         vec!["d".into(), "inbox".into()],
///         vec!["a".into(), format!("31400:{}:inbox", "3".repeat(64))],
///     ],
///     content: r#"{"action":"acknowledge-alerts"}"#.into(),
///     sig: "4".repeat(128),
/// };
/// assert_eq!(panel_action(&press).unwrap().action, "acknowledge-alerts");
/// press.content = r#"{"action":"approve"}"#.into();
/// assert_eq!(panel_action(&press), None);
/// ```
pub fn panel_action(response: &NostrEvent) -> Option<PanelAction<'_>> {
    if response.kind != KIND_ACTION_RESPONSE || extract_supersedes_target(&response.tags).is_some()
    {
        return None;
    }
    let mut addresses = response
        .tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "a"));
    let (Some(address), None) = (addresses.next(), addresses.next()) else {
        return None;
    };
    let panel = crate::coordinate::parse_coordinate(address.get(1)?).ok()?;
    if panel.kind != KIND_PANEL_DEFINITION
        || panel.d.is_empty()
        || extract_d_tag(&response.tags) != Some(panel.d)
    {
        return None;
    }
    let content: serde_json::Value = serde_json::from_str(&response.content).ok()?;
    let action = content.get("action")?.as_str()?;
    (!is_decision_word(action)).then(|| PanelAction {
        panel,
        action: action.to_string(),
    })
}

/// Whether a relay must refuse `action`, signed by `signer`.
///
/// `definition` is the content of the kind-31400 the relay holds at the
/// panel's address, `None` when it holds none. The panel must declare the
/// action ([`PANEL_ACTION_UNKNOWN`]), and its own agent may not answer it
/// ([`DECISION_SELF_REVIEW`]). A relay asks this only of an admin's event and
/// only when no case has the panel's `d` as its id: a stored 31403 replaces
/// the signer's earlier one with the same `d`, which on a case can be the
/// decision in force. An admitted action is stored and projects nothing.
pub fn panel_action_refusal(
    action: &PanelAction<'_>,
    signer: &str,
    definition: Option<&str>,
) -> Option<&'static str> {
    if signer.eq_ignore_ascii_case(action.panel.pubkey) {
        return Some(DECISION_SELF_REVIEW);
    }
    let declared = definition
        .and_then(|c| serde_json::from_str::<PanelDefinition>(c).ok())
        .is_some_and(|p| p.actions.iter().any(|a| a.id == action.action));
    (!declared).then_some(PANEL_ACTION_UNKNOWN)
}

// ── What an expired proposal still takes (ADR-2013) ──────────────────────────

/// The reason a relay gives for a governance event signed after the proposal
/// on its case expired ([`expired_proposal_refusal`]). It is not stored.
pub const PROPOSAL_EXPIRED: &str = "blocked: proposal_expired";

/// Whether a relay must refuse `event` because the proposal on the case it
/// names had expired when it was signed.
///
/// `stale_after` is the case's expiry in unix seconds, `None` for a case whose
/// request declared none (only an ontology proposal declares one). The event's
/// own signed `created_at` is compared, by
/// [`is_expired`](crate::ontology_governance::is_expired): an event signed in
/// the expiry second is in time. Refused when late:
///
/// - a first-order kind-31403, whatever its outcome: the proposal closes
///   without a decision;
/// - a superseding kind-31403, unless its outcome is `reject`. Taking a
///   decision back stays possible; adopting, amending or delegating an expired
///   proposal through a supersession does not;
/// - an appeal (a kind-31402 with an `appeal`-marked `e` tag): the case it
///   reopened could take no decision.
///
/// No other event is checked here. A relay asks this only about an event it
/// has not already projected: a repeat of one it took is acknowledged.
///
/// ```
/// use nostr_bbs_core::event::NostrEvent;
/// use nostr_bbs_core::governance::{
///     expired_proposal_refusal, KIND_ACTION_RESPONSE, PROPOSAL_EXPIRED,
/// };
///
/// let mut decision = NostrEvent {
///     id: "1".repeat(64),
///     pubkey: "2".repeat(64),
///     created_at: 1_000,
///     kind: KIND_ACTION_RESPONSE,
///     tags: vec![vec!["d".into(), "case".into()]],
///     content: r#"{"action":"approve"}"#.into(),
///     sig: "3".repeat(128),
/// };
/// assert_eq!(expired_proposal_refusal(&decision, Some(1_000)), None);
/// decision.created_at = 1_001;
/// assert_eq!(expired_proposal_refusal(&decision, Some(1_000)), Some(PROPOSAL_EXPIRED));
/// assert_eq!(expired_proposal_refusal(&decision, None), None);
/// ```
pub fn expired_proposal_refusal(
    event: &NostrEvent,
    stale_after: Option<i64>,
) -> Option<&'static str> {
    let signed_at = i64::try_from(event.created_at).unwrap_or(i64::MAX);
    if !crate::ontology_governance::is_expired(stale_after?, signed_at) {
        return None;
    }
    let late = match event.kind {
        KIND_ACTION_RESPONSE => {
            extract_supersedes_target(&event.tags).is_none()
                || !matches!(
                    broker::DecisionOutcome::from_response_content(&event.content),
                    Some(broker::DecisionOutcome::Reject)
                )
        }
        KIND_ACTION_REQUEST => extract_appeal_target(&event.tags).is_some(),
        _ => false,
    };
    late.then_some(PROPOSAL_EXPIRED)
}

// ── Which appeal a case takes ────────────────────────────────────────────────

/// Case states an appeal may reopen.
pub const CASE_STATES_APPEALABLE: [&str; 5] = [
    "decided",
    "delegated",
    "promoted",
    "precedent",
    "superseded",
];

/// The reason a relay gives for an appeal whose `case` tag names no case.
pub const APPEAL_CASE_MISSING: &str = "blocked: case_missing";

/// The reason a relay gives for an appeal whose own `d` is the id of a case.
/// An appeal is a 31402, addressable by `(kind, appellant, d)`: stored at a
/// case's id, it would replace the appellant's request that case holds
/// The appeal names its case in the `case` tag; its `d`
/// must be its own (for example `appeal:<case>:<n>`).
pub const APPEAL_D_NAMES_A_CASE: &str = "blocked: appeal_d_names_a_case";

/// The rule for an appeal's own `d` ([`APPEAL_D_NAMES_A_CASE`]):
/// `Some(reason)` when `appeal` is an appeal and `d_is_a_case` (the relay
/// holds a case whose id is the appeal's `d`). Any other event is `None`.
///
/// ```
/// use nostr_bbs_core::event::NostrEvent;
/// use nostr_bbs_core::governance::{appeal_d_refusal, APPEAL_D_NAMES_A_CASE};
/// let appeal = NostrEvent {
///     id: String::new(), pubkey: String::new(), created_at: 0, kind: 31402,
///     tags: vec![
///         vec!["d".into(), "other-case".into()],
///         vec!["case".into(), "case-1".into()],
///         vec!["e".into(), "ab".repeat(32), String::new(), "appeal".into()],
///     ],
///     content: String::new(), sig: String::new(),
/// };
/// assert_eq!(appeal_d_refusal(&appeal, true), Some(APPEAL_D_NAMES_A_CASE));
/// assert_eq!(appeal_d_refusal(&appeal, false), None);
/// ```
pub fn appeal_d_refusal(appeal: &NostrEvent, d_is_a_case: bool) -> Option<&'static str> {
    (appeal.kind == KIND_ACTION_REQUEST
        && extract_appeal_target(&appeal.tags).is_some()
        && d_is_a_case)
        .then_some(APPEAL_D_NAMES_A_CASE)
}

/// The reason a relay gives for an appeal signed by anyone but the author of
/// the request the case holds (compared case-insensitively).
pub const APPEAL_NO_STANDING: &str = "blocked: appeal_no_standing";

/// The reason a relay gives for an appeal whose `appeal`-marked `e` tag names
/// no decision it holds.
pub const APPEAL_TARGET_MISSING: &str = "blocked: appeal_target_missing";

/// The reason a relay gives for an appeal whose `appeal`-marked target is not
/// a canonical event id (64 lower-case hex digits): only the full id names a
/// decision. Refused before storage.
pub const APPEAL_TARGET_MALFORMED: &str = "invalid: appeal_target_malformed";

/// The reason a relay gives for an appeal that cites a decision on another
/// case than the one its `case` tag names.
pub const APPEAL_TARGET_MISMATCH: &str = "blocked: appeal_target_mismatch";

/// The prefix of the reason a relay gives for an appeal on a case that is not
/// decided (it is open, under review, already reopened, or closed); the case's
/// state follows the colon.
pub const APPEAL_CASE_NOT_APPEALABLE_PREFIX: &str = "blocked: case_not_appealable:";

/// What a relay holds for the case an appeal names in its `case` tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppealedCase<'a> {
    /// The author of the request the case holds: the only party with standing.
    pub created_by: &'a str,
    /// The case's state.
    pub state: &'a str,
}

/// Whether a relay must refuse `appeal`, a kind-31402 with an `appeal`-marked
/// `e` tag, because of the case it names and the decision it cites.
///
/// `case` is the case named by the appeal's `case` tag (`None` when the relay
/// holds no such case) and `cited_decision_case` the case of the decision the
/// `appeal`-marked `e` tag names (`None` when the relay holds no decision
/// whose full event id is that id). In this order the cited id must be
/// canonical ([`APPEAL_TARGET_MALFORMED`]), the case must exist ([`APPEAL_CASE_MISSING`]), the appellant
/// must be its requester of record ([`APPEAL_NO_STANDING`]), the cited decision
/// must exist ([`APPEAL_TARGET_MISSING`]) and be on that case
/// ([`APPEAL_TARGET_MISMATCH`]), and the case must be decided
/// ([`CASE_STATES_APPEALABLE`]; otherwise [`APPEAL_CASE_NOT_APPEALABLE_PREFIX`]
/// and the state). The shape (a `case` tag distinct from `d`) is checked
/// separately (`blocked: appeal_shape`).
///
/// A relay checks this before storing the appeal and reopens the case in the
/// same step that finds it decided, so of two appeals of one case exactly one
/// is stored; the other gets `blocked: case_not_appealable:reopened`. Any event
/// that is not an appeal is not checked here.
pub fn appeal_refusal(
    appeal: &NostrEvent,
    case: Option<&AppealedCase<'_>>,
    cited_decision_case: Option<&str>,
) -> Option<String> {
    if appeal.kind != KIND_ACTION_REQUEST {
        return None;
    }
    let cited_id = extract_appeal_target(&appeal.tags)?;
    if !crate::coordinate::is_lower_hex64(cited_id) {
        return Some(APPEAL_TARGET_MALFORMED.to_string());
    }
    let Some(case) = case else {
        return Some(APPEAL_CASE_MISSING.to_string());
    };
    if !case.created_by.eq_ignore_ascii_case(&appeal.pubkey) {
        return Some(APPEAL_NO_STANDING.to_string());
    }
    let Some(cited) = cited_decision_case else {
        return Some(APPEAL_TARGET_MISSING.to_string());
    };
    let named = appeal
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "case")
        .map(|t| t[1].as_str());
    if named != Some(cited) {
        return Some(APPEAL_TARGET_MISMATCH.to_string());
    }
    if !CASE_STATES_APPEALABLE.contains(&case.state) {
        return Some(format!("{APPEAL_CASE_NOT_APPEALABLE_PREFIX}{}", case.state));
    }
    None
}

// ── Which case ids an agent may open (per-agent namespace) ──────────────────

/// The reason a relay gives, under its `enforce` phase, for a non-kanban
/// kind-31402 whose `d` does not start with the case-id prefix an admin
/// assigned to its author's agent-registry row. The request is not stored.
pub const CASE_ID_OUTSIDE_AGENT_NAMESPACE: &str = "blocked: case_id_outside_agent_namespace";

/// The reason a relay gives, under its `enforce` phase, for a non-kanban
/// kind-31402 from a registered agent that has no case-id prefix assigned. The
/// request is not stored; an admin assigns the prefix, then the agent
/// publishes again.
pub const AGENT_CASE_PREFIX_UNASSIGNED: &str = "blocked: agent_case_prefix_unassigned";

/// The longest case-id prefix an admin may assign.
pub const CASE_PREFIX_MAX_LEN: usize = 32;

/// Whether `c` may appear in a case-id prefix: lower-case ASCII letters,
/// digits, `-`, `_`, `.` and `:`. Case ids are compared byte for byte, so a
/// prefix is kept to characters that read the same everywhere they are shown
/// and need no escaping in a URL, a SQL literal or a JSON string.
pub fn is_case_prefix_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.' | ':')
}

/// Whether two prefixes claim a common case id: one is a prefix of the other
/// (equal prefixes included).
pub fn case_prefixes_overlap(a: &str, b: &str) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Why a case-id prefix may not be assigned.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CasePrefixError {
    /// The prefix is empty, which would claim every case id.
    #[error("case_prefix must not be empty")]
    Empty,
    /// The prefix is longer than [`CASE_PREFIX_MAX_LEN`].
    #[error("case_prefix is longer than {CASE_PREFIX_MAX_LEN} characters")]
    TooLong,
    /// The prefix holds a character outside [`is_case_prefix_char`].
    #[error("case_prefix may hold only a-z, 0-9, '-', '_', '.' and ':' (found {0:?})")]
    Character(char),
    /// The prefix overlaps the kanban namespace
    /// ([`crate::KANBAN_APPROVAL_D_PREFIX`]), which belongs to members' kanban
    /// approval requests.
    #[error("case_prefix overlaps the kanban namespace \"kanban-approval:\"")]
    KanbanNamespace,
    /// The prefix overlaps another agent's prefix (the other prefix is named).
    #[error("case_prefix overlaps another agent's prefix {0:?}")]
    Overlaps(String),
}

/// Whether `prefix` may be assigned to an agent whose fellow agents hold
/// `others` (their assigned prefixes; the agent's own current prefix is not
/// among them). A prefix is refused when it is empty, too long, uses a
/// character outside [`is_case_prefix_char`], overlaps the kanban namespace,
/// or overlaps (is a prefix of, is prefixed by, or equals) another agent's.
pub fn case_prefix_refusal(prefix: &str, others: &[&str]) -> Result<(), CasePrefixError> {
    if prefix.is_empty() {
        return Err(CasePrefixError::Empty);
    }
    if prefix.chars().count() > CASE_PREFIX_MAX_LEN {
        return Err(CasePrefixError::TooLong);
    }
    if let Some(c) = prefix.chars().find(|c| !is_case_prefix_char(*c)) {
        return Err(CasePrefixError::Character(c));
    }
    if case_prefixes_overlap(prefix, crate::kanban::KANBAN_APPROVAL_D_PREFIX) {
        return Err(CasePrefixError::KanbanNamespace);
    }
    if let Some(other) = others
        .iter()
        .find(|o| !o.is_empty() && case_prefixes_overlap(prefix, o))
    {
        return Err(CasePrefixError::Overlaps((*other).to_string()));
    }
    Ok(())
}

/// Whether the per-agent namespace rule applies to `event`: a kind-31402 that
/// opens or re-posts the case its `d` names. A kanban approval request keeps
/// its own namespace rule ([`crate::kanban_namespace_refusal`]), and an appeal
/// (an `e` tag marked `appeal`) reopens the case its `case` tag names rather
/// than opening one, so neither is checked here.
pub fn agent_namespace_applies(event: &NostrEvent) -> bool {
    event.kind == KIND_ACTION_REQUEST
        && !crate::kanban::is_kanban_approval_request(event)
        && extract_appeal_target(&event.tags).is_none()
}

/// The per-agent namespace rule for a kind-31402: `Some(reason)` when its
/// author's agent may not open the case its `d` names.
///
/// `prefix` is the case-id prefix assigned to the author's agent-registry
/// row, or `None` when none is assigned (an empty string counts as none). A
/// request the rule does not apply to ([`agent_namespace_applies`]) is never
/// refused. The `d` is compared byte for byte, as everywhere else.
///
/// A relay runs this in two phases: under `warn` it admits the request and
/// logs the reason; under `enforce` it refuses the request before storage with
/// the reason ([`CASE_ID_OUTSIDE_AGENT_NAMESPACE`] or
/// [`AGENT_CASE_PREFIX_UNASSIGNED`]).
pub fn agent_namespace_refusal(event: &NostrEvent, prefix: Option<&str>) -> Option<&'static str> {
    if !agent_namespace_applies(event) {
        return None;
    }
    let Some(prefix) = prefix.filter(|p| !p.is_empty()) else {
        return Some(AGENT_CASE_PREFIX_UNASSIGNED);
    };
    let d = extract_d_tag(&event.tags).unwrap_or("");
    (!d.starts_with(prefix)).then_some(CASE_ID_OUTSIDE_AGENT_NAMESPACE)
}

// ── Governance envelopes a kind-5 may not delete ────────────────────────────

/// The reason a relay gives for a kind-5 deletion that names a governance
/// event the relay has projected: a 31402 a case holds, a 31403 with a
/// decision row (a first-order decision or a supersession), or an appeal the
/// relay admitted. The deletion is refused whole, before anything is deleted.
/// Without this a signer (or a moderator) could delete the signed envelope of
/// a decision in force while its decision row survived, and a consumer that
/// verifies each 31403 itself could no longer fetch the evidence.
pub const GOVERNANCE_EVENT_PROTECTED: &str = "blocked: governance_event_protected";

/// The governance kinds whose events a relay projects into case and decision
/// rows (31402 requests and appeals, 31403 decisions and supersessions). The
/// other governance kinds (31400, 31401, 31404, 31405) have no projection row,
/// so a kind-5 may delete them.
pub const PROJECTED_GOVERNANCE_KINDS: [u64; 2] = [KIND_ACTION_REQUEST, KIND_ACTION_RESPONSE];

/// The addresses a kind-5 names with `a` tags (`<kind>:<pubkey>:<d>`) whose
/// kind is one of [`PROJECTED_GOVERNANCE_KINDS`], as `(kind, pubkey, d)`. A
/// relay looks up the stored versions at each (up to the deletion's
/// `created_at`) before it lets the deletion run.
///
/// Each value is read by [`crate::coordinate::parse_coordinate`], the parser
/// the relay's deleter also uses (the two used to differ,
/// so `31403.0` passed this check and was then deleted as kind 31403). A
/// value that is not canonical is not returned here; a relay refuses the
/// whole kind-5 first ([`crate::coordinate::deletion_target_refusal`]).
pub fn deletion_governance_addresses(deletion: &NostrEvent) -> Vec<(u64, &str, &str)> {
    crate::coordinate::deletion_coordinates(deletion)
        .into_iter()
        .filter(|c| PROJECTED_GOVERNANCE_KINDS.contains(&c.kind))
        .map(|c| (c.kind, c.pubkey, c.d))
        .collect()
}

// ── Governance event validation (P2: authz / append-only audit log) ──────────

/// Reasons a governance control-surface event can fail validation.
///
/// Mirrors the structure/style of
/// [`crate::moderation_events::ModerationEventError`] so callers can adopt the
/// same handling pattern.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GovernanceEventError {
    /// The event kind is outside the governance range (31400-31405).
    #[error("kind {0} is not a governance event kind")]
    UnknownKind(u64),

    /// The `d` tag required by parameterized-replaceable semantics is missing.
    #[error("missing `d` tag")]
    MissingDTag,

    /// The `d` tag is present but empty.
    #[error("`d` tag is empty")]
    EmptyDTag,
}

/// Validate that `event` is a well-formed governance control-surface event.
pub fn validate_governance_event(event: &NostrEvent) -> Result<(), GovernanceEventError> {
    // (a) kind must be in the governance range.
    if !is_governance_kind(event.kind) {
        return Err(GovernanceEventError::UnknownKind(event.kind));
    }

    // All governance kinds are NIP-33 parameterized-replaceable: require a
    // non-empty `d` tag.
    let d = extract_d_tag(&event.tags).ok_or(GovernanceEventError::MissingDTag)?;
    if d.is_empty() {
        return Err(GovernanceEventError::EmptyDTag);
    }

    Ok(())
}

// ── Agent Registry ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredAgent {
    pub pubkey: String,
    pub name: String,
    pub description: String,
    pub registered_by: String,
    pub registered_at: u64,
    pub rate_limit_per_min: u32,
    pub active: bool,
}

// ═══════════════════════════════════════════════════════════════════════════
// Broker Case Domain Model (ported from VisionClaw ADR-041/057)
// ═══════════════════════════════════════════════════════════════════════════

pub mod broker {
    use super::*;
    use thiserror::Error;

    // ── Errors ──────────────────────────────────────────────────────────

    #[derive(Debug, Error, PartialEq, Eq)]
    pub enum CaseError {
        #[error("self-review forbidden: broker {broker} is the case creator")]
        SelfReview { broker: String },

        #[error("case already terminal in state {0:?}; no further decisions allowed")]
        AlreadyTerminal(CaseState),

        #[error("invalid transition from {from:?} to {to:?}")]
        InvalidTransition { from: CaseState, to: CaseState },

        #[error("amendment outcome requires a non-empty diff")]
        MissingAmendmentDiff,

        #[error("delegation outcome requires a non-empty delegate pubkey")]
        MissingDelegateTarget,

        /// A superseding kind-31403 was signed by a party who is neither the
        /// original decision's signer nor a higher governance role
        /// (`DDD-judgment-broker-context.md` §7a.1, F6). The authority gradient
        /// the governance plane exists to hold is not collapsed by supersession.
        #[error("unauthorised supersession: {superseder} is neither the original signer nor a higher governance role")]
        UnauthorisedSupersession { superseder: String },

        /// A supersession carried no stated reason
        /// (`DDD-judgment-broker-context.md` §7a.2 point 3, F6).
        #[error("supersession requires a stated reason")]
        MissingSupersessionReason,
    }

    // ── Value Objects ───────────────────────────────────────────────────

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum CaseCategory {
        ContributorMeshShare,
        WorkflowReview,
        PolicyException,
        TrustAlert,
        ManualSubmission,
        KnowledgeEnrichment,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SubjectKind {
        WorkArtifact,
        SkillPackage,
        AutomationProposal,
        PolicyException,
        Opaque,
    }

    #[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
    #[serde(rename_all = "snake_case")]
    pub enum ShareState {
        Private,
        Team,
        Mesh,
    }

    impl ShareState {
        pub fn can_advance_to(self, next: ShareState) -> bool {
            matches!(
                (self, next),
                (ShareState::Private, ShareState::Team)
                    | (ShareState::Team, ShareState::Mesh)
                    | (ShareState::Private, ShareState::Mesh)
            )
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct SubjectRef {
        pub kind: SubjectKind,
        pub id: String,
        #[serde(default)]
        pub from_state: Option<ShareState>,
        #[serde(default)]
        pub to_state: Option<ShareState>,
    }

    #[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum CaseState {
        Open,
        UnderReview,
        Decided,
        Delegated,
        Promoted,
        Precedent,
        Closed,
        /// A published decision on this case has been referenced and replaced by
        /// a newer authorised kind-31403 (`DDD-judgment-broker-context.md`
        /// §7a.3, F6). Terminal *for the superseded event* — the event is never
        /// mutated — but the case is not: an appeal can reopen it, and a further
        /// authorised supersession can chain forward.
        Superseded,
        /// A resolved/rejected/superseded case is under human review again after
        /// an appeal (`DDD-judgment-broker-context.md` §7a.3, F6). Non-terminal:
        /// a new kind-31403 decision resolves it.
        Reopened,
    }

    impl CaseState {
        pub fn is_terminal(self) -> bool {
            matches!(
                self,
                CaseState::Decided
                    | CaseState::Delegated
                    | CaseState::Promoted
                    | CaseState::Precedent
                    | CaseState::Closed
                    // `Superseded` is terminal for the *event*: a plain
                    // `record_decision` will not touch it. The only paths out are
                    // an authorised `supersede` (which explicitly acts on a
                    // superseded/decided case) or a `reopen` via appeal.
                    | CaseState::Superseded
            )
        }

        /// Canonical persisted string for the `broker_cases.state` column.
        pub fn as_str(self) -> &'static str {
            match self {
                CaseState::Open => "open",
                CaseState::UnderReview => "under_review",
                CaseState::Decided => "decided",
                CaseState::Delegated => "delegated",
                CaseState::Promoted => "promoted",
                CaseState::Precedent => "precedent",
                CaseState::Closed => "closed",
                CaseState::Superseded => "superseded",
                CaseState::Reopened => "reopened",
            }
        }

        /// Parse a persisted `broker_cases.state` string.
        ///
        /// Lenient by design. The pre-orchestrator projection wrote ad-hoc
        /// strings (`resolved`/`rejected`) that are not `CaseState` variants;
        /// those map to `Decided` (both are terminal decisions). An unrecognised
        /// value falls back to `Open` so a case is never left unreachable.
        pub fn parse(s: &str) -> CaseState {
            match s {
                "under_review" => CaseState::UnderReview,
                "decided" | "resolved" | "rejected" => CaseState::Decided,
                "delegated" => CaseState::Delegated,
                "promoted" => CaseState::Promoted,
                "precedent" => CaseState::Precedent,
                "closed" => CaseState::Closed,
                "superseded" => CaseState::Superseded,
                "reopened" => CaseState::Reopened,
                _ => CaseState::Open,
            }
        }
    }

    impl CaseCategory {
        /// Parse a persisted `broker_cases.category` string; unknown values fall
        /// back to `ManualSubmission` (the projection default).
        pub fn parse(s: &str) -> CaseCategory {
            match s {
                "contributor_mesh_share" => CaseCategory::ContributorMeshShare,
                "workflow_review" => CaseCategory::WorkflowReview,
                "policy_exception" => CaseCategory::PolicyException,
                "trust_alert" => CaseCategory::TrustAlert,
                "knowledge_enrichment" => CaseCategory::KnowledgeEnrichment,
                _ => CaseCategory::ManualSubmission,
            }
        }
    }

    impl ShareState {
        /// Parse a persisted share-state string; `None` when absent/unrecognised.
        pub fn parse(s: &str) -> Option<ShareState> {
            match s {
                "private" => Some(ShareState::Private),
                "team" => Some(ShareState::Team),
                "mesh" => Some(ShareState::Mesh),
                _ => None,
            }
        }
    }

    /// What a human decided about a case, as carried in a signed kind-31403.
    ///
    /// # `Promote`/`Demote` carry an IRI, not a pattern id
    ///
    /// `Promote` was specified with a `pattern_id` field and shipped with no
    /// producer and no consumer — the projection published only
    /// `{action, reasoning}`, so nothing ever wrote a `pattern_id` and nothing
    /// ever read one (`docs/prd/prd-gap-close-forum.md`). Its first real
    /// consumer is ontology promotion (ADR-2013), where the thing being
    /// promoted is a corpus page addressed by its OKF `resource` IRI. The field
    /// is therefore `iri`, not a rename of a value anyone held: there was no
    /// such value. `Demote` is its inverse and is new.
    ///
    /// Both carry the IRI **redundantly** with the 31402's `context_url` tag.
    /// That is deliberate: the signed human decision must name the subject it
    /// decided on in its own signed bytes, so the apply path can never be
    /// pointed at a different page by a later edit to the request.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(tag = "action", rename_all = "snake_case")]
    pub enum DecisionOutcome {
        Approve,
        Reject,
        Amend {
            diff: String,
        },
        Delegate {
            delegate_to: String,
        },
        /// Raise the named subject to `status: stable`, stamping the signer as
        /// a `verified` actor (ADR-2013).
        Promote {
            iri: String,
        },
        /// Lower the named subject to `status: deprecated` (ADR-2013). The
        /// inverse of [`Self::Promote`], and the only decision that may be
        /// raised about an already-stable subject.
        Demote {
            iri: String,
        },
        Precedent {
            scope: String,
        },
    }

    impl DecisionOutcome {
        pub fn action_str(&self) -> &'static str {
            match self {
                DecisionOutcome::Approve => "approve",
                DecisionOutcome::Reject => "reject",
                DecisionOutcome::Amend { .. } => "amend",
                DecisionOutcome::Delegate { .. } => "delegate",
                DecisionOutcome::Promote { .. } => "promote",
                DecisionOutcome::Demote { .. } => "demote",
                DecisionOutcome::Precedent { .. } => "precedent",
            }
        }

        /// Parse a decision outcome from a signed 31403 ActionResponse content
        /// payload.
        ///
        /// The content is the internally-tagged `DecisionOutcome` JSON:
        /// `{"action":"delegate","delegate_to":"<pubkey>", ...}`. The binary
        /// forms carry no detail (`{"action":"approve"}`); the non-binary forms
        /// carry the typed detail field their variant requires (`delegate_to`,
        /// `iri`, `scope`, `diff`). Extra fields — notably the human's
        /// free-text `reasoning` — are ignored. Returns `None` when the action is
        /// unrecognised or a required detail field is missing, so a malformed
        /// response is rejected rather than silently parked.
        pub fn from_response_content(content: &str) -> Option<Self> {
            serde_json::from_str::<Self>(content).ok()
        }

        /// The typed detail payload for the `broker_decisions.outcome_detail`
        /// column: the delegate target, promoted pattern id, precedent scope, or
        /// amendment diff. `None` for the binary approve/reject outcomes.
        pub fn detail(&self) -> Option<&str> {
            match self {
                DecisionOutcome::Approve | DecisionOutcome::Reject => None,
                DecisionOutcome::Amend { diff } => Some(diff.as_str()),
                DecisionOutcome::Delegate { delegate_to } => Some(delegate_to.as_str()),
                DecisionOutcome::Promote { iri } | DecisionOutcome::Demote { iri } => {
                    Some(iri.as_str())
                }
                DecisionOutcome::Precedent { scope } => Some(scope.as_str()),
            }
        }
    }

    // ── Supersession authority (F6, DDD §7a.1) ──────────────────────────

    /// Governance-role rank for the supersession-authority gradient
    /// (`DDD-judgment-broker-context.md` §7a.1). Higher rank = more authority.
    ///
    /// The free-form `broker_roles.role` strings map here; the relay combines
    /// this with its own whitelist admin/owner status (an owner/admin outranks a
    /// moderator/member — the canon's worked example). An unrecognised role is
    /// rank 0 (member-equivalent). The absolute numbers are meaningless; only the
    /// *ordering* is load-bearing — supersession by a different signer requires a
    /// strictly greater rank than the original signer's.
    pub fn governance_role_rank(role: &str) -> u8 {
        match role {
            "owner" => 4,
            "admin" => 3,
            "moderator" => 2,
            "reviewer" => 1,
            _ => 0,
        }
    }

    /// The outcome of the §7a.1 authority check for a superseding kind-31403.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SupersedeAuthority {
        /// The superseder is the `did:nostr` that signed the original decision,
        /// acting on their own decision.
        OriginalSigner,
        /// The superseder holds a governance role strictly above the original
        /// signer's role at the time of supersession.
        HigherRole,
        /// Neither — the supersession must be rejected (§7a.1).
        Unauthorised,
    }

    impl SupersedeAuthority {
        pub fn is_authorised(self) -> bool {
            !matches!(self, SupersedeAuthority::Unauthorised)
        }
    }

    /// Decide whether a superseder may supersede a decision the `original_signer`
    /// published, per `DDD-judgment-broker-context.md` §7a.1.
    ///
    /// Authorised iff the superseder IS the original signer, or holds a role rank
    /// *strictly greater* than the original signer's. An equal- or lower-rank
    /// different signer is `Unauthorised`: the authority gradient is not collapsed
    /// by supersession. Pure over its inputs; the relay supplies the ranks from
    /// its role/admin tables.
    pub fn supersede_authority(
        original_signer: &str,
        superseder: &str,
        original_rank: u8,
        superseder_rank: u8,
    ) -> SupersedeAuthority {
        if superseder == original_signer {
            SupersedeAuthority::OriginalSigner
        } else if superseder_rank > original_rank {
            SupersedeAuthority::HigherRole
        } else {
            SupersedeAuthority::Unauthorised
        }
    }

    // ── Aggregate: Decision History Entry ────────────────────────────────

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct DecisionHistoryEntry {
        pub decision_id: String,
        pub outcome: DecisionOutcome,
        pub broker_pubkey: String,
        pub decided_at: u64,
        pub prior_decision_id: Option<String>,
        pub reasoning: String,
    }

    // ── Aggregate Root: BrokerCase ──────────────────────────────────────

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct BrokerCase {
        pub id: String,
        pub category: CaseCategory,
        pub subject: SubjectRef,
        pub title: String,
        pub summary: String,
        pub state: CaseState,
        pub priority: u8,
        pub created_by: String,
        pub created_at: u64,
        pub updated_at: u64,
        pub assigned_to: Option<String>,
        pub history: Vec<DecisionHistoryEntry>,
        #[serde(default)]
        pub metadata: HashMap<String, String>,
        pub nostr_event_id: Option<String>,
    }

    impl BrokerCase {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            id: impl Into<String>,
            category: CaseCategory,
            subject: SubjectRef,
            title: impl Into<String>,
            summary: impl Into<String>,
            created_by: impl Into<String>,
            priority: u8,
            now: u64,
        ) -> Self {
            Self {
                id: id.into(),
                category,
                subject,
                title: title.into(),
                summary: summary.into(),
                state: CaseState::Open,
                priority,
                created_by: created_by.into(),
                created_at: now,
                updated_at: now,
                assigned_to: None,
                history: Vec::new(),
                metadata: HashMap::new(),
                nostr_event_id: None,
            }
        }

        pub fn claim(
            &mut self,
            broker_pubkey: impl Into<String>,
            now: u64,
        ) -> Result<(), CaseError> {
            let b = broker_pubkey.into();
            if b == self.created_by {
                return Err(CaseError::SelfReview { broker: b });
            }
            match self.state {
                CaseState::Open => {
                    self.state = CaseState::UnderReview;
                    self.assigned_to = Some(b);
                    self.updated_at = now;
                    Ok(())
                }
                CaseState::UnderReview => {
                    if self.assigned_to.as_deref() == Some(b.as_str()) {
                        Ok(())
                    } else {
                        Err(CaseError::InvalidTransition {
                            from: self.state,
                            to: CaseState::UnderReview,
                        })
                    }
                }
                other => Err(CaseError::AlreadyTerminal(other)),
            }
        }

        pub fn release(&mut self, now: u64) -> Result<(), CaseError> {
            if self.state != CaseState::UnderReview {
                return Err(CaseError::InvalidTransition {
                    from: self.state,
                    to: CaseState::Open,
                });
            }
            self.state = CaseState::Open;
            self.assigned_to = None;
            self.updated_at = now;
            Ok(())
        }

        pub fn record_decision(
            &mut self,
            decision_id: impl Into<String>,
            outcome: DecisionOutcome,
            broker_pubkey: impl Into<String>,
            reasoning: impl Into<String>,
            now: u64,
        ) -> Result<&DecisionHistoryEntry, CaseError> {
            let broker = broker_pubkey.into();

            if broker == self.created_by {
                return Err(CaseError::SelfReview { broker });
            }

            if self.state.is_terminal() {
                return Err(CaseError::AlreadyTerminal(self.state));
            }

            match &outcome {
                DecisionOutcome::Amend { diff } if diff.trim().is_empty() => {
                    return Err(CaseError::MissingAmendmentDiff);
                }
                DecisionOutcome::Delegate { delegate_to } if delegate_to.trim().is_empty() => {
                    return Err(CaseError::MissingDelegateTarget);
                }
                _ => {}
            }

            let prior_decision_id = self.history.last().map(|e| e.decision_id.clone());
            let entry = DecisionHistoryEntry {
                decision_id: decision_id.into(),
                outcome: outcome.clone(),
                broker_pubkey: broker,
                decided_at: now,
                prior_decision_id,
                reasoning: reasoning.into(),
            };

            self.history.push(entry);

            self.state = match outcome {
                DecisionOutcome::Approve
                | DecisionOutcome::Reject
                | DecisionOutcome::Amend { .. }
                // A demotion is a resolved decision like any other; it gets no
                // `Demoted` state of its own because nothing branches on one.
                // `Promoted` exists only because it predates this enum's first
                // consumer — the outcome, not the state, is what the apply path
                // reads, and that is recorded in `broker_decisions.outcome`.
                | DecisionOutcome::Demote { .. } => CaseState::Decided,
                DecisionOutcome::Delegate { .. } => CaseState::Delegated,
                DecisionOutcome::Promote { .. } => CaseState::Promoted,
                DecisionOutcome::Precedent { .. } => CaseState::Precedent,
            };
            self.updated_at = now;

            Ok(self.history.last().expect("just pushed"))
        }

        pub fn latest_decision_id(&self) -> Option<&str> {
            self.history.last().map(|e| e.decision_id.as_str())
        }

        /// Supersede a prior published decision on this case
        /// (`DDD-judgment-broker-context.md` §7a, F6).
        ///
        /// Supersession is a *new* authorised decision that references the prior
        /// one; the prior decision is never mutated — it stays in `history` as the
        /// audit record and the case moves to `Superseded`. Per §7a.2 the
        /// superseding decision carries the superseder's own `DecisionOutcome`
        /// (e.g. a `Reject` that revokes a prior `Approve` — a "Revoke"), a
        /// reference to the superseded decision, and a stated reason.
        ///
        /// Authority-gated (§7a.1): the caller passes the pre-computed
        /// [`SupersedeAuthority`] (the relay derives it from the original signer +
        /// role ranks). An `Unauthorised` authority is rejected here with a
        /// testable error, exactly as the relay `RelayGovernanceGate` rejects it
        /// on ingest — this method is the pure, unit-testable seam behind that
        /// gate. A missing reason is rejected (§7a.2 point 3).
        ///
        /// Unlike [`Self::record_decision`], this deliberately does NOT reject a
        /// terminal (`Decided`/`Superseded`) case — superseding a *resolved*
        /// decision is the whole point (§7a.3: `Resolved/Rejected/Superseded
        /// --(superseding 31403)--> Superseded`). The self-review guard still
        /// applies: a superseder may not be the case creator.
        #[allow(clippy::too_many_arguments)]
        pub fn supersede(
            &mut self,
            superseding_decision_id: impl Into<String>,
            superseded_decision_id: impl Into<String>,
            outcome: DecisionOutcome,
            superseder_pubkey: impl Into<String>,
            reason: impl Into<String>,
            authority: SupersedeAuthority,
            now: u64,
        ) -> Result<&DecisionHistoryEntry, CaseError> {
            let superseder = superseder_pubkey.into();

            if !authority.is_authorised() {
                return Err(CaseError::UnauthorisedSupersession { superseder });
            }

            let reason = reason.into();
            if reason.trim().is_empty() {
                return Err(CaseError::MissingSupersessionReason);
            }

            if superseder == self.created_by {
                return Err(CaseError::SelfReview { broker: superseder });
            }

            // The superseding decision's own outcome is validated with the same
            // detail-completeness rules as a first-order decision.
            match &outcome {
                DecisionOutcome::Amend { diff } if diff.trim().is_empty() => {
                    return Err(CaseError::MissingAmendmentDiff);
                }
                DecisionOutcome::Delegate { delegate_to } if delegate_to.trim().is_empty() => {
                    return Err(CaseError::MissingDelegateTarget);
                }
                _ => {}
            }

            let entry = DecisionHistoryEntry {
                decision_id: superseding_decision_id.into(),
                outcome,
                broker_pubkey: superseder,
                decided_at: now,
                // The provenance link points at the decision this one supersedes,
                // not merely the chronologically prior one — the reference the
                // canon (§7a.2) requires.
                prior_decision_id: Some(superseded_decision_id.into()),
                reasoning: reason,
            };
            self.history.push(entry);
            self.state = CaseState::Superseded;
            self.updated_at = now;

            Ok(self.history.last().expect("just pushed"))
        }

        /// Reopen a resolved/rejected/superseded case for a fresh human decision
        /// after an appeal (`DDD-judgment-broker-context.md` §7a.3, F6).
        ///
        /// An appeal is a fresh kind-31402 (`ActionRequest`) citing the prior
        /// decision; it *reopens* the case (→ `Reopened`) but does not itself
        /// overturn anything. The overturning, if any, is a subsequent kind-31403
        /// under §7a.1 authority applied to the now-`Reopened` case. Rejects a
        /// case that is not in an appealable terminal state.
        pub fn reopen(&mut self, now: u64) -> Result<(), CaseError> {
            match self.state {
                CaseState::Decided
                | CaseState::Delegated
                | CaseState::Promoted
                | CaseState::Precedent
                | CaseState::Superseded => {
                    self.state = CaseState::Reopened;
                    self.updated_at = now;
                    Ok(())
                }
                other => Err(CaseError::InvalidTransition {
                    from: other,
                    to: CaseState::Reopened,
                }),
            }
        }
    }

    // ── Decision Orchestrator ───────────────────────────────────────────

    #[derive(Debug, Clone)]
    pub struct ShareTransitionPlan {
        pub case_id: String,
        pub subject: SubjectRef,
        pub from: ShareState,
        pub to: ShareState,
        pub approved_by: String,
    }

    #[derive(Debug, Clone)]
    pub struct DecisionReport {
        pub case_id: String,
        pub entry: DecisionHistoryEntry,
        pub share_plan: Option<ShareTransitionPlan>,
    }

    #[derive(Debug, Error)]
    pub enum OrchestrationError {
        #[error(transparent)]
        Case(#[from] CaseError),

        #[error("share transition rejected: {0}")]
        ShareTransitionRejected(String),
    }

    #[derive(Debug, Default, Clone)]
    pub struct DecisionOrchestrator;

    impl DecisionOrchestrator {
        pub fn decide(
            &self,
            case: &mut BrokerCase,
            decision_id: impl Into<String>,
            outcome: DecisionOutcome,
            broker_pubkey: impl Into<String>,
            reasoning: impl Into<String>,
            now: u64,
        ) -> Result<DecisionReport, OrchestrationError> {
            let broker_pubkey_s = broker_pubkey.into();
            let outcome_clone = outcome.clone();

            let entry = case
                .record_decision(decision_id, outcome, &broker_pubkey_s, reasoning, now)?
                .clone();

            let share_plan = match (&case.category, &outcome_clone) {
                (
                    CaseCategory::ContributorMeshShare,
                    DecisionOutcome::Approve | DecisionOutcome::Promote { .. },
                ) => build_share_plan(case, &broker_pubkey_s)?,
                _ => None,
            };

            Ok(DecisionReport {
                case_id: case.id.clone(),
                entry,
                share_plan,
            })
        }
    }

    fn build_share_plan(
        case: &BrokerCase,
        approved_by: &str,
    ) -> Result<Option<ShareTransitionPlan>, OrchestrationError> {
        let (Some(from), Some(to)) = (case.subject.from_state, case.subject.to_state) else {
            return Ok(None);
        };
        if !from.can_advance_to(to) {
            return Err(OrchestrationError::ShareTransitionRejected(format!(
                "{from:?} -> {to:?} is not a forward transition"
            )));
        }
        Ok(Some(ShareTransitionPlan {
            case_id: case.id.clone(),
            subject: case.subject.clone(),
            from,
            to,
            approved_by: approved_by.to_string(),
        }))
    }

    // ── 31403 ActionResponse projection (COM-16 / F3) ───────────────────────

    /// The orchestrator-load-bearing fields of a persisted broker case.
    ///
    /// The relay stores a case as a flat `broker_cases` row; this is the subset
    /// the [`DecisionOrchestrator`] reads when applying the next decision
    /// (category and share-states drive the share plan; `state` gates the
    /// terminal check; `created_by` gates self-review; `latest_decision_id`
    /// links the provenance chain). The cosmetic fields (title/summary/priority)
    /// are irrelevant to the transition and are not carried here.
    #[derive(Debug, Clone)]
    pub struct CaseSnapshot {
        pub id: String,
        pub category: CaseCategory,
        pub created_by: String,
        pub state: CaseState,
        pub from_state: Option<ShareState>,
        pub to_state: Option<ShareState>,
        pub latest_decision_id: Option<String>,
    }

    impl CaseSnapshot {
        /// Rebuild a [`BrokerCase`] aggregate from its flat D1 projection so a
        /// caller (the relay worker's 31403 projection) can apply the next
        /// decision through [`DecisionOrchestrator::decide`].
        ///
        /// Only the orchestrator-read fields are load-bearing; the cosmetic
        /// fields are defaulted. The latest decision id is seeded as a single
        /// history entry so a follow-on decision links its predecessor — only
        /// that entry's `decision_id` matters for the provenance chain.
        pub fn hydrate(&self, now: u64) -> BrokerCase {
            let mut case = BrokerCase::new(
                self.id.clone(),
                self.category.clone(),
                SubjectRef {
                    kind: SubjectKind::Opaque,
                    id: String::new(),
                    from_state: self.from_state,
                    to_state: self.to_state,
                },
                String::new(),
                String::new(),
                self.created_by.clone(),
                50,
                now,
            );
            case.state = self.state;
            if let Some(prior) = &self.latest_decision_id {
                case.history.push(DecisionHistoryEntry {
                    decision_id: prior.clone(),
                    outcome: DecisionOutcome::Approve,
                    broker_pubkey: String::new(),
                    decided_at: 0,
                    prior_decision_id: None,
                    reasoning: String::new(),
                });
            }
            case
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    #[test]
    fn priority_labels_map_to_distinct_ranks_not_the_default() {
        use super::{priority_rank, ActionPriority};
        for (label, rank) in [("critical", 100), ("high", 75), ("medium", 50), ("low", 25)] {
            assert_eq!(priority_rank(Some(label)), rank, "{label}");
            assert_eq!(ActionPriority::parse(label).map(|p| p.rank()), Some(rank));
        }
        assert_eq!(priority_rank(Some("HIGH")), 75);
        assert_eq!(priority_rank(Some("7")), 7, "legacy integers pass through");
        assert_eq!(priority_rank(Some("100")), 100);
        assert_eq!(priority_rank(Some("101")), 100, "nothing outranks critical");
        assert_eq!(priority_rank(Some("4294967295")), 100);
        assert_eq!(
            priority_rank(Some("4294967296")),
            50,
            "out of range is unrecognised"
        );
        assert_eq!(priority_rank(Some("urgent")), 50);
        assert_eq!(priority_rank(None), 50);
    }

    use super::broker::*;
    use super::*;

    #[test]
    fn governance_kind_range() {
        assert!(is_governance_kind(31400));
        assert!(is_governance_kind(31405));
        assert!(!is_governance_kind(31399));
        assert!(!is_governance_kind(31406));
    }

    // ---- P2: governance event authz / append-only audit log ----

    fn gov_event(kind: u64, d: &str) -> NostrEvent {
        NostrEvent {
            id: "00".repeat(32),
            pubkey: "11".repeat(32),
            created_at: 1_700_000_000,
            kind,
            tags: vec![vec!["d".to_string(), d.to_string()]],
            content: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn governance_validator_rejects_out_of_range_kind() {
        let ev = gov_event(31399, "x");
        assert_eq!(
            validate_governance_event(&ev),
            Err(GovernanceEventError::UnknownKind(31399)),
        );
        let ev2 = gov_event(31406, "x");
        assert_eq!(
            validate_governance_event(&ev2),
            Err(GovernanceEventError::UnknownKind(31406)),
        );
    }

    #[test]
    fn governance_validator_accepts_in_range_kind() {
        let ev = gov_event(KIND_PANEL_DEFINITION, "panel-1");
        assert!(validate_governance_event(&ev).is_ok());
    }

    #[test]
    fn governance_validator_requires_non_empty_d_tag() {
        let mut ev = gov_event(KIND_PANEL_STATE, "x");
        ev.tags.clear();
        assert_eq!(
            validate_governance_event(&ev),
            Err(GovernanceEventError::MissingDTag),
        );
        let ev_empty = gov_event(KIND_PANEL_STATE, "");
        assert_eq!(
            validate_governance_event(&ev_empty),
            Err(GovernanceEventError::EmptyDTag),
        );
    }

    #[test]
    fn governance_kinds_are_pairwise_distinct() {
        // Regression guard: KIND_PANEL_RETIRED once collided
        // with a second constant on 31405. Every governance kind must be unique
        // and inside GOVERNANCE_KIND_RANGE.
        let kinds = [
            KIND_PANEL_DEFINITION,
            KIND_PANEL_STATE,
            KIND_ACTION_REQUEST,
            KIND_ACTION_RESPONSE,
            KIND_PANEL_UPDATE,
            KIND_PANEL_RETIRED,
        ];
        let unique: std::collections::HashSet<u64> = kinds.iter().copied().collect();
        assert_eq!(unique.len(), kinds.len(), "governance kind collision");
        assert!(kinds.iter().all(|k| GOVERNANCE_KIND_RANGE.contains(k)));
    }

    #[test]
    fn extract_d_tag_from_tags() {
        let tags = vec![
            vec!["e".into(), "abc".into()],
            vec!["d".into(), "my-panel".into()],
            vec!["p".into(), "deadbeef".into()],
        ];
        assert_eq!(extract_d_tag(&tags), Some("my-panel"));
    }

    #[test]
    fn panel_definition_roundtrip() {
        let panel = PanelDefinition {
            title: "Test Panel".into(),
            description: "A test".into(),
            version: "1.0.0".into(),
            schema: PanelSchema::ActionInbox,
            fields: vec![FieldDef {
                name: "entity".into(),
                field_type: FieldType::String,
                label: "Entity URN".into(),
            }],
            actions: vec![ActionDef {
                id: "approve".into(),
                label: "Approve".into(),
                style: ActionStyle::Primary,
            }],
            layout: LayoutHint::InboxTable,
            capabilities: vec![PanelCapability::BulkAction, PanelCapability::Filter],
            refresh_secs: 30,
            task_properties: Some(TaskProperties::new(
                Verifiability::Partial,
                Reversibility::Compensable,
                Stakes::Significant,
            )),
            calibration_sample_rate: Some(0.2),
            max_pending_hours: Some(24),
            probe_agent: Some("f".repeat(64)),
        };
        let json = serde_json::to_string(&panel).unwrap();
        let parsed: PanelDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.title, "Test Panel");
        assert_eq!(parsed.schema, PanelSchema::ActionInbox);
        assert_eq!(parsed.actions.len(), 1);
        assert_eq!(parsed.capabilities.len(), 2);
    }

    #[test]
    fn new_case_is_open() {
        let c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test case",
            "Summary",
            "alice",
            50,
            1000,
        );
        assert_eq!(c.state, CaseState::Open);
        assert!(c.history.is_empty());
    }

    #[test]
    fn self_review_rejected_on_claim() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        let err = c.claim("alice", 1001).unwrap_err();
        assert!(matches!(err, CaseError::SelfReview { .. }));
    }

    #[test]
    fn self_review_rejected_on_decide() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.state = CaseState::UnderReview;
        c.assigned_to = Some("alice".into());
        let err = c
            .record_decision("dec-1", DecisionOutcome::Approve, "alice", "ok", 1002)
            .unwrap_err();
        assert!(matches!(err, CaseError::SelfReview { .. }));
    }

    #[test]
    fn approval_flow() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        assert_eq!(c.state, CaseState::UnderReview);

        let entry = c
            .record_decision("dec-1", DecisionOutcome::Approve, "bob", "looks good", 1002)
            .unwrap()
            .clone();
        assert_eq!(entry.decision_id, "dec-1");
        assert_eq!(c.state, CaseState::Decided);
        assert_eq!(c.history.len(), 1);
        assert_eq!(c.latest_decision_id(), Some("dec-1"));
    }

    #[test]
    fn terminal_state_rejects_further_decisions() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        c.record_decision("dec-1", DecisionOutcome::Approve, "bob", "ok", 1002)
            .unwrap();
        let err = c
            .record_decision(
                "dec-2",
                DecisionOutcome::Reject,
                "bob",
                "changed mind",
                1003,
            )
            .unwrap_err();
        assert!(matches!(err, CaseError::AlreadyTerminal(_)));
    }

    #[test]
    fn amend_requires_diff() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        let err = c
            .record_decision(
                "dec-1",
                DecisionOutcome::Amend { diff: "   ".into() },
                "bob",
                "fix",
                1002,
            )
            .unwrap_err();
        assert_eq!(err, CaseError::MissingAmendmentDiff);
    }

    #[test]
    fn delegate_requires_target() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        let err = c
            .record_decision(
                "dec-1",
                DecisionOutcome::Delegate {
                    delegate_to: "".into(),
                },
                "bob",
                "reassign",
                1002,
            )
            .unwrap_err();
        assert_eq!(err, CaseError::MissingDelegateTarget);
    }

    #[test]
    fn share_state_monotonic() {
        assert!(ShareState::Private.can_advance_to(ShareState::Team));
        assert!(ShareState::Team.can_advance_to(ShareState::Mesh));
        assert!(ShareState::Private.can_advance_to(ShareState::Mesh));
        assert!(!ShareState::Team.can_advance_to(ShareState::Private));
        assert!(!ShareState::Mesh.can_advance_to(ShareState::Team));
    }

    #[test]
    fn orchestrator_approve_with_share_plan() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ContributorMeshShare,
            SubjectRef {
                kind: SubjectKind::WorkArtifact,
                id: "art-1".into(),
                from_state: Some(ShareState::Private),
                to_state: Some(ShareState::Team),
            },
            "Promote artifact",
            "Move to team pod",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();

        let orch = DecisionOrchestrator;
        let report = orch
            .decide(&mut c, "dec-1", DecisionOutcome::Approve, "bob", "ok", 1002)
            .unwrap();

        let plan = report.share_plan.expect("plan required");
        assert_eq!(plan.from, ShareState::Private);
        assert_eq!(plan.to, ShareState::Team);
        assert_eq!(plan.approved_by, "bob");
    }

    #[test]
    fn orchestrator_reject_no_share_plan() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ContributorMeshShare,
            SubjectRef {
                kind: SubjectKind::WorkArtifact,
                id: "art-1".into(),
                from_state: Some(ShareState::Private),
                to_state: Some(ShareState::Team),
            },
            "Promote artifact",
            "Move to team pod",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();

        let orch = DecisionOrchestrator;
        let report = orch
            .decide(
                &mut c,
                "dec-1",
                DecisionOutcome::Reject,
                "bob",
                "nope",
                1002,
            )
            .unwrap();
        assert!(report.share_plan.is_none());
    }

    #[test]
    fn invalid_share_transition_rejected() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ContributorMeshShare,
            SubjectRef {
                kind: SubjectKind::WorkArtifact,
                id: "art-1".into(),
                from_state: Some(ShareState::Mesh),
                to_state: Some(ShareState::Private),
            },
            "Demote artifact",
            "Backward transition",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();

        let orch = DecisionOrchestrator;
        let err = orch
            .decide(&mut c, "dec-1", DecisionOutcome::Approve, "bob", "ok", 1002)
            .unwrap_err();
        assert!(matches!(
            err,
            OrchestrationError::ShareTransitionRejected(_)
        ));
    }

    #[test]
    fn delegate_transitions_state() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        c.record_decision(
            "dec-1",
            DecisionOutcome::Delegate {
                delegate_to: "carol".into(),
            },
            "bob",
            "reassign",
            1002,
        )
        .unwrap();
        assert_eq!(c.state, CaseState::Delegated);
    }

    #[test]
    fn provenance_chain_links() {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        c.record_decision(
            "dec-1",
            DecisionOutcome::Delegate {
                delegate_to: "carol".into(),
            },
            "bob",
            "handoff",
            1002,
        )
        .unwrap();
        // Simulate re-opening after delegation
        c.state = CaseState::UnderReview;
        c.assigned_to = Some("carol".into());
        c.record_decision("dec-2", DecisionOutcome::Approve, "carol", "ok", 1003)
            .unwrap();
        assert_eq!(c.history[1].prior_decision_id.as_deref(), Some("dec-1"));
    }

    #[test]
    fn action_response_roundtrip() {
        let resp = ActionResponse {
            action: "approve".into(),
            reasoning: "Looks correct".into(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: ActionResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.action, "approve");
    }

    #[test]
    fn all_six_outcomes_stable_action_str() {
        assert_eq!(DecisionOutcome::Approve.action_str(), "approve");
        assert_eq!(DecisionOutcome::Reject.action_str(), "reject");
        assert_eq!(
            DecisionOutcome::Amend { diff: "x".into() }.action_str(),
            "amend"
        );
        assert_eq!(
            DecisionOutcome::Delegate {
                delegate_to: "x".into()
            }
            .action_str(),
            "delegate"
        );
        assert_eq!(
            DecisionOutcome::Promote { iri: "x".into() }.action_str(),
            "promote"
        );
        assert_eq!(
            DecisionOutcome::Demote { iri: "x".into() }.action_str(),
            "demote"
        );
        assert_eq!(
            DecisionOutcome::Precedent { scope: "x".into() }.action_str(),
            "precedent"
        );
    }

    // ---- COM-17 / F5: risk tier + confidence on the ActionRequest ----

    #[test]
    fn action_request_carries_risk_tier_and_confidence() {
        let raw = r#"{"fields":{},"reasoning":"please review","context_url":null,
                      "risk_tier":"high","confidence":0.82}"#;
        let req: ActionRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.risk_tier, Some(RiskTier::High));
        assert_eq!(req.confidence, Some(0.82));
    }

    #[test]
    fn legacy_action_request_defaults_tier_and_confidence_to_none() {
        // A pre-slice 31402 carries neither field; #[serde(default)] admits it.
        let raw = r#"{"fields":{},"reasoning":"x","context_url":null}"#;
        let req: ActionRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.risk_tier, None);
        assert_eq!(req.confidence, None);
    }

    // ---- COM-16 / F7: risk-tier member suppression (view filter) ----

    #[test]
    fn only_low_risk_is_member_suppressed() {
        assert!(RiskTier::Low.is_member_suppressed());
        assert!(!RiskTier::Medium.is_member_suppressed());
        assert!(!RiskTier::High.is_member_suppressed());
        assert!(!RiskTier::Critical.is_member_suppressed());
    }

    #[test]
    fn risk_tier_parse_fails_open_to_medium() {
        assert_eq!(RiskTier::parse("low"), RiskTier::Low);
        assert_eq!(RiskTier::parse("critical"), RiskTier::Critical);
        // Unknown / unlabelled → Medium (shown), never silently suppressed.
        assert_eq!(RiskTier::parse("weird"), RiskTier::Medium);
        assert!(!RiskTier::parse("weird").is_member_suppressed());
    }

    // ---- COM-16 / F3: 31403 → DecisionOutcome parsing ----

    #[test]
    fn binary_response_parses_ignoring_reasoning() {
        let approve =
            DecisionOutcome::from_response_content(r#"{"action":"approve","reasoning":"ok"}"#);
        assert_eq!(approve, Some(DecisionOutcome::Approve));
        let reject =
            DecisionOutcome::from_response_content(r#"{"action":"reject","reasoning":"no"}"#);
        assert_eq!(reject, Some(DecisionOutcome::Reject));
    }

    #[test]
    fn non_binary_responses_parse_with_typed_detail() {
        let del = DecisionOutcome::from_response_content(
            r#"{"action":"delegate","delegate_to":"carol","reasoning":"handoff"}"#,
        )
        .unwrap();
        assert_eq!(del.detail(), Some("carol"));
        let prom = DecisionOutcome::from_response_content(
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
        )
        .unwrap();
        assert_eq!(prom.detail(), Some("urn:ngm:class:knowledge-graph"));
        let prec =
            DecisionOutcome::from_response_content(r#"{"action":"precedent","scope":"org-wide"}"#)
                .unwrap();
        assert_eq!(prec.detail(), Some("org-wide"));
    }

    #[test]
    fn unknown_or_detail_missing_response_is_rejected_not_parked() {
        // Unknown action → None (caller persists nothing; case is not parked).
        assert_eq!(
            DecisionOutcome::from_response_content(r#"{"action":"escalate"}"#),
            None
        );
        // delegate without its required target → None (record_decision would
        // have rejected MissingDelegateTarget anyway).
        assert_eq!(
            DecisionOutcome::from_response_content(r#"{"action":"delegate"}"#),
            None
        );
    }

    // ---- COM-16 / F3: hydrate a case + decide through the orchestrator ----
    //
    // This mirrors, at the domain floor, exactly what the relay worker's 31403
    // projection does: hydrate a `BrokerCase` from its `CaseSnapshot` and route
    // the parsed outcome through `DecisionOrchestrator::decide`. The worker crate
    // holds the equivalent end-to-end assertion against `plan_action_response`.

    fn snapshot(state: CaseState) -> CaseSnapshot {
        CaseSnapshot {
            id: "case-1".into(),
            category: CaseCategory::ManualSubmission,
            created_by: "agent-alice".into(),
            state,
            from_state: None,
            to_state: None,
            latest_decision_id: None,
        }
    }

    /// Domain-floor helper: hydrate + decide, returning the persistable shape.
    #[allow(clippy::type_complexity)]
    fn decide(
        snap: &CaseSnapshot,
        event_id: &str,
        content: &str,
        responder: &str,
        now: u64,
    ) -> Result<(String, Option<String>, CaseState, Option<String>), OrchestrationError> {
        let outcome = DecisionOutcome::from_response_content(content).ok_or_else(|| {
            OrchestrationError::ShareTransitionRejected("malformed response".into())
        })?;
        let decision_id = format!("dec-{}", &event_id[..16.min(event_id.len())]);
        let mut case = snap.hydrate(now);
        let orch = DecisionOrchestrator;
        let report = orch.decide(&mut case, decision_id, outcome.clone(), responder, "", now)?;
        Ok((
            outcome.action_str().to_string(),
            outcome.detail().map(str::to_string),
            case.state,
            report.entry.prior_decision_id.clone(),
        ))
    }

    #[test]
    fn hydrate_decide_delegate_moves_case_to_delegated() {
        let (action, detail, state, _prior) = decide(
            &snapshot(CaseState::Open),
            &"e".repeat(64),
            r#"{"action":"delegate","delegate_to":"carol","reasoning":"reassign"}"#,
            "human-bob",
            2000,
        )
        .unwrap();
        assert_eq!(action, "delegate");
        assert_eq!(detail.as_deref(), Some("carol"));
        assert_eq!(state, CaseState::Delegated);
        // The falsification target: a non-binary action never parks in review.
        assert_ne!(state, CaseState::UnderReview);
    }

    #[test]
    fn hydrate_decide_promote_and_precedent_reach_matching_states() {
        let (_, detail, state, _) = decide(
            &snapshot(CaseState::Open),
            &"a".repeat(64),
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
            "human-bob",
            2000,
        )
        .unwrap();
        assert_eq!(state, CaseState::Promoted);
        assert_eq!(detail.as_deref(), Some("urn:ngm:class:knowledge-graph"));

        let (_, detail, state, _) = decide(
            &snapshot(CaseState::Open),
            &"b".repeat(64),
            r#"{"action":"precedent","scope":"org-wide"}"#,
            "human-bob",
            2000,
        )
        .unwrap();
        assert_eq!(state, CaseState::Precedent);
        assert_eq!(detail.as_deref(), Some("org-wide"));
    }

    #[test]
    fn hydrate_decide_binary_outcomes_reach_decided() {
        for (content, expect) in [
            (r#"{"action":"approve","reasoning":"ok"}"#, "approve"),
            (r#"{"action":"reject","reasoning":"no"}"#, "reject"),
        ] {
            let (action, detail, state, _) = decide(
                &snapshot(CaseState::Open),
                &"c".repeat(64),
                content,
                "human-bob",
                2000,
            )
            .unwrap();
            assert_eq!(action, expect);
            assert_eq!(state, CaseState::Decided);
            assert_eq!(detail, None);
        }
    }

    #[test]
    fn hydrate_decide_links_prior_decision_id() {
        let mut snap = snapshot(CaseState::Open);
        snap.latest_decision_id = Some("dec-earlier".into());
        let (_, _, _, prior) = decide(
            &snap,
            &"d".repeat(64),
            r#"{"action":"approve","reasoning":"ok"}"#,
            "human-bob",
            2000,
        )
        .unwrap();
        assert_eq!(prior.as_deref(), Some("dec-earlier"));
    }

    #[test]
    fn hydrate_decide_rejects_terminal_case() {
        // A second response on an already-decided case is rejected — the state
        // machine's terminal guard holds through the hydrate/decide path.
        let err = decide(
            &snapshot(CaseState::Decided),
            &"f".repeat(64),
            r#"{"action":"approve","reasoning":"again"}"#,
            "human-bob",
            2000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OrchestrationError::Case(CaseError::AlreadyTerminal(_))
        ));
    }

    #[test]
    fn hydrate_decide_rejects_malformed_response() {
        let err = decide(
            &snapshot(CaseState::Open),
            &"0".repeat(64),
            r#"{"action":"escalate"}"#,
            "human-bob",
            2000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OrchestrationError::ShareTransitionRejected(_)
        ));
    }

    #[test]
    fn case_state_str_roundtrips_the_canonical_variants() {
        for st in [
            CaseState::Open,
            CaseState::UnderReview,
            CaseState::Decided,
            CaseState::Delegated,
            CaseState::Promoted,
            CaseState::Precedent,
            CaseState::Closed,
            // F6 (DDD §7a.3): the supersession lifecycle states.
            CaseState::Superseded,
            CaseState::Reopened,
        ] {
            assert_eq!(CaseState::parse(st.as_str()), st);
        }
        // Legacy projection strings map onto the domain's terminal decided state.
        assert_eq!(CaseState::parse("resolved"), CaseState::Decided);
        assert_eq!(CaseState::parse("rejected"), CaseState::Decided);
    }

    // ── F6: supersession authority + lifecycle (DDD §7a) ─────────────────

    fn supersedable_case() -> BrokerCase {
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        c.claim("bob", 1001).unwrap();
        c.record_decision("dec-1", DecisionOutcome::Approve, "bob", "granted", 1002)
            .unwrap();
        assert_eq!(c.state, CaseState::Decided);
        c
    }

    #[test]
    fn governance_role_rank_orders_admin_above_moderator_above_member() {
        // The canon's worked example: an admin/owner outranks a moderator/member.
        assert!(governance_role_rank("owner") > governance_role_rank("admin"));
        assert!(governance_role_rank("admin") > governance_role_rank("moderator"));
        assert!(governance_role_rank("moderator") > governance_role_rank("reviewer"));
        assert!(governance_role_rank("reviewer") > governance_role_rank("member"));
        // An unrecognised role is member-equivalent (rank 0), never elevated.
        assert_eq!(governance_role_rank("nonsense"), 0);
        assert_eq!(governance_role_rank("member"), 0);
    }

    #[test]
    fn supersede_authority_gradient() {
        // Original signer may always supersede their own decision.
        assert_eq!(
            supersede_authority("alice", "alice", 3, 3),
            SupersedeAuthority::OriginalSigner
        );
        // A strictly higher role may supersede a different signer's decision.
        assert_eq!(
            supersede_authority("alice", "carol", 2, 3),
            SupersedeAuthority::HigherRole
        );
        // Equal role, different signer ⇒ unauthorised (gradient not collapsed).
        assert_eq!(
            supersede_authority("alice", "carol", 3, 3),
            SupersedeAuthority::Unauthorised
        );
        // Lower role, different signer ⇒ unauthorised.
        assert_eq!(
            supersede_authority("alice", "carol", 3, 2),
            SupersedeAuthority::Unauthorised
        );
        assert!(SupersedeAuthority::OriginalSigner.is_authorised());
        assert!(SupersedeAuthority::HigherRole.is_authorised());
        assert!(!SupersedeAuthority::Unauthorised.is_authorised());
    }

    #[test]
    fn supersede_by_original_signer_accepted_and_retains_history() {
        let mut c = supersedable_case();
        // The original signer (bob) revokes their own prior Approve with a Reject.
        let entry = c
            .supersede(
                "dec-2",
                "dec-1",
                DecisionOutcome::Reject,
                "bob",
                "revoked: grant no longer holds",
                SupersedeAuthority::OriginalSigner,
                1003,
            )
            .unwrap()
            .clone();
        // The superseding decision references the one it supersedes (§7a.2).
        assert_eq!(entry.prior_decision_id.as_deref(), Some("dec-1"));
        assert_eq!(entry.outcome, DecisionOutcome::Reject);
        // The case moves to Superseded (§7a.3).
        assert_eq!(c.state, CaseState::Superseded);
        // The prior decision is RETAINED — never mutated (Invariant 5): both the
        // original Approve and the superseding Reject are in the audit history.
        assert_eq!(c.history.len(), 2);
        assert_eq!(c.history[0].decision_id, "dec-1");
        assert_eq!(c.history[0].outcome, DecisionOutcome::Approve);
        assert_eq!(c.history[1].decision_id, "dec-2");
        // The effective decision is the most recent authorised one.
        assert_eq!(c.latest_decision_id(), Some("dec-2"));
    }

    #[test]
    fn supersede_by_higher_role_accepted() {
        let mut c = supersedable_case();
        // A different, higher-role signer (carol, admin over bob) may supersede.
        c.supersede(
            "dec-2",
            "dec-1",
            DecisionOutcome::Reject,
            "carol",
            "overridden by governance",
            SupersedeAuthority::HigherRole,
            1003,
        )
        .unwrap();
        assert_eq!(c.state, CaseState::Superseded);
    }

    #[test]
    fn supersede_by_unauthorised_signer_rejected() {
        let mut c = supersedable_case();
        let err = c
            .supersede(
                "dec-2",
                "dec-1",
                DecisionOutcome::Reject,
                "mallory",
                "I disagree",
                SupersedeAuthority::Unauthorised,
                1003,
            )
            .unwrap_err();
        assert!(matches!(err, CaseError::UnauthorisedSupersession { .. }));
        // Nothing changed: the original decision stands, no row appended.
        assert_eq!(c.state, CaseState::Decided);
        assert_eq!(c.history.len(), 1);
    }

    #[test]
    fn supersede_requires_a_stated_reason() {
        let mut c = supersedable_case();
        let err = c
            .supersede(
                "dec-2",
                "dec-1",
                DecisionOutcome::Reject,
                "bob",
                "   ",
                SupersedeAuthority::OriginalSigner,
                1003,
            )
            .unwrap_err();
        assert_eq!(err, CaseError::MissingSupersessionReason);
        assert_eq!(c.state, CaseState::Decided);
        assert_eq!(c.history.len(), 1);
    }

    #[test]
    fn supersession_chain_then_appeal_then_redecide() {
        // Full §7a.3 lifecycle: Decided → Superseded → (chain) → Reopened → Decided.
        let mut c = supersedable_case();

        // Chain a second supersession onto the first (forward-chaining, §7a.3).
        c.supersede(
            "dec-2",
            "dec-1",
            DecisionOutcome::Reject,
            "bob",
            "revoke",
            SupersedeAuthority::OriginalSigner,
            1003,
        )
        .unwrap();
        c.supersede(
            "dec-3",
            "dec-2",
            DecisionOutcome::Approve,
            "carol",
            "re-granted on appeal-review",
            SupersedeAuthority::HigherRole,
            1004,
        )
        .unwrap();
        assert_eq!(c.state, CaseState::Superseded);
        // The effective (current) decision is the newest in the chain.
        assert_eq!(c.latest_decision_id(), Some("dec-3"));
        // Every decision is retained as history — the chain is auditable.
        assert_eq!(c.history.len(), 3);
        assert_eq!(c.history[2].prior_decision_id.as_deref(), Some("dec-2"));

        // An appeal reopens the (superseded) case for a fresh decision (§7a.3).
        c.reopen(1005).unwrap();
        assert_eq!(c.state, CaseState::Reopened);

        // A new decision on the reopened case resolves it (Reopened → Decided).
        c.record_decision("dec-4", DecisionOutcome::Reject, "carol", "final", 1006)
            .unwrap();
        assert_eq!(c.state, CaseState::Decided);
        assert_eq!(c.history.len(), 4);
    }

    #[test]
    fn reopen_rejects_a_non_terminal_case() {
        // An Open case has nothing to appeal.
        let mut c = BrokerCase::new(
            "case-1",
            CaseCategory::ManualSubmission,
            SubjectRef {
                kind: SubjectKind::Opaque,
                id: "sub-1".into(),
                from_state: None,
                to_state: None,
            },
            "Test",
            "Summary",
            "alice",
            50,
            1000,
        );
        let err = c.reopen(1001).unwrap_err();
        assert!(matches!(err, CaseError::InvalidTransition { .. }));
    }

    #[test]
    fn extract_supersedes_and_appeal_targets_by_marker() {
        let tags = vec![
            vec!["d".into(), "case-1".into()],
            // Ordinary request-referencing e-tag (no marker) is NOT a supersede.
            vec!["e".into(), "req-event".into()],
            vec![
                "e".into(),
                "prior-decision-event".into(),
                "".into(),
                "supersedes".into(),
            ],
        ];
        assert_eq!(
            extract_supersedes_target(&tags),
            Some("prior-decision-event")
        );
        // No appeal marker present.
        assert_eq!(extract_appeal_target(&tags), None);

        let appeal_tags = vec![
            vec!["d".into(), "case-1".into()],
            vec![
                "e".into(),
                "reviewed-decision".into(),
                "".into(),
                "appeal".into(),
            ],
        ];
        assert_eq!(
            extract_appeal_target(&appeal_tags),
            Some("reviewed-decision")
        );
        assert_eq!(extract_supersedes_target(&appeal_tags), None);
    }
}

// ── ADR-2011 / EXP-AC-003: task properties and the effective tier ───────────

#[cfg(test)]
mod task_property_tests {
    use super::*;

    const VERIFIABILITIES: [Verifiability; 3] = [
        Verifiability::Inspectable,
        Verifiability::Partial,
        Verifiability::Opaque,
    ];
    const REVERSIBILITIES: [Reversibility; 3] = [
        Reversibility::Reversible,
        Reversibility::Compensable,
        Reversibility::Irreversible,
    ];
    const STAKES: [Stakes; 3] = [Stakes::Bounded, Stakes::Significant, Stakes::Critical];

    /// All 27 triples, in a fixed order so a failure names a reproducible case.
    fn all_triples() -> Vec<TaskProperties> {
        let mut out = Vec::with_capacity(27);
        for v in VERIFIABILITIES {
            for r in REVERSIBILITIES {
                for s in STAKES {
                    out.push(TaskProperties::new(v, r, s));
                }
            }
        }
        out
    }

    /// DDD §6 invariant 2, exhaustively: over every one of the 27×27 =: 729
    /// (panel, request) pairs the merge is never looser than the panel on any
    /// leg. This is the property the whole ADR rests on — an agent cannot lower
    /// the boundary its operator set — so it is checked by enumeration rather
    /// than by sampling.
    #[test]
    fn merge_is_tightening_only_over_all_729_pairs() {
        let triples = all_triples();
        assert_eq!(triples.len(), 27, "the triple space is 3x3x3");
        let mut checked = 0usize;
        for panel in &triples {
            for request in &triples {
                let merged = TaskProperties::merge(*panel, *request);
                assert!(
                    merged.verifiability >= panel.verifiability,
                    "verifiability loosened: panel={panel:?} request={request:?} merged={merged:?}"
                );
                assert!(
                    merged.reversibility >= panel.reversibility,
                    "reversibility loosened: panel={panel:?} request={request:?} merged={merged:?}"
                );
                assert!(
                    merged.stakes >= panel.stakes,
                    "stakes loosened: panel={panel:?} request={request:?} merged={merged:?}"
                );
                // Tightening only in the other direction too: the request's own
                // declaration is honoured where it is the tighter of the two.
                assert!(merged.verifiability >= request.verifiability);
                assert!(merged.reversibility >= request.reversibility);
                assert!(merged.stakes >= request.stakes);
                // And the merge never invents tightness neither side declared.
                assert_eq!(
                    merged,
                    TaskProperties::new(
                        panel.verifiability.max(request.verifiability),
                        panel.reversibility.max(request.reversibility),
                        panel.stakes.max(request.stakes),
                    )
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 729);
    }

    /// The counter-example EXP-AC-003 names: a request tag claiming
    /// `Reversible` against an `Irreversible` panel.
    #[test]
    fn request_cannot_lower_irreversible_to_reversible() {
        let panel = TaskProperties::new(
            Verifiability::Inspectable,
            Reversibility::Irreversible,
            Stakes::Bounded,
        );
        let request = TaskProperties::default();
        let merged = TaskProperties::merge(panel, request);
        assert_eq!(merged.reversibility, Reversibility::Irreversible);
        assert_eq!(
            effective_tier(
                Some(&panel),
                Some(&request),
                Some(RiskTier::Low),
                RiskTier::Medium
            ),
            RiskTier::High,
            "an irreversible panel floors the case at high whatever the request says"
        );
    }

    /// The effective-tier table from PRD FR3.2 / ADR-2011 §2, over the whole
    /// triple space crossed with every declared tier.
    #[test]
    fn effective_tier_table_holds_for_every_triple_and_tier() {
        let tiers = [
            None,
            Some(RiskTier::Low),
            Some(RiskTier::Medium),
            Some(RiskTier::High),
            Some(RiskTier::Critical),
        ];
        for props in all_triples() {
            for declared in tiers {
                let tier = effective_tier(Some(&props), None, declared, RiskTier::Medium);

                if props.reversibility == Reversibility::Irreversible
                    || props.stakes == Stakes::Critical
                {
                    assert!(
                        tier >= RiskTier::High,
                        "irreversible/critical must floor at high: {props:?} declared={declared:?} => {tier:?}"
                    );
                } else if props.verifiability == Verifiability::Opaque {
                    assert!(
                        tier >= RiskTier::Medium,
                        "opaque must floor at medium: {props:?} declared={declared:?} => {tier:?}"
                    );
                    assert!(
                        !is_member_suppressed_effective(Some(&props), tier, false),
                        "opaque work is never member-suppressed: {props:?}"
                    );
                } else {
                    // No floor of its own: the declared tier stands, and an
                    // undeclared tier folds to the advertised default.
                    assert_eq!(tier, declared.unwrap_or(RiskTier::Medium));
                }

                // The declared tier can only ever raise the result.
                if let Some(d) = declared {
                    assert!(tier >= d, "declared tier was lowered: {d:?} => {tier:?}");
                }
            }
        }
    }

    /// ADR-2024 Decision 3: with no operator panel declaration, the advertised
    /// default is a floor. An agent that declares `low` and cites no panel no
    /// longer sets its own boundary; under the legacy rule it did.
    #[test]
    fn declared_low_without_panel_folds_up_to_advertised_default() {
        for default in [RiskTier::Low, RiskTier::Medium, RiskTier::High] {
            let bound = effective_tier_bound(None, None, Some(RiskTier::Low), default);
            assert_eq!(bound, default, "low folds up to the advertised {default:?}");
        }
        // The escape the decision closes, pinned so the difference is visible.
        assert_eq!(
            effective_tier(None, None, Some(RiskTier::Low), RiskTier::Medium),
            RiskTier::Low
        );
        // A request's own restatement is agent input too: it may raise the
        // boundary, never pull it under the floor.
        let loose = TaskProperties::new(
            Verifiability::Inspectable,
            Reversibility::Reversible,
            Stakes::Bounded,
        );
        assert_eq!(
            effective_tier_bound(None, Some(&loose), Some(RiskTier::Low), RiskTier::Medium),
            RiskTier::Medium
        );
        // Agent inputs still raise it.
        assert_eq!(
            effective_tier_bound(None, None, Some(RiskTier::Critical), RiskTier::Medium),
            RiskTier::Critical
        );
    }

    /// ADR-2024: an operator's panel declaration still governs under the
    /// bound rule. A bound panel that declares low-risk work lets the agent's
    /// `low` stand, exactly as the legacy rule does, over every triple.
    #[test]
    fn bound_rule_matches_legacy_whenever_the_operator_declares_properties() {
        let tiers = [
            None,
            Some(RiskTier::Low),
            Some(RiskTier::Medium),
            Some(RiskTier::High),
            Some(RiskTier::Critical),
        ];
        for props in all_triples() {
            for declared in tiers {
                for default in [RiskTier::Low, RiskTier::Medium, RiskTier::High] {
                    assert_eq!(
                        effective_tier_bound(Some(&props), None, declared, default),
                        effective_tier(Some(&props), None, declared, default),
                        "{props:?} declared={declared:?} default={default:?}"
                    );
                }
            }
        }
    }

    /// FR3.3: an entirely unlabelled request folds to exactly the relay's
    /// advertised default, not to the accidental `Medium` of an absent tag.
    #[test]
    fn unlabelled_request_folds_to_advertised_default() {
        for default in [
            RiskTier::Low,
            RiskTier::Medium,
            RiskTier::High,
            RiskTier::Critical,
        ] {
            assert_eq!(effective_tier(None, None, None, default), default);
        }
    }

    /// A tier declared without any properties stands on its own — the
    /// advertised default is what an *unlabelled* request folds to, not a floor
    /// under every request (ADR-2011 §3).
    #[test]
    fn declared_tier_without_properties_stands_alone() {
        assert_eq!(
            effective_tier(None, None, Some(RiskTier::Low), RiskTier::Medium),
            RiskTier::Low
        );
        assert_eq!(
            effective_tier(None, None, Some(RiskTier::Critical), RiskTier::Low),
            RiskTier::Critical
        );
    }

    /// Properties without a declared tier still never sit below what the relay
    /// advertises it escalates at.
    #[test]
    fn properties_without_tier_respect_advertised_default() {
        let loose = TaskProperties::default();
        assert_eq!(
            effective_tier(Some(&loose), None, None, RiskTier::High),
            RiskTier::High
        );
    }

    /// The second counter-example: a `Critical`-stakes request is never
    /// suppressed from the member surface.
    #[test]
    fn critical_stakes_is_never_member_suppressed() {
        let props = TaskProperties::new(
            Verifiability::Inspectable,
            Reversibility::Reversible,
            Stakes::Critical,
        );
        let tier = effective_tier(Some(&props), None, Some(RiskTier::Low), RiskTier::Medium);
        assert_eq!(tier, RiskTier::High);
        assert!(!is_member_suppressed_effective(Some(&props), tier, false));
    }

    /// A calibration sample is shown even when its effective tier is `Low` —
    /// that is the entire mechanism (FR6.3).
    #[test]
    fn calibration_sample_overrides_suppression() {
        let loose = TaskProperties::default();
        assert!(is_member_suppressed_effective(
            Some(&loose),
            RiskTier::Low,
            false
        ));
        assert!(!is_member_suppressed_effective(
            Some(&loose),
            RiskTier::Low,
            true
        ));
    }

    #[test]
    fn tags_round_trip() {
        let props = TaskProperties::new(
            Verifiability::Opaque,
            Reversibility::Compensable,
            Stakes::Significant,
        );
        let tags = props.to_tags();
        assert_eq!(TaskProperties::from_tags(&tags), Some(props));
    }

    /// Legacy events carry no `tp-*` tag at all; that must stay distinguishable
    /// from a declared-loosest triple, because only the former falls back to the
    /// advertised default.
    #[test]
    fn absent_tags_parse_to_none_not_loosest() {
        let legacy = vec![vec!["d".to_string(), "case-1".to_string()]];
        assert_eq!(TaskProperties::from_tags(&legacy), None);
    }

    /// A partially-tagged request keeps the loosest value on the legs it did
    /// not declare, which under the tightening merge simply defers to the panel.
    #[test]
    fn partial_tags_default_the_missing_legs() {
        let tags = vec![vec![TAG_TP_STAKES.to_string(), "critical".to_string()]];
        let parsed = TaskProperties::from_tags(&tags).expect("one tp tag is enough");
        assert_eq!(parsed.stakes, Stakes::Critical);
        assert_eq!(parsed.verifiability, Verifiability::Inspectable);
        assert_eq!(parsed.reversibility, Reversibility::Reversible);

        let panel = TaskProperties::new(
            Verifiability::Opaque,
            Reversibility::Irreversible,
            Stakes::Bounded,
        );
        let merged = TaskProperties::merge(panel, parsed);
        assert_eq!(merged.verifiability, Verifiability::Opaque);
        assert_eq!(merged.reversibility, Reversibility::Irreversible);
        assert_eq!(merged.stakes, Stakes::Critical);
    }

    /// An unrecognised tag value must not loosen a declared property; it falls
    /// back to the loosest value, which the merge then discards in favour of
    /// whatever the other side declared.
    #[test]
    fn unknown_tag_value_cannot_loosen() {
        let tags = vec![vec![
            TAG_TP_REVERSIBILITY.to_string(),
            "totally-fine-honest".to_string(),
        ]];
        let parsed = TaskProperties::from_tags(&tags).unwrap();
        assert_eq!(parsed.reversibility, Reversibility::Reversible);
        let panel = TaskProperties::new(
            Verifiability::Inspectable,
            Reversibility::Irreversible,
            Stakes::Bounded,
        );
        assert_eq!(
            TaskProperties::merge(panel, parsed).reversibility,
            Reversibility::Irreversible
        );
    }
}

// ── EXP-AC-006: deterministic calibration sampling ──────────────────────────

#[cfg(test)]
mod calibration_tests {
    use super::*;

    /// Stands in for the relay operator's `CALIBRATION_SELECTION_KEY`.
    const TEST_KEY: &[u8] = b"relay-selection-secret";

    /// EXP-AC-006: with a rate of 0.1, between 80 and 120 of 1,000 requests are
    /// sampled. The bound is on the hash's uniformity, not on luck: the ids are
    /// fixed, so this test is deterministic and will fail identically forever if
    /// the selection function changes.
    #[test]
    fn sampling_rate_lands_within_the_expected_band() {
        let sampled = (0..1000)
            .filter(|i| is_calibration_sample(TEST_KEY, &format!("req-{i:04}"), 0.1))
            .count();
        assert!(
            (80..=120).contains(&sampled),
            "expected 80..=120 of 1000 sampled at rate 0.1, got {sampled}"
        );
    }

    /// The counter-example EXP-AC-006 names: sampling must not depend on the
    /// wall clock. Determinism is the observable form of that — the same id
    /// gives the same answer every time it is asked.
    #[test]
    fn sampling_is_deterministic_per_request_id() {
        for i in 0..200 {
            let id = format!("req-{i}");
            let first = is_calibration_sample(TEST_KEY, &id, 0.1);
            for _ in 0..5 {
                assert_eq!(
                    is_calibration_sample(TEST_KEY, &id, 0.1),
                    first,
                    "unstable for {id}"
                );
            }
        }
    }

    /// The defect: the selection key is the request's `d` tag, which the
    /// **requesting agent chooses freely** on a NIP-33 replaceable event, and
    /// the rate is published on the panel. An agent can therefore grind `d`
    /// tags offline until it finds one that is never selected, and opt out of
    /// the oversight FR6.3 exists to impose — the same failure ADR-2011 was
    /// written to remove, one level down.
    ///
    /// The fix is to key the selection under a secret the agent does not hold,
    /// so membership cannot be precomputed. This test pins the property that
    /// makes grinding useless: the request id alone does not determine the
    /// outcome.
    #[test]
    fn the_request_id_alone_does_not_determine_selection() {
        let id = "agent-chosen-d-tag";
        let mut outcomes = std::collections::HashSet::new();
        for n in 0..64u32 {
            let key = format!("relay-secret-{n}");
            outcomes.insert(is_calibration_sample(key.as_bytes(), id, 0.5));
        }
        assert_eq!(
            outcomes.len(),
            2,
            "one fixed request id resolved the same way under every key: \
             an agent could grind `d` tags to evade sampling"
        );
    }

    /// Grinding is defeated in the direction that matters: an agent searching
    /// for an id that escapes sampling under one key finds no guarantee under
    /// the relay's actual key.
    #[test]
    fn an_id_that_evades_one_key_does_not_evade_another() {
        let evader = (0..10_000)
            .map(|i| format!("req-{i}"))
            .find(|id| !is_calibration_sample(b"attacker-assumed-key", id, 0.5))
            .expect("an unsampled id exists at rate 0.5");
        assert!(
            (0..64u32).any(|n| is_calibration_sample(
                format!("relay-secret-{n}").as_bytes(),
                &evader,
                0.5
            )),
            "an id chosen to evade one key evaded all of them"
        );
    }

    #[test]
    fn degenerate_rates_are_total() {
        assert!(!is_calibration_sample(TEST_KEY, "anything", 0.0));
        assert!(!is_calibration_sample(TEST_KEY, "anything", -1.0));
        assert!(is_calibration_sample(TEST_KEY, "anything", 1.0));
        assert!(is_calibration_sample(TEST_KEY, "anything", 2.0));
    }

    /// A higher rate samples a superset: the selection is a threshold on one
    /// fixed per-id position, not a fresh draw.
    #[test]
    fn higher_rate_is_a_superset() {
        for i in 0..300 {
            let id = format!("req-{i}");
            if is_calibration_sample(TEST_KEY, &id, 0.1) {
                assert!(
                    is_calibration_sample(TEST_KEY, &id, 0.5),
                    "{id} dropped out at 0.5"
                );
            }
        }
    }

    #[test]
    fn panel_policy_defaults_and_overrides() {
        assert_eq!(
            PanelPolicy::from_tags(&[]),
            PanelPolicy {
                calibration_sample_rate: DEFAULT_CALIBRATION_SAMPLE_RATE,
                max_pending_hours: DEFAULT_MAX_PENDING_HOURS,
                probe_agent: None,
            }
        );
        let probe = "b".repeat(64);
        let tags = vec![
            vec![TAG_CALIBRATION_SAMPLE_RATE.to_string(), "0.25".to_string()],
            vec![TAG_MAX_PENDING_HOURS.to_string(), "12".to_string()],
            vec![TAG_PROBE_AGENT.to_string(), probe.clone()],
        ];
        let policy = PanelPolicy::from_tags(&tags);
        assert_eq!(policy.calibration_sample_rate, 0.25);
        assert_eq!(policy.max_pending_hours, 12);
        assert!(policy.is_probe_agent(&probe));
        assert!(!policy.is_probe_agent(&"c".repeat(64)));
    }

    /// A nonsense rate or a zero deadline is far more likely a typo than an
    /// intent, so the policy keeps its documented default rather than sampling
    /// nothing or escalating everything.
    #[test]
    fn out_of_range_policy_values_fall_back() {
        let tags = vec![
            vec![TAG_CALIBRATION_SAMPLE_RATE.to_string(), "7".to_string()],
            vec![TAG_MAX_PENDING_HOURS.to_string(), "0".to_string()],
            vec![TAG_PROBE_AGENT.to_string(), "not-a-pubkey".to_string()],
        ];
        let policy = PanelPolicy::from_tags(&tags);
        assert_eq!(
            policy.calibration_sample_rate, 1.0,
            "clamped, not discarded"
        );
        assert_eq!(policy.max_pending_hours, DEFAULT_MAX_PENDING_HOURS);
        assert_eq!(policy.probe_agent, None);
    }

    /// A panel with no registered probe agent honours no probes: a `probe` tag
    /// from an arbitrary agent is noise that would corrupt the catch rate.
    #[test]
    fn panel_without_probe_agent_honours_no_probe() {
        assert!(!PanelPolicy::default().is_probe_agent(&"a".repeat(64)));
    }
}

// ── EXP-AC-004: the receipt stage ladder ────────────────────────────────────

#[cfg(test)]
mod receipt_stage_tests {
    use super::*;

    const ALL: [ReceiptStage; 10] = [
        ReceiptStage::Signed,
        ReceiptStage::RelayAccepted,
        ReceiptStage::ProjectionCommitted,
        ReceiptStage::ProjectionFailed,
        ReceiptStage::ConsumerReceived,
        ReceiptStage::Applied,
        ReceiptStage::NotApplied,
        ReceiptStage::AppliedManually,
        ReceiptStage::EscalatedOnAge,
        ReceiptStage::Expired,
    ];

    #[test]
    fn every_stage_round_trips_through_its_wire_string() {
        for stage in ALL {
            assert_eq!(ReceiptStage::parse(stage.as_str()), Some(stage));
        }
        assert_eq!(ReceiptStage::parse("not-a-stage"), None);
    }

    /// The happy path EXP-AC-004 specifies: `projection-committed` →
    /// `consumer-received` → exactly one terminal stage.
    #[test]
    fn ladder_advances_committed_to_received_to_terminal() {
        assert!(can_advance_stage(
            ReceiptStage::ProjectionCommitted,
            ReceiptStage::ConsumerReceived
        )
        .is_ok());
        for terminal in [ReceiptStage::Applied, ReceiptStage::NotApplied] {
            assert!(
                can_advance_stage(ReceiptStage::ConsumerReceived, terminal).is_ok(),
                "{terminal:?} must follow consumer-received"
            );
        }
    }

    /// DDD §6 invariant 5, exhaustively: no pair of stages permits a regression
    /// or a sideways move at the same rank.
    #[test]
    fn no_stage_pair_permits_a_regression() {
        for current in ALL {
            for next in ALL {
                let Ok(()) = can_advance_stage(current, next) else {
                    continue;
                };
                let (c, n) = (
                    current.ladder_rank().expect("advance from a ladder stage"),
                    next.ladder_rank().expect("advance to a ladder stage"),
                );
                assert!(n > c, "{current:?} -> {next:?} is not an advance");
                assert!(next.is_application_stage());
            }
        }
    }

    /// The EXP-AC-004 regression case, by name: `applied` then
    /// `consumer-received` is refused.
    #[test]
    fn applied_then_consumer_received_is_a_regression() {
        assert_eq!(
            can_advance_stage(ReceiptStage::Applied, ReceiptStage::ConsumerReceived),
            Err(StageAdvanceError::Regression)
        );
        assert_eq!(
            can_advance_stage(ReceiptStage::Applied, ReceiptStage::Applied),
            Err(StageAdvanceError::Regression)
        );
    }

    /// A consumer cannot report an outcome for a decision that never committed.
    #[test]
    fn application_stages_require_a_committed_projection() {
        for current in [
            ReceiptStage::Signed,
            ReceiptStage::RelayAccepted,
            ReceiptStage::ProjectionFailed,
            ReceiptStage::EscalatedOnAge,
            ReceiptStage::Expired,
        ] {
            assert_eq!(
                can_advance_stage(current, ReceiptStage::ConsumerReceived),
                Err(StageAdvanceError::NotProjected),
                "{current:?} is not a committed projection"
            );
        }
    }

    /// "The consumer never saw it" and "the consumer saw it and declined" must
    /// stay distinguishable, so a terminal stage needs an explicit
    /// `consumer-received` first.
    #[test]
    fn applied_requires_consumer_received_first() {
        assert_eq!(
            can_advance_stage(ReceiptStage::ProjectionCommitted, ReceiptStage::Applied),
            Err(StageAdvanceError::MissingConsumerReceived)
        );
        assert_eq!(
            can_advance_stage(ReceiptStage::ProjectionCommitted, ReceiptStage::NotApplied),
            Err(StageAdvanceError::MissingConsumerReceived)
        );
    }

    /// FR7: manual continuation is the outage path, where by construction no
    /// consumer received anything — so it is exempt from that one rule and
    /// nothing else.
    #[test]
    fn applied_manually_may_follow_a_committed_projection_directly() {
        assert!(can_advance_stage(
            ReceiptStage::ProjectionCommitted,
            ReceiptStage::AppliedManually
        )
        .is_ok());
        assert_eq!(
            can_advance_stage(ReceiptStage::RelayAccepted, ReceiptStage::AppliedManually),
            Err(StageAdvanceError::NotProjected)
        );
    }

    /// Side receipts never advance the ladder and are never a target of it.
    #[test]
    fn side_receipts_are_off_the_ladder() {
        for side in [ReceiptStage::EscalatedOnAge, ReceiptStage::Expired] {
            assert!(side.is_side_receipt());
            assert_eq!(side.ladder_rank(), None);
            assert_eq!(
                can_advance_stage(ReceiptStage::ConsumerReceived, side),
                Err(StageAdvanceError::NotAnApplicationStage)
            );
        }
    }

    /// A denied action and an approved action whose write failed must never
    /// look the same.
    #[test]
    fn not_applied_is_not_applied() {
        assert!(!ReceiptStage::NotApplied.is_applied());
        assert!(ReceiptStage::Applied.is_applied());
        assert!(ReceiptStage::AppliedManually.is_applied());
        assert!(!ReceiptStage::ConsumerReceived.is_applied());
    }
}

#[cfg(test)]
mod request_case_tests {
    use super::*;

    const AGENT: &str = "aa";
    const OTHER: &str = "bb";

    fn request(pubkey: &str, at: u64, tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: format!("req-{pubkey}-{at}"),
            pubkey: pubkey.into(),
            created_at: at,
            kind: KIND_ACTION_REQUEST,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    fn d(case: &str) -> Vec<Vec<String>> {
        vec![vec!["d".into(), case.into()]]
    }

    fn held<'a>(by: &'a str, state: &'a str, id: Option<&'a str>, at: Option<u64>) -> HeldCase<'a> {
        HeldCase {
            created_by: by,
            state,
            request_id: id,
            request_created_at: at,
        }
    }

    #[test]
    fn a_request_opening_a_new_case_is_not_refused() {
        assert_eq!(
            request_case_refusal(&request(AGENT, 10, d("c")), None),
            None
        );
    }

    #[test]
    fn a_request_for_a_case_another_author_holds_is_refused() {
        let r = request(AGENT, 200, d("c"));
        let h = held(OTHER, "open", Some("req-bb-100"), Some(100));
        assert_eq!(request_case_refusal(&r, Some(&h)), Some(REQUEST_CASE_HELD));
    }

    #[test]
    fn the_authors_newer_repost_on_an_undecided_case_is_taken() {
        for state in CASE_STATES_OPEN_TO_REPOST {
            let r = request(AGENT, 200, d("c"));
            let h = held(AGENT, state, Some("req-aa-100"), Some(100));
            assert_eq!(request_case_refusal(&r, Some(&h)), None, "{state}");
        }
    }

    #[test]
    fn a_repost_on_a_decided_case_is_refused() {
        for state in ["approved", "rejected", "closed", "expired"] {
            let r = request(AGENT, 200, d("c"));
            let h = held(AGENT, state, Some("req-aa-100"), Some(100));
            assert_eq!(
                request_case_refusal(&r, Some(&h)),
                Some(REQUEST_CASE_HELD),
                "{state}"
            );
        }
    }

    #[test]
    fn an_older_or_same_second_repost_is_refused() {
        let h = held(AGENT, "open", Some("an-earlier-version"), Some(100));
        for at in [50, 100] {
            let r = request(AGENT, at, d("c"));
            assert_eq!(
                request_case_refusal(&r, Some(&h)),
                Some(REQUEST_CASE_HELD),
                "{at}"
            );
        }
    }

    #[test]
    fn a_held_request_no_longer_stored_counts_as_oldest() {
        let r = request(AGENT, 1, d("c"));
        let h = held(AGENT, "open", Some("swept"), None);
        assert_eq!(request_case_refusal(&r, Some(&h)), None);
    }

    #[test]
    fn a_repeat_of_the_held_request_is_not_refused() {
        let r = request(OTHER, 100, d("c"));
        let h = held(OTHER, "approved", Some("req-bb-100"), Some(100));
        assert_eq!(request_case_refusal(&r, Some(&h)), None);
    }

    #[test]
    fn appeals_and_other_kinds_are_not_checked() {
        let mut tags = d("c");
        tags.push(vec![
            "e".into(),
            "dec".into(),
            String::new(),
            "appeal".into(),
        ]);
        let appeal = request(AGENT, 200, tags);
        let h = held(OTHER, "approved", Some("x"), Some(100));
        assert_eq!(request_case_refusal(&appeal, Some(&h)), None);
        let mut response = request(AGENT, 200, d("c"));
        response.kind = KIND_ACTION_RESPONSE;
        assert_eq!(request_case_refusal(&response, Some(&h)), None);
    }

    #[test]
    fn a_request_without_d_names_its_own_id() {
        let r = request(AGENT, 1, vec![]);
        assert_eq!(request_case_id(&r), r.id);
        assert_eq!(request_case_id(&request(AGENT, 1, d("c"))), "c");
    }
}

#[cfg(test)]
mod supersession_tests {
    use super::*;

    const CASE: &str = "case-1";
    const BOB: &str = "bob";
    const CAROL: &str = "carol";
    const ADMIN: u8 = 3;
    const OWNER: u8 = 4;

    fn response(id: &str, pubkey: &str, tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: id.into(),
            pubkey: pubkey.into(),
            created_at: 10,
            kind: KIND_ACTION_RESPONSE,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    fn superseding(id: &str, pubkey: &str, case: &str) -> NostrEvent {
        response(
            id,
            pubkey,
            vec![
                vec!["d".into(), case.into()],
                vec![
                    "e".into(),
                    "a".repeat(64),
                    String::new(),
                    "supersedes".into(),
                ],
            ],
        )
    }

    fn target<'a>(signer: &'a str, case: &'a str, by: Option<&'a str>) -> SupersededDecision<'a> {
        SupersededDecision {
            signer,
            case_id: case,
            superseded_by: by,
        }
    }

    #[test]
    fn the_signer_or_a_higher_role_may_supersede_an_effective_decision() {
        let t = target(BOB, CASE, None);
        let own = superseding(&"b".repeat(64), BOB, CASE);
        assert_eq!(supersession_refusal(&own, Some(&t), ADMIN, ADMIN), None);
        let owner = superseding(&"c".repeat(64), CAROL, CASE);
        assert_eq!(supersession_refusal(&owner, Some(&t), ADMIN, OWNER), None);
    }

    #[test]
    fn each_refusal_has_its_reason_in_order() {
        let e = superseding(&"c".repeat(64), CAROL, CASE);
        assert_eq!(
            supersession_refusal(&e, None, ADMIN, OWNER),
            Some(SUPERSESSION_TARGET_MISSING)
        );
        assert_eq!(
            supersession_refusal(&e, Some(&target(BOB, "case-2", None)), ADMIN, OWNER),
            Some(SUPERSESSION_CASE_MISMATCH)
        );
        assert_eq!(
            supersession_refusal(&e, Some(&target(BOB, CASE, Some("dec-x"))), ADMIN, OWNER),
            Some(SUPERSESSION_TARGET_ALREADY_SUPERSEDED)
        );
        assert_eq!(
            supersession_refusal(&e, Some(&target(BOB, CASE, None)), ADMIN, ADMIN),
            Some(SUPERSESSION_UNAUTHORISED)
        );
    }

    #[test]
    fn a_repeat_of_the_successor_is_not_refused() {
        let e = superseding(&"c".repeat(64), CAROL, CASE);
        let own = decision_id_for_event(&e.id);
        let t = target(BOB, CASE, Some(&own));
        assert_eq!(supersession_refusal(&e, Some(&t), ADMIN, OWNER), None);
    }

    #[test]
    fn a_first_order_decision_and_other_kinds_are_not_checked() {
        let first_order = response("x", BOB, vec![vec!["d".into(), CASE.into()]]);
        assert_eq!(supersession_refusal(&first_order, None, 0, 0), None);
        let mut request = superseding("y", BOB, CASE);
        request.kind = KIND_ACTION_REQUEST;
        assert_eq!(supersession_refusal(&request, None, 0, 0), None);
    }

    #[test]
    fn the_decision_id_is_the_first_sixteen_characters() {
        assert_eq!(
            decision_id_for_event(&format!("{}{}", "0123456789abcdef", "f".repeat(48))),
            "dec-0123456789abcdef"
        );
        assert_eq!(decision_id_for_event("abc"), "dec-abc");
    }

    #[test]
    fn the_reasons_are_the_documented_wire_strings() {
        assert_eq!(
            SUPERSESSION_TARGET_ALREADY_SUPERSEDED,
            "blocked: supersession_target_already_superseded"
        );
        assert_eq!(
            SUPERSESSION_TARGET_MISSING,
            "blocked: supersession_target_missing"
        );
        assert_eq!(
            SUPERSESSION_CASE_MISMATCH,
            "blocked: supersession_case_mismatch"
        );
        assert_eq!(
            SUPERSESSION_UNAUTHORISED,
            "blocked: supersession_unauthorised"
        );
    }
}

#[cfg(test)]
mod agent_namespace_tests {
    //! The per-agent case-id namespace (ADR-2024 option 2): an admin-assigned
    //! prefix per registered agent, checked against a non-kanban 31402's `d`.
    use super::*;

    fn request(d: &str, extra: &[&[&str]]) -> NostrEvent {
        let mut tags = vec![vec!["d".to_string(), d.to_string()]];
        tags.extend(
            extra
                .iter()
                .map(|t| t.iter().map(|s| s.to_string()).collect()),
        );
        NostrEvent {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1,
            kind: KIND_ACTION_REQUEST,
            tags,
            content: "{}".into(),
            sig: "c".repeat(128),
        }
    }

    /// VisionClaw's case ids (`vc-elev-<slug>`, `vc-decelev-<slug>` and the
    /// re-proposal form `…--<n>`) all fall inside the prefix `vc-`.
    #[test]
    fn visionclaw_shaped_ids_are_inside_the_vc_prefix() {
        for d in [
            "vc-elev-golden-example",
            "vc-decelev-golden-example",
            "vc-elev-golden-example--2",
            "vc-decelev-golden-example--12",
        ] {
            assert_eq!(
                agent_namespace_refusal(&request(d, &[]), Some("vc-")),
                None,
                "{d}"
            );
        }
    }

    #[test]
    fn an_id_outside_the_prefix_and_an_unassigned_agent_are_refused_with_distinct_reasons() {
        assert_eq!(
            agent_namespace_refusal(&request("vc-elev-x", &[]), Some("jj-")),
            Some(CASE_ID_OUTSIDE_AGENT_NAMESPACE)
        );
        // Byte-exact: a differently cased id is outside.
        assert_eq!(
            agent_namespace_refusal(&request("VC-elev-x", &[]), Some("vc-")),
            Some(CASE_ID_OUTSIDE_AGENT_NAMESPACE)
        );
        assert_eq!(
            agent_namespace_refusal(&request("vc-elev-x", &[]), None),
            Some(AGENT_CASE_PREFIX_UNASSIGNED)
        );
        assert_eq!(
            agent_namespace_refusal(&request("vc-elev-x", &[]), Some("")),
            Some(AGENT_CASE_PREFIX_UNASSIGNED)
        );
        assert_ne!(
            CASE_ID_OUTSIDE_AGENT_NAMESPACE,
            AGENT_CASE_PREFIX_UNASSIGNED
        );
    }

    #[test]
    fn kanban_requests_appeals_and_other_kinds_are_not_this_rules_business() {
        let kanban = request("kanban-approval:abc", &[&["k", "30302"]]);
        assert!(!agent_namespace_applies(&kanban));
        assert_eq!(agent_namespace_refusal(&kanban, None), None);
        let appeal = request(
            "elsewhere:appeal-1",
            &[
                &["case", "vc-elev-x"],
                &["e", &"f".repeat(64), "", "appeal"],
            ],
        );
        assert_eq!(agent_namespace_refusal(&appeal, Some("vc-")), None);
        let mut decision = request("vc-elev-x", &[]);
        decision.kind = KIND_ACTION_RESPONSE;
        assert_eq!(agent_namespace_refusal(&decision, None), None);
    }

    #[test]
    fn prefixes_are_validated_on_assignment() {
        assert_eq!(case_prefix_refusal("vc-", &[]), Ok(()));
        assert_eq!(case_prefix_refusal("urn:agentbox:", &["vc-"]), Ok(()));
        assert_eq!(case_prefix_refusal("", &[]), Err(CasePrefixError::Empty));
        assert_eq!(
            case_prefix_refusal(&"a".repeat(CASE_PREFIX_MAX_LEN + 1), &[]),
            Err(CasePrefixError::TooLong)
        );
        assert_eq!(
            case_prefix_refusal("VC-", &[]),
            Err(CasePrefixError::Character('V'))
        );
        assert_eq!(
            case_prefix_refusal("vc %", &[]),
            Err(CasePrefixError::Character(' '))
        );
        // The kanban namespace, either way round.
        for p in ["kanban-approval:", "kanban", "k", "kanban-approval:x"] {
            assert_eq!(
                case_prefix_refusal(p, &[]),
                Err(CasePrefixError::KanbanNamespace),
                "{p}"
            );
        }
    }

    #[test]
    fn overlapping_prefixes_are_refused_either_way_round() {
        for (new, other) in [("vc-", "vc-"), ("vc", "vc-"), ("vc-elev-", "vc-")] {
            assert_eq!(
                case_prefix_refusal(new, &[other]),
                Err(CasePrefixError::Overlaps(other.to_string())),
                "{new} against {other}"
            );
        }
        assert_eq!(case_prefix_refusal("vd-", &["vc-"]), Ok(()));
        assert!(case_prefixes_overlap("vc-", "vc-elev-"));
        assert!(!case_prefixes_overlap("vc-", "vd-"));
    }

    #[test]
    fn deletion_addresses_name_only_projected_governance_kinds() {
        let mut deletion = request("unused", &[]);
        deletion.kind = 5;
        deletion.tags = vec![
            vec!["a".into(), format!("31403:{}:vc-elev-x", "b".repeat(64))],
            vec![
                "a".into(),
                format!("31402:{}:vc-elev-x:with-colon", "b".repeat(64)),
            ],
            vec!["a".into(), format!("31400:{}:panel", "b".repeat(64))],
            vec!["a".into(), "30023:x:y".into()],
            vec!["a".into(), "junk".into()],
        ];
        let b = "b".repeat(64);
        assert_eq!(
            deletion_governance_addresses(&deletion),
            vec![
                (31403, b.as_str(), "vc-elev-x"),
                (31402, b.as_str(), "vc-elev-x:with-colon")
            ]
        );
    }
}
